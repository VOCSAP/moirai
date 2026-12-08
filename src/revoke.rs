//! Revocation at the Pre of a shell call that announces a move: a folder moved
//! under a right it was not under before would be deleted with that right's
//! authority, so every holder whose folder the move reaches is marked before
//! the command runs. The text only announces; what it points to is resolved by
//! handle, never by comparing path text.

use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use crate::acquire;
use crate::ancestry;
use crate::candidates::{AnnouncedMove, Endpoint};
use crate::error::{escape, MoiraError};
use crate::identity::{self, Identity};
use crate::input_chain;
use crate::path;
use crate::registry::{Registry, Revocation, Right};

pub enum Plan {
    Pass,
    /// One mark per holder, to be written in one transaction.
    Marks(Vec<Revocation>),
    /// The call must not run; the text says why and what to do.
    Refuse(String),
}

/// What the Pre of a call that announces `moves` must write, or refuse.
///
/// A destination is covered by the valid rights (any origin, any scope) whose
/// folder is the deepest existing folder of the destination or one of its
/// physical ancestors. A covering right is marked unless every source is
/// physically under its folder; a source that cannot be resolved is not.
/// A source that is a holder, or a folder that contains one, marks that
/// holder itself: the right follows its folder wherever the move puts it.
pub fn decide(registry: &Registry, moves: &[AnnouncedMove], now: i64, deadline: Instant) -> Result<Plan, MoiraError> {
    let rights: Vec<Right> = registry.rights()?.into_iter().filter(|r| r.expires_at > now).collect();
    if rights.is_empty() {
        return Ok(Plan::Pass);
    }
    let mut marks: Vec<Revocation> = Vec::new();
    // A source the text does not give, with other moves to follow, may be a holder that a later move fills.
    if let Some(m) = moves.iter().filter(|_| moves.len() > 1).find(|m| m.sources.contains(&Endpoint::Unknown)) {
        return Ok(Plan::Refuse(source_unknown(m)));
    }
    for m in moves {
        if Instant::now() >= deadline {
            return Ok(Plan::Refuse(not_recorded(&m.verb, "the time budget of the call is spent")));
        }
        for source in &m.sources {
            let (Endpoint::Resolved(p) | Endpoint::Prefix { folder: p }) = source else { continue };
            let Some(src) = chain_of(p) else { continue };
            for r in rights.iter().filter(|r| r.identity == src.ids[0]) {
                add_mark(&mut marks, r, m, now);
            }
            if src.dir {
                let below = holders_below(&rights, &src.ids[0], deadline);
                for &k in &below.found {
                    add_mark(&mut marks, &rights[k], m, now);
                }
                if below.uncertain {
                    return Ok(Plan::Refuse(sources_unreadable(m)));
                }
            }
        }
        let (target, partial) = match &m.destination {
            Endpoint::SameParentRename => continue,
            Endpoint::Unknown => return Ok(Plan::Refuse(unreadable(m))),
            Endpoint::Resolved(path) => (path.as_str(), false),
            Endpoint::Prefix { folder } => (folder.as_str(), true),
        };
        let Some((chain, exact)) = destination_chain(target) else {
            return Ok(Plan::Refuse(unreadable(m)));
        };
        if partial && exact {
            let below = holders_below(&rights, &chain[0], deadline);
            if !below.found.is_empty() || below.uncertain {
                return Ok(Plan::Refuse(partly_known(m, target)));
            }
        }
        let sources: Vec<Option<Vec<Identity>>> = m.sources.iter().map(|s| source_chain(s).map(|c| c.ids)).collect();
        for r in rights.iter().filter(|r| chain.contains(&r.identity)) {
            let covered = !sources.is_empty() && sources.iter().all(|s| s.as_ref().is_some_and(|ids| ids.contains(&r.identity)));
            if !covered {
                add_mark(&mut marks, r, m, now);
            }
        }
    }
    Ok(if marks.is_empty() { Plan::Pass } else { Plan::Marks(marks) })
}

fn add_mark(marks: &mut Vec<Revocation>, r: &Right, m: &AnnouncedMove, now: i64) {
    if marks.iter().any(|v| v.identity == r.identity && v.scope == r.scope) {
        return;
    }
    marks.push(Revocation {
        identity: r.identity,
        path: r.path.clone(),
        scope: r.scope.clone(),
        reason: reason(m),
        created_at: now,
    });
}

/// The refusal for a mark that could not be written. `subject` names the move.
pub fn not_recorded(subject: &str, why: &str) -> String {
    format!(
        "the revocation mark for {} could not be recorded ({}). Retry the command later.",
        escape(subject),
        escape(why)
    )
}

fn unreadable(m: &AnnouncedMove) -> String {
    format!(
        "the destination of {} cannot be read from the command, and a right could be affected by it. \
         Write the destination as a literal path (a Windows path or /c/...) with no variable or substitution, \
         and run the move as its own command, then retry.",
        escape(&m.verb)
    )
}

fn source_unknown(m: &AnnouncedMove) -> String {
    format!(
        "a source of {} cannot be read from the command, and another move of the same command could put data under a right. \
         Write the sources as literal paths, or run each move as its own command, then retry.",
        escape(&m.verb)
    )
}

fn sources_unreadable(m: &AnnouncedMove) -> String {
    format!(
        "a folder that holds a right cannot be read, so moira cannot tell whether {} moves it. Retry the command later.",
        escape(&m.verb)
    )
}

fn partly_known(m: &AnnouncedMove, folder: &str) -> String {
    format!(
        "the destination of {} is only known down to {}, and a folder that holds a right lies below it. \
         Write the destination as a literal path, then retry.",
        escape(&m.verb),
        escape(folder)
    )
}

/// What the mark says about the move, bounded.
fn reason(m: &AnnouncedMove) -> String {
    let to = match &m.destination {
        Endpoint::Resolved(p) => p.clone(),
        Endpoint::Prefix { folder } => format!("{folder}\\..."),
        Endpoint::SameParentRename => "its own folder".to_string(),
        Endpoint::Unknown => "an unknown destination".to_string(),
    };
    let text = format!("announced move: {} into {}", m.verb, to);
    escape(&text).chars().take(300).collect()
}

struct Chain {
    /// The object, then its physical ancestors, nearest first.
    ids: Vec<Identity>,
    dir: bool,
}

/// The object at `path` and its physical ancestors, read by handle. `None`
/// when any of them cannot be read plainly: a link, a redirection, a network
/// drive (never opened) or a volume that is not NTFS.
fn chain_of(path: &str) -> Option<Chain> {
    let wp = path::normalize(path, Path::new(r"C:\")).ok()?;
    if acquire::on_remote_drive(wp.as_str()) {
        return None;
    }
    input_chain::check(&wp).ok()?;
    let object = identity::open(&wp).ok()?;
    if object.reparse_tag.is_some() {
        return None;
    }
    let up = ancestry::chain(&object.final_path).ok()?;
    if up.iter().any(|a| a.reparse_tag.is_some()) {
        return None;
    }
    Some(Chain {
        ids: std::iter::once(object.identity).chain(up.iter().map(|a| a.identity)).collect(),
        dir: object.kind == identity::Kind::Directory,
    })
}

/// The chain of what a source points to; it must exist.
fn source_chain(e: &Endpoint) -> Option<Chain> {
    match e {
        Endpoint::Resolved(p) | Endpoint::Prefix { folder: p } => chain_of(p),
        Endpoint::SameParentRename | Endpoint::Unknown => None,
    }
}

/// The chain of the deepest existing folder of a destination, and whether the
/// destination itself is that folder.
fn destination_chain(target: &str) -> Option<(Vec<Identity>, bool)> {
    let mut cur = path::normalize(target, Path::new(r"C:\")).ok()?;
    if acquire::on_remote_drive(cur.as_str()) {
        return None;
    }
    let mut exact = true;
    loop {
        match std::fs::symlink_metadata(cur.to_extended()) {
            Ok(m) if m.is_dir() => return chain_of(cur.as_str()).map(|c| (c.ids, exact)),
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => return None,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        cur = cur.parent()?;
        exact = false;
    }
}

struct Below {
    /// Indices of the rights whose folder lies strictly below the folder asked about.
    found: Vec<usize>,
    /// A holder could not be read (a network drive is never opened), or the
    /// budget ran out: any of the rest may be below.
    uncertain: bool,
}

/// The valid rights whose folder lies strictly below `folder`, found by
/// opening each holder by identity.
fn holders_below(rights: &[Right], folder: &Identity, deadline: Instant) -> Below {
    let mut out = Below { found: Vec::new(), uncertain: false };
    for (k, r) in rights.iter().enumerate() {
        if r.identity == *folder {
            continue;
        }
        if Instant::now() >= deadline || acquire::on_remote_drive(&r.path) {
            out.uncertain = true;
            continue;
        }
        let root = path::normalize(&r.path, Path::new(r"C:\"))
            .ok()
            .and_then(|wp| path::normalize(&format!("{}:\\", wp.drive_letter()), Path::new(r"C:\")).ok());
        let held = root.and_then(|root| identity::open_by_id(&root, &r.identity).ok());
        match held {
            Some(None) => {}
            Some(Some(holder)) => match ancestry::chain(&holder.final_path) {
                Ok(up) => {
                    if up.iter().any(|a| a.identity == *folder) {
                        out.found.push(k);
                    }
                }
                Err(_) => out.uncertain = true,
            },
            None => out.uncertain = true,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::registry::Origin;

    // Fields drop in declaration order: the registry must close before the folder
    // goes, as Windows cannot delete a database that is still open.
    struct World {
        registry: Registry,
        root: std::path::PathBuf,
        _dir: tempfile::TempDir,
    }

    fn world() -> World {
        let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        // TEMP may be spelled with an 8.3 component (a CI runner's profile), which `decide` refuses as a redirection.
        let typed = path::normalize(dir.path().to_str().unwrap(), Path::new(r"C:\")).unwrap();
        let root = std::path::PathBuf::from(identity::open_following(&typed).unwrap().final_path.as_str());
        let registry = Registry::create(&root.join("home")).unwrap();
        World { registry, root, _dir: dir }
    }

    impl World {
        fn folder(&self, rel: &str) -> std::path::PathBuf {
            let p = self.root.join(rel);
            std::fs::create_dir_all(&p).unwrap();
            p
        }

        fn grant(&mut self, rel: &str, expires_at: i64) -> Identity {
            let dir = self.folder(rel);
            let wp = path::normalize(dir.to_str().unwrap(), Path::new(r"C:\")).unwrap();
            let identity = identity::open(&wp).unwrap().identity;
            self.registry
                .put_right(&Right {
                    identity,
                    path: wp.as_str().to_string(),
                    scope: "session:s".to_string(),
                    origin: Origin::Hook,
                    created_at: 1,
                    last_seen_at: 1,
                    expires_at,
                    moved_in_floor: None,
                })
                .unwrap();
            identity
        }

        fn at(&self, rel: &str) -> String {
            let wp = path::normalize(self.root.join(rel).to_str().unwrap(), Path::new(r"C:\")).unwrap();
            wp.as_str().to_string()
        }
    }

    fn mv(sources: Vec<Endpoint>, destination: Endpoint) -> AnnouncedMove {
        AnnouncedMove { verb: "mv".to_string(), sources, destination }
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn marked(plan: Plan) -> Vec<Identity> {
        match plan {
            Plan::Marks(v) => v.into_iter().map(|m| m.identity).collect(),
            Plan::Pass => Vec::new(),
            Plan::Refuse(why) => panic!("refused: {why}"),
        }
    }

    #[test]
    fn with_no_valid_right_every_move_passes_even_to_an_unknown_destination() {
        let mut w = world();
        w.grant("held", 5);
        let moves = [mv(vec![], Endpoint::Unknown)];
        assert!(matches!(decide(&w.registry, &moves, 10, far()).unwrap(), Plan::Pass));
        assert!(matches!(decide(&w.registry, &moves, 4, far()).unwrap(), Plan::Refuse(_)));
    }

    #[test]
    fn a_right_is_valid_strictly_before_its_expiry() {
        let mut w = world();
        w.grant("held", 10);
        std::fs::write(w.root.join("src.txt"), "x").unwrap();
        let moves = [mv(vec![Endpoint::Resolved(w.at("src.txt"))], Endpoint::Resolved(w.at("held")))];
        assert_eq!(marked(decide(&w.registry, &moves, 9, far()).unwrap()).len(), 1);
        assert!(matches!(decide(&w.registry, &moves, 10, far()).unwrap(), Plan::Pass));
    }

    #[test]
    fn a_spent_budget_refuses_instead_of_passing() {
        let mut w = world();
        w.grant("held", 100);
        let moves = [mv(vec![], Endpoint::Resolved(w.at("held")))];
        let Plan::Refuse(why) = decide(&w.registry, &moves, 1, Instant::now()).unwrap() else { panic!("not refused") };
        assert!(why.contains("time budget"), "{why}");
    }

    #[test]
    fn a_rename_in_place_needs_no_look_at_the_disk() {
        let mut w = world();
        w.grant("held", 100);
        let moves = [mv(vec![Endpoint::Unknown], Endpoint::SameParentRename)];
        assert!(matches!(decide(&w.registry, &moves, 1, far()).unwrap(), Plan::Pass));
    }

    #[test]
    fn a_source_that_does_not_exist_is_not_under_the_holder() {
        let mut w = world();
        let held = w.grant("held", 100);
        let ghost = Endpoint::Resolved(w.at("held/ghost.txt"));
        let moves = [mv(vec![ghost], Endpoint::Resolved(w.at("held")))];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![held]);
    }

    #[test]
    fn a_move_without_any_source_is_not_under_the_holder() {
        let mut w = world();
        let held = w.grant("held", 100);
        let moves = [mv(vec![], Endpoint::Resolved(w.at("held")))];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![held]);
    }

    #[test]
    fn two_moves_into_the_same_holder_leave_one_mark() {
        let mut w = world();
        let held = w.grant("held", 100);
        std::fs::write(w.root.join("a.txt"), "x").unwrap();
        let a = Endpoint::Resolved(w.at("a.txt"));
        let moves = [mv(vec![a.clone()], Endpoint::Resolved(w.at("held"))), mv(vec![a], Endpoint::Resolved(w.at("held/new")))];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![held]);
    }

    #[test]
    fn a_folder_known_only_in_part_is_refused_only_while_a_holder_lies_strictly_below_it() {
        let mut w = world();
        w.grant("up/inner", 100);
        let partial = [mv(vec![], Endpoint::Prefix { folder: w.at("up") })];
        assert!(matches!(decide(&w.registry, &partial, 1, far()).unwrap(), Plan::Refuse(_)));
        std::fs::remove_dir_all(w.root.join("up").join("inner")).unwrap();
        assert!(!matches!(decide(&w.registry, &partial, 1, far()).unwrap(), Plan::Refuse(_)), "a holder that is gone is not below");
    }

    #[test]
    fn a_folder_known_in_part_that_does_not_exist_is_judged_by_its_deepest_existing_folder() {
        let mut w = world();
        let held = w.grant("held", 100);
        w.grant("held/deep/er", 100);
        let moves = [mv(vec![], Endpoint::Prefix { folder: w.at("held/missing") })];
        let marks = marked(decide(&w.registry, &moves, 1, far()).unwrap());
        assert_eq!(marks, vec![held]);
    }

    #[test]
    fn a_source_that_is_a_holder_or_contains_one_is_marked_whatever_its_destination() {
        let mut w = world();
        let held = w.grant("held", 100);
        let inner = w.grant("data/inner", 100);
        w.folder("free");
        let to_free = Endpoint::Resolved(w.at("free"));
        let moves = [mv(vec![Endpoint::Resolved(w.at("held"))], to_free.clone())];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![held]);
        let moves = [mv(vec![Endpoint::Resolved(w.at("data"))], to_free)];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![inner]);
        let moves = [mv(vec![Endpoint::Resolved(w.at("held"))], Endpoint::SameParentRename)];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![held]);
    }

    #[test]
    fn a_prefix_source_marks_the_holders_in_and_below_its_folder() {
        let mut w = world();
        let top = w.grant("area", 100);
        let held = w.grant("area/hold", 100);
        let other = w.grant("elsewhere", 100);
        w.folder("free");
        let moves = [mv(vec![Endpoint::Prefix { folder: w.at("area") }], Endpoint::Resolved(w.at("free")))];
        let mut got = marked(decide(&w.registry, &moves, 1, far()).unwrap());
        got.sort_by_key(Identity::to_bytes);
        let mut want = vec![top, held];
        want.sort_by_key(Identity::to_bytes);
        assert_eq!(got, want);
        assert!(!got.contains(&other));
    }

    #[test]
    fn an_unknown_source_is_blocked_only_when_the_command_has_other_moves() {
        let mut w = world();
        w.grant("held", 100);
        w.folder("free");
        let to_free = Endpoint::Resolved(w.at("free"));
        let alone = [mv(vec![Endpoint::Unknown], to_free.clone())];
        assert!(!matches!(decide(&w.registry, &alone, 1, far()).unwrap(), Plan::Refuse(_)));
        let several = [mv(vec![Endpoint::Unknown], to_free.clone()), mv(vec![], to_free)];
        assert!(matches!(decide(&w.registry, &several, 1, far()).unwrap(), Plan::Refuse(_)));
    }

    #[test]
    fn a_file_source_marks_no_holder_and_an_expired_holder_is_left_alone() {
        let mut w = world();
        w.grant("held", 5);
        std::fs::write(w.root.join("f.txt"), "x").unwrap();
        w.folder("free");
        let moves = [mv(vec![Endpoint::Resolved(w.at("f.txt"))], Endpoint::Resolved(w.at("free")))];
        assert!(matches!(decide(&w.registry, &moves, 1, far()).unwrap(), Plan::Pass));
        let moves = [mv(vec![Endpoint::Resolved(w.at("held"))], Endpoint::Resolved(w.at("free")))];
        assert!(matches!(decide(&w.registry, &moves, 9, far()).unwrap(), Plan::Pass));
    }

    #[test]
    fn a_destination_that_names_a_file_is_covered_through_the_folder_holding_it() {
        let mut w = world();
        let held = w.grant("held", 100);
        std::fs::write(w.root.join("held").join("f.txt"), "x").unwrap();
        let moves = [mv(vec![], Endpoint::Resolved(w.at("held/f.txt")))];
        assert_eq!(marked(decide(&w.registry, &moves, 1, far()).unwrap()), vec![held]);
    }
}
