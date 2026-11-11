//! `moira rm`: every operand is authorized before any is touched; the links
//! inside the trees are removed first, then each target is detached by handle
//! next to where it was, checked again as a detached tree, and only then removed.

use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Write};
use std::iter::once;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::ancestry;
use crate::caller;
use crate::cli::{started, Context, Failure};
use crate::config::{self, Config, TrashPolicy};
use crate::detach;
use crate::error::{escape, Code, MoiraError};
use crate::guards;
use crate::identity::{self, Identity, Kind, Resolved};
use crate::input_chain;
use crate::links;
use crate::mktemp::ALPHABET;
use crate::path::{self, WinPath};
use crate::paths::Dirs;
use crate::protect::{ProtectSet, ProtectedKind, Refusal, TRASH_NAME};
use crate::purge::Carry;
use crate::startup::Started;
use crate::random;
use crate::registry::{Deleting, Origin, RefusedTarget, Registry, Revocation, Right, TrashRow, TrashState};
use crate::render;
use crate::scope;
use crate::trash::{self, DETACHED_PREFIX};
use crate::walk::{self, Entry, Limits};

const SUBJECT: &str = "rm";
/// File system dates can be coarser than the clock.
const SLACK_SECS: i64 = 2;
const FILETIME_UNIX_OFFSET: i64 = 11_644_473_600;

fn filetime(unix_secs: i64) -> i64 {
    (unix_secs + FILETIME_UNIX_OFFSET) * 10_000_000
}

struct Az<'a> {
    ctx: &'a Context<'a>,
    rights: &'a [Right],
    revocations: &'a [Revocation],
    protect: &'a ProtectSet,
    config: &'a Config,
    trash_regs: &'a [(u64, Identity)],
}

/// How long the trash keeps the target, and where that trash is.
struct Keep {
    secs: i64,
    site: trash::Site,
}

struct Plan {
    operand: String,
    target: Resolved,
    ancestors: Vec<Identity>,
    right: Right,
    entries: Vec<Entry>,
    keep: Option<Keep>,
    /// A deletion-mode target detaches into this registered trash when it still holds at stage time.
    into_trash: Option<trash::Site>,
}

struct Staged {
    plan: Plan,
    id: String,
    original: WinPath,
    /// Beside the original place, or under the trash for a trash-mode target.
    detached: WinPath,
    trashed: bool,
    parent_path: WinPath,
    parent: Identity,
    entries: Vec<Entry>,
}

impl Staged {
    /// The objects that may be deleted under the detached root: itself and its tree.
    fn tree(&self) -> Vec<Identity> {
        once(self.plan.target.identity).chain(self.entries.iter().map(|e| e.identity)).collect()
    }
}

pub fn run(ctx: &Context, operands: &[String]) -> Result<String, Failure> {
    run_carrying(ctx, operands).0
}

/// Like [`run`], and hands back what the incremental purge can reuse.
pub fn run_carrying(ctx: &Context, operands: &[String]) -> (Result<String, Failure>, Option<Carry>) {
    let (mut st, dirs) = match started(ctx, SUBJECT) {
        Ok(v) => v,
        Err(f) => return (Err(f), None),
    };
    let mut kept = None;
    let result = run_started(ctx, operands, &mut st, &dirs, &mut kept);
    let carry = kept.map(|(protect, rebuild)| Carry { started: st, dirs, protect, rebuild });
    (result, carry)
}

/// `kept` receives the protected set and whether it is stale, once the
/// authorization is over.
fn run_started(
    ctx: &Context,
    operands: &[String],
    st: &mut Started,
    dirs: &Dirs,
    kept: &mut Option<(ProtectSet, bool)>,
) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused(SUBJECT, &e);

    // Claude Code always sets the session id: a tool call without one has had
    // it removed, and must not fall back on the working directory.
    if ctx.env.get("CLAUDE_CODE_SESSION_ID").is_none_or(str::is_empty)
        && caller::is_tool_call_in(&ctx.env, ctx.ancestors, ctx.hosts)
    {
        return Err(refuse(MoiraError::new(
            Code::Scope,
            "a tool call without CLAUDE_CODE_SESSION_ID has no scope; the variable was removed from the environment",
        )));
    }
    let mut scope = scope::resolve(&st.registry, &ctx.cwd, &ctx.env).map_err(refuse)?;
    scope::commit(&mut st.registry, &mut scope, ctx.now).map_err(refuse)?;
    st.registry.advance_clock(ctx.now).map_err(refuse)?;

    let mut protect = ProtectSet::build(&st.config, &st.registry, dirs).map_err(refuse)?;
    let mut warnings = String::new();
    let (notes, settled) = recover(&mut st.registry, &protect).map_err(refuse)?;
    for w in notes {
        warnings.push_str(&w);
    }
    if settled {
        protect = ProtectSet::build(&st.config, &st.registry, dirs).map_err(refuse)?;
    }
    let rights: Vec<Right> = st.registry.rights().map_err(refuse)?.into_iter().filter(|r| r.scope == scope.key).collect();
    let revocations = st.registry.revocations().map_err(refuse)?;
    let trash_regs = st.registry.registered_trashes().map_err(refuse)?;
    let az = Az {
        ctx,
        rights: &rights,
        revocations: &revocations,
        protect: &protect,
        config: &st.config,
        trash_regs: &trash_regs,
    };

    let mut plans = Vec::new();
    let mut refused = String::new();
    let mut targets: Vec<Refused> = Vec::new();
    for op in operands {
        let mut resolved = String::new();
        match authorize(&az, op, &mut resolved) {
            Ok(p) => plans.push(p),
            Err(e) => {
                refused.push_str(&Failure::refused(op, &e).stderr);
                targets.push(Refused { operand: op.clone(), path: resolved, code: e.code() });
            }
        }
    }
    if !targets.is_empty() {
        note_refusals(&mut st.registry, ctx, &scope.key, &targets);
    }
    if !refused.is_empty() {
        *kept = Some((protect, settled));
        return Err(Failure {
            code: 1,
            stdout: String::new(),
            stderr: warnings + &refused,
        });
    }
    let plans = absorb(plans);
    let trees: Vec<_> = plans.iter().map(|p| (&p.right, p.target.identity, p.entries.as_slice())).collect();
    if let Err((n, e)) = check_moved_in(&trees) {
        let (operand, path) = (plans[n].operand.clone(), plans[n].target.final_path.as_str().to_string());
        note_refusals(&mut st.registry, ctx, &scope.key, &[Refused { operand: operand.clone(), path, code: e.code() }]);
        *kept = Some((protect, settled));
        return Err(Failure {
            code: 1,
            stdout: String::new(),
            stderr: warnings + &Failure::refused(&operand, &e).stderr,
        });
    }
    let _ = std::io::stderr().write_all(warnings.as_bytes());
    let result = execute(&az, &mut st.registry, &scope.key, plans);
    let trashes_unchanged = st.registry.registered_trashes().is_ok_and(|now| now == trash_regs);
    *kept = Some((protect, settled || result.is_err() || !trashes_unchanged));
    result
}

/// A refused operand, for the refusal journal.
struct Refused {
    operand: String,
    /// Empty while the operand has not resolved.
    path: String,
    code: Code,
}

fn note_refusals(reg: &mut Registry, ctx: &Context, scope: &str, targets: &[Refused]) {
    let session = ctx.env.get("CLAUDE_CODE_SESSION_ID").filter(|s| !s.is_empty());
    let rows: Vec<RefusedTarget> = targets
        .iter()
        .map(|t| RefusedTarget { operand: &t.operand, path: &t.path, code: t.code.as_str() })
        .collect();
    reg.record_refusals(session, scope, ctx.now, &rows);
}

/// `resolved` receives the target's final path as soon as it is known.
fn authorize(az: &Az, operand: &str, resolved: &mut String) -> Result<Plan, MoiraError> {
    let ctx = az.ctx;
    let wp = path::normalize(operand, &ctx.cwd).map_err(MoiraError::from)?;
    input_chain::check(&wp)?;
    let target = identity::open(&wp)?;
    resolved.push_str(target.final_path.as_str());
    let shown = escape(target.final_path.as_str());
    if target.reparse_tag.is_some() {
        return Err(MoiraError::new(Code::Reparse, format!("{shown} is a junction or a link; nothing is removed")));
    }
    let chain = ancestry::chain(&target.final_path)?;

    let nearest = |eligible: bool| {
        once(&target)
            .chain(&chain)
            .find_map(|r| az.rights.iter().find(|x| x.identity == r.identity && (ctx.now < x.expires_at) == eligible))
    };
    let right = match (nearest(true), nearest(false)) {
        (Some(r), _) => r.clone(),
        (None, Some(r)) => {
            return Err(MoiraError::new(
                Code::Expired,
                format!(
                    "the right covering {shown} expired at {}; the operator renews it with `moira grant`",
                    render::iso_utc(r.expires_at)
                ),
            ))
        }
        (None, None) => {
            return Err(MoiraError::new(
                Code::NotGranted,
                format!(
                    "no right of this scope covers {shown}; make the folder with `moira mktemp`, which registers it, \
                     or ask the operator to grant it"
                ),
            ))
        }
    };

    let ids: Vec<Identity> = once(&target).chain(&chain).map(|r| r.identity).collect();
    let revoked = guards::covering_revocation(az.revocations, &ids, target.final_path.as_str(), &|_| false)
        .or_else(|| az.revocations.iter().find(|v| guards::path_within(target.final_path.as_str(), &v.path)));
    if let Some(v) = revoked {
        return Err(revoked_error(&shown, v));
    }

    if let Some(r) = az.protect.check_target(&target, &chain) {
        let what = match r {
            Refusal::Protected(kind) => format!("is protected ({kind:?})"),
            Refusal::AncestorOfProtected => "contains a protected object".into(),
            Refusal::UnderTree => "is inside a protected tree".into(),
        };
        return Err(MoiraError::new(Code::Protected, format!("{shown} {what}; it is never removed")));
    }
    let name = target.final_path.file_name().unwrap_or_default();
    if ProtectSet::is_git_name(name) || name.to_ascii_lowercase().starts_with(DETACHED_PREFIX) {
        return Err(MoiraError::new(
            Code::Protected,
            format!("{shown} is named {}; a git folder and a folder detached by moira are never removed", escape(name)),
        ));
    }
    if ProtectSet::has_trash_name(&target.final_path) {
        return Err(MoiraError::new(
            Code::Protected,
            format!("{shown} is, or lies in, a folder named like a trash; nothing there is ever removed"),
        ));
    }
    if scope::cwd_is_inside(&ctx.cwd, &target.identity)? {
        return Err(MoiraError::new(
            Code::Busy,
            format!("{shown} contains the working directory; leave it (`cd ..`) and run moira rm again"),
        ));
    }

    let keep = match config::select(az.config, &chain, &target).trash {
        TrashPolicy::None => None,
        TrashPolicy::Keep(secs) => Some(Keep {
            secs: secs as i64,
            site: trash::check(ctx, az.trash_regs, &target.final_path, target.identity.volume_serial())?,
        }),
    };

    let into_trash = match keep {
        Some(_) => None,
        None => trash::check(ctx, az.trash_regs, &target.final_path, target.identity.volume_serial())
            .ok()
            .filter(|site| site.identity.is_some()),
    };

    if let Some(floor) = moved_in_floor(&right).filter(|_| right.identity != target.identity) {
        if created_ticks(&target.final_path)? < floor {
            return Err(moved_in(&shown));
        }
    }
    let entries = walk::walk(&target, &Limits::default())?;
    check_tree(az, &right, &entries, true)?;
    Ok(Plan {
        operand: operand.to_string(),
        ancestors: chain.iter().map(|r| r.identity).collect(),
        entries,
        target,
        right,
        keep,
        into_trash,
    })
}

fn revoked_error(shown: &str, v: &Revocation) -> MoiraError {
    MoiraError::new(
        Code::Revoked,
        format!(
            "{shown} is covered by the revocation of {} (scope {}); the operator lifts it with `moira grant`",
            escape(&v.path),
            escape(&v.scope)
        ),
    )
}

fn moved_in(shown: &str) -> MoiraError {
    MoiraError::new(
        Code::MovedIn,
        format!(
            "{shown} was created before the folder that covers it, so it was probably moved in from elsewhere; \
             copy it under a new name if it is meant to be removed"
        ),
    )
}

fn moved_in_all_names(shown: &str) -> MoiraError {
    MoiraError::new(
        Code::MovedIn,
        format!(
            "{shown} was created before the folder that covers it, and every other name of this file lies in the \
             trees being removed, so it was probably moved in from elsewhere; copy it under a new name if it is \
             meant to be removed"
        ),
    )
}

fn created_ticks(p: &WinPath) -> Result<i64, MoiraError> {
    let io = |e: &dyn std::fmt::Display| {
        MoiraError::new(Code::Io, format!("cannot read the creation date of {}: {e}", escape(p.as_str())))
    };
    let t = std::fs::metadata(p.to_extended()).and_then(|m| m.created()).map_err(|e| io(&e))?;
    let d = t.duration_since(UNIX_EPOCH).map_err(|e| io(&e))?;
    Ok(filetime(d.as_secs() as i64) + i64::from(d.subsec_nanos() / 100))
}

/// What a detached tree must satisfy; also run on the tree once it is detached,
/// where `accept_links` is false: the links were removed first, so any reparse point
/// found there is a new one.
fn check_tree(az: &Az, right: &Right, entries: &[Entry], accept_links: bool) -> Result<(), MoiraError> {
    let shown = |e: &Entry| escape(e.path.as_str());
    for e in entries.iter().filter(|e| e.reparse_tag.is_some()) {
        let tag = e.reparse_tag.unwrap_or_default();
        if !accept_links {
            return Err(MoiraError::new(
                Code::Reparse,
                format!(
                    "{} is a reparse point that appeared after the links were removed (tag {tag:#010x}); nothing is removed",
                    shown(e)
                ),
            ));
        }
        if !links::entry_is_removable(&e.path, tag)? {
            return Err(MoiraError::new(
                Code::Reparse,
                format!(
                    "{} is a reparse point that is not a symbolic link or a folder junction (tag {tag:#010x}); nothing is removed",
                    shown(e)
                ),
            ));
        }
    }
    if !az.revocations.is_empty() {
        let by_id: HashMap<Identity, &Revocation> = az.revocations.iter().map(|v| (v.identity, v)).collect();
        if let Some((e, v)) = entries.iter().find_map(|e| by_id.get(&e.identity).map(|v| (e, *v))) {
            return Err(revoked_error(&shown(e), v));
        }
    }
    if let Some(e) = entries.iter().find(|e| e.path.file_name().is_some_and(|n| n.eq_ignore_ascii_case(TRASH_NAME))) {
        return Err(MoiraError::new(
            Code::Protected,
            format!("the tree holds {}, named like a trash; it is never removed", shown(e)),
        ));
    }
    if let Some(hit) = az.protect.contains_protected(entries).first() {
        return Err(MoiraError::new(
            Code::Protected,
            format!("the tree holds {}, a protected {:?}; it is never removed", escape(hit.path.as_str()), hit.kind),
        ));
    }
    let made_since = filetime(right.created_at);
    if let Some(e) = entries.iter().find(|e| {
        ProtectSet::is_git_name(e.path.file_name().unwrap_or_default()) && e.created <= made_since
    }) {
        return Err(MoiraError::new(
            Code::Protected,
            format!("the tree holds a git folder or file, {}, that is older than the right covering it; a repository made elsewhere is never removed", shown(e)),
        ));
    }
    Ok(())
}

/// An entry older than the floor of its right was probably moved in. A file is
/// spared when one of its names lies outside every tree of the invocation:
/// removing the names inside destroys no data. Read errors keep the refusal.
fn check_moved_in(trees: &[(&Right, Identity, &[Entry])]) -> Result<(), (usize, MoiraError)> {
    let suspects = |(right, _, entries): &(&Right, Identity, &[Entry])| -> Vec<usize> {
        match moved_in_floor(right) {
            Some(floor) => (0..entries.len()).filter(|&i| entries[i].created < floor).collect(),
            None => Vec::new(),
        }
    };
    let found: Vec<Vec<usize>> = trees.iter().map(suspects).collect();
    if found.iter().all(Vec::is_empty) {
        return Ok(());
    }
    let mut names: HashMap<Identity, u32> = HashMap::new();
    for (_, root, entries) in trees {
        *names.entry(*root).or_default() += 1;
        for e in entries.iter() {
            *names.entry(e.identity).or_default() += 1;
        }
    }
    for (n, ((_, _, entries), idx)) in trees.iter().zip(&found).enumerate() {
        for &i in idx {
            let e = &entries[i];
            let shown = escape(e.path.as_str());
            if e.kind != Kind::File {
                return Err((n, moved_in(&shown)));
            }
            let inside = names[&e.identity];
            match identity::link_count(&e.path, &e.identity) {
                Ok(links) if links > inside => {}
                Ok(_) if inside > 1 => return Err((n, moved_in_all_names(&shown))),
                _ => return Err((n, moved_in(&shown))),
            }
        }
    }
    Ok(())
}

/// Objects created before this moment were not made under the right. A `mktemp`
/// right claims it from its own date; a right that carries a floor claims it
/// from that.
fn moved_in_floor(right: &Right) -> Option<i64> {
    match right.origin {
        Origin::Mktemp => Some(filetime(right.created_at - SLACK_SECS)),
        _ => right.moved_in_floor,
    }
}

/// A duplicate, and an operand lying inside another, are covered by the one kept.
fn absorb(plans: Vec<Plan>) -> Vec<Plan> {
    let ids: Vec<Identity> = plans.iter().map(|p| p.target.identity).collect();
    let keep: Vec<bool> = plans
        .iter()
        .enumerate()
        .map(|(i, p)| {
            !ids[..i].contains(&p.target.identity) && !ids.iter().any(|other| p.ancestors.contains(other))
        })
        .collect();
    plans.into_iter().zip(keep).filter_map(|(p, k)| k.then_some(p)).collect()
}

fn random_id() -> Result<String, MoiraError> {
    let mut buf = [0u8; 16];
    random::fill(&mut buf)?;
    Ok(buf.iter().map(|b| ALPHABET[(b & 31) as usize] as char).collect())
}

/// Takes every accepted link out of the trees, each by a handle opened without
/// following it and checked against the walk. All are opened and checked before
/// the first is removed, so a link that changed stops the call with the trees
/// untouched.
fn unlink_links(plans: &mut [Plan]) -> Result<(), (usize, MoiraError)> {
    let mut open = Vec::new();
    for (n, p) in plans.iter().enumerate() {
        for e in p.entries.iter().filter(|e| e.reparse_tag.is_some()) {
            let h = detach::open_link(&e.path, &e.identity).map_err(|err| (n, err))?;
            open.push((n, h, escape(e.path.as_str())));
        }
    }
    for (n, h, shown) in &open {
        detach::dispose(h, shown).map_err(|e| (*n, e))?;
    }
    for p in plans.iter_mut() {
        p.entries.retain(|e| e.reparse_tag.is_none());
    }
    Ok(())
}

fn execute(az: &Az, reg: &mut Registry, scope: &str, mut plans: Vec<Plan>) -> Result<String, Failure> {
    let ctx = az.ctx;
    let replace = crate::fault_is!(ctx.fault.as_deref(), "rm_replace_target");
    if replace || crate::fault_is!(ctx.fault.as_deref(), "rm_vanish_target") {
        for p in &plans {
            let _ = std::fs::rename(p.target.final_path.to_extended(), format!("{}.swapped", p.target.final_path.to_extended()));
            if replace {
                let _ = std::fs::create_dir(p.target.final_path.to_extended());
            }
        }
    }
    if crate::fault_is!(ctx.fault.as_deref(), "rm_replace_trash") {
        for site in plans.iter().filter_map(|p| p.into_trash.as_ref()) {
            let _ = std::fs::rename(site.path.to_extended(), format!("{}.swapped", site.path.to_extended()));
            let _ = std::fs::create_dir(site.path.to_extended());
        }
    }
    if crate::fault_is!(ctx.fault.as_deref(), "rm_replace_links") {
        for e in plans.iter().flat_map(|p| &p.entries).filter(|e| e.reparse_tag.is_some()) {
            let path = e.path.to_extended();
            let text = std::fs::read_link(&path).ok();
            if e.kind == Kind::File {
                let _ = std::fs::remove_file(&path);
                if let Some(text) = text {
                    let _ = std::os::windows::fs::symlink_file(text, &path);
                }
            } else if std::fs::remove_dir(&path).is_ok() {
                let _ = std::fs::create_dir(&path);
            }
        }
    }
    if let Err((n, e)) = unlink_links(&mut plans) {
        let (operand, path) = (plans[n].operand.clone(), plans[n].target.final_path.as_str().to_string());
        note_refusals(reg, ctx, scope, &[Refused { operand: operand.clone(), path, code: e.code() }]);
        return Err(Failure::refused(&operand, &e));
    }
    let mut staged: Vec<Staged> = Vec::new();
    for plan in plans {
        let (operand, path) = (plan.operand.clone(), plan.target.final_path.as_str().to_string());
        match stage(reg, ctx, scope, plan) {
            Ok(s) => staged.push(s),
            Err(e) => {
                note_refusals(reg, ctx, scope, &[Refused { operand: operand.clone(), path, code: e.code() }]);
                return Err(abandon(reg, staged, &operand, &e));
            }
        }
    }
    if crate::fault_is!(ctx.fault.as_deref(), "rm_after_detach") {
        std::process::exit(70);
    }
    if crate::fault_is!(ctx.fault.as_deref(), "rm_after_trash_move") && staged.iter().any(|s| s.trashed) {
        std::process::exit(73);
    }

    if let Some(flag) = crate::fault_arg!(ctx.fault.as_deref(), "rm_wait_before_recheck:") {
        wait_for(flag);
    }
    if let Err((operand, e)) = recheck(az, &mut staged) {
        let path = staged.iter().find(|s| s.plan.operand == operand).map_or_else(String::new, |s| s.original.as_str().to_string());
        note_refusals(reg, ctx, scope, &[Refused { operand: operand.clone(), path, code: e.code() }]);
        return Err(abandon(reg, staged, &operand, &e));
    }
    if let Some(flag) = crate::fault_arg!(ctx.fault.as_deref(), "rm_wait_before_deleting:") {
        wait_for(flag);
    }
    let trees: Vec<Vec<Identity>> = staged.iter().map(Staged::tree).collect();
    let (mut deleting, mut moving) = (Vec::new(), Vec::new());
    for (s, tree) in staged.iter().zip(&trees) {
        let item = Deleting {
            id: &s.id,
            tree: tree.clone(),
            ancestors: &s.plan.ancestors,
            path: s.original.as_str(),
        };
        if s.trashed { moving.push(item) } else { deleting.push(item) }
    }
    if let Err(e) = reg.commit_removals(&deleting, &moving) {
        return Err(abandon(reg, staged, SUBJECT, &e));
    }
    if crate::fault_is!(ctx.fault.as_deref(), "rm_after_deleting") {
        std::process::exit(71);
    }
    if let Some(flag) = crate::fault_arg!(ctx.fault.as_deref(), "rm_wait_for_go:") {
        wait_for(flag);
    }

    let (mut out, mut remaining) = (String::new(), Vec::new());
    for (s, tree) in staged.iter().zip(trees) {
        if s.trashed {
            out.push_str(&format!("trashed {} as {}\n", escape(s.original.as_str()), s.id));
            continue;
        }
        let mut allowed: HashSet<Identity> = tree.into_iter().collect();
        allowed.retain(|i| !az.protect.is_protected(i));
        match detach::delete_tree(&s.detached, s.plan.target.kind, &allowed) {
            Ok(()) => {
                if let Err(e) = reg.delete_trash(&s.id) {
                    remaining.push(format!("{} (its record could not be deleted: {})", escape(s.detached.as_str()), e.message()));
                }
                out.push_str(&format!("removed {}\n", escape(s.original.as_str())));
            }
            Err(e) => remaining.push(format!("{} ({})", escape(s.detached.as_str()), e.message())),
        }
    }
    if remaining.is_empty() {
        return Ok(out);
    }
    let mut f = Failure::internal(
        SUBJECT,
        &MoiraError::new(
            Code::Partial,
            format!("not everything was removed; what remains is listed, and the next `moira rm` finishes it: {}", remaining.join("; ")),
        ),
    );
    f.stdout = out;
    Err(f)
}

/// Records the intent, then detaches the target by handle.
fn stage(reg: &mut Registry, ctx: &Context, scope: &str, mut plan: Plan) -> Result<Staged, MoiraError> {
    let original = plan.target.final_path.clone();
    let parent_path = original
        .parent()
        .ok_or_else(|| MoiraError::new(Code::Protected, "a volume root is never removed"))?;
    let parent = identity::open(&parent_path)?;
    let owner_start = detach::own_start()?;
    let fixed = crate::fault_arg!(ctx.fault.as_deref(), "rm_fixed_id:")
        .filter(|id| id.len() == 16 && id.bytes().all(|b| ALPHABET.contains(&b)));
    let id = match fixed {
        Some(fixed) => fixed.to_string(),
        None => random_id()?,
    };
    // A trash-mode target goes under the trash, as `<id>`. A deletion-mode one
    // waits in a registered trash that still holds, otherwise beside its place.
    let existing = match (&plan.keep, &plan.into_trash) {
        (None, Some(site)) => trash::ensure(reg, site, ctx.fault.as_deref()).ok(),
        _ => None,
    };
    let into_trash = existing.is_some();
    if let (true, Some(dir)) = (crate::fault_is!(ctx.fault.as_deref(), "rm_replace_trash_late"), &existing) {
        let _ = std::fs::rename(dir.path.to_extended(), format!("{}.swapped", dir.path.to_extended()));
        let _ = std::fs::create_dir(dir.path.to_extended());
    }
    let (dest_path, dest, name, state, trash_dir, purge_after) = match (&plan.keep, existing) {
        (None, Some(dir)) => (dir.path, dir.identity, id.clone(), TrashState::Staged, dir.identity, ctx.now),
        (None, None) => (
            parent_path.clone(),
            parent.identity,
            format!("{DETACHED_PREFIX}{id}"),
            TrashState::Staged,
            plan.target.identity,
            ctx.now,
        ),
        (Some(keep), _) => {
            let dir = trash::ensure(reg, &keep.site, ctx.fault.as_deref())?;
            (dir.path, dir.identity, id.clone(), TrashState::Intent, dir.identity, ctx.now + keep.secs)
        }
    };
    let detached = dest_path.join_trusted(&name);
    reg.insert_trash(&TrashRow {
        id: id.clone(),
        trash_dir,
        object: plan.target.identity,
        original_path: original.as_str().to_string(),
        parent: parent.identity,
        scope: scope.to_string(),
        state,
        created_at: ctx.now,
        purge_after,
        owner_pid: Some(i64::from(std::process::id())),
        owner_start: Some(owner_start),
        entry_count: Some(plan.entries.len() as i64),
    })?;
    if let Err(e) = detach::rename_into(&original, &plan.target.identity, &dest_path, &dest, &name) {
        let _ = reg.delete_trash(&id);
        // A trash that stopped holding is never a reason to refuse a deletion-mode operand.
        if into_trash && e.code() == Code::Changed {
            plan.into_trash = None;
            return stage(reg, ctx, scope, plan);
        }
        return Err(e);
    }
    Ok(Staged {
        trashed: plan.keep.is_some(),
        plan,
        id,
        original,
        detached,
        parent_path,
        parent: parent.identity,
        entries: Vec::new(),
    })
}

/// A test stands in for a process that acts between the checks and the removal.
pub(crate) fn wait_for(flag: &str) {
    for _ in 0..1200 {
        if Path::new(flag).exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::process::exit(72);
}

/// The authorization of the tree, run again on what was detached.
fn recheck(az: &Az, staged: &mut [Staged]) -> Result<(), (String, MoiraError)> {
    for s in staged.iter_mut() {
        let op = || s.plan.operand.clone();
        let found = identity::open(&s.detached).map_err(|e| (op(), e))?;
        if found.identity != s.plan.target.identity {
            return Err((
                op(),
                MoiraError::new(Code::Changed, format!("{} is not the detached object", escape(s.detached.as_str()))),
            ));
        }
        let entries = walk::walk(&found, &Limits::default()).map_err(|e| (op(), e))?;
        check_tree(az, &s.plan.right, &entries, false).map_err(|e| (op(), e))?;
        s.entries = entries;
    }
    let trees: Vec<_> = staged.iter().map(|s| (&s.plan.right, s.plan.target.identity, s.entries.as_slice())).collect();
    check_moved_in(&trees).map_err(|(n, e)| (staged[n].plan.operand.clone(), e))
}

/// Puts every detached target back. Nothing has been removed yet, and every
/// row is still `staged`.
fn abandon(reg: &mut Registry, staged: Vec<Staged>, operand: &str, cause: &MoiraError) -> Failure {
    let mut stuck = Vec::new();
    for s in staged.into_iter().rev() {
        let name = s.original.file_name().unwrap_or_default();
        match detach::rename_into(&s.detached, &s.plan.target.identity, &s.parent_path, &s.parent, name) {
            Ok(()) => {
                let _ = reg.delete_trash(&s.id);
            }
            Err(e) => stuck.push(format!("{} ({})", escape(s.detached.as_str()), e.message())),
        }
    }
    if stuck.is_empty() {
        return Failure::refused(operand, cause);
    }
    Failure::internal(
        operand,
        &MoiraError::new(
            Code::Partial,
            format!(
                "{}; these could not be put back and stay detached, with a record that the next `moira rm` uses to put them back once this process is gone: {}",
                cause.message(),
                stuck.join("; ")
            ),
        ),
    )
}

/// Rows whose owner has exited. An `intent` or `staged` row is put back, a
/// `deleting` one is finished; nothing is ever committed. A row that cannot be
/// settled stays: a `deleting` one is reported each time, an `intent` or
/// `staged` one that a person has to look at is marked stuck and listed in one
/// line. The flag tells whether any row was settled.
pub(crate) fn recover(reg: &mut Registry, protect: &ProtectSet) -> Result<(Vec<String>, bool), MoiraError> {
    let (mut warnings, mut settled) = (Vec::new(), false);
    let revocations = reg.revocations()?;
    let notes = reg.trash_notes()?;
    let mut stuck: Vec<String> = Vec::new();
    for row in reg.trash_rows()? {
        let (Some(pid), Some(start)) = (row.owner_pid, row.owner_start) else { continue };
        if !matches!(row.state, TrashState::Intent | TrashState::Staged | TrashState::Deleting)
            || !detach::process_gone(pid, start)
        {
            continue;
        }
        if trash::is_stuck(&row, &notes) {
            stuck.push(escape(&row.id));
            continue;
        }
        match recover_row(reg, protect, &revocations, &row) {
            Ok(Step::Done) => settled = true,
            Ok(Step::Stuck(why)) => match reg.mark_stuck(&row, &why) {
                Ok(()) => stuck.push(escape(&row.id)),
                Err(e) => warnings.push(format!("moira: warning: trash entry {} could not be marked stuck ({why}): {}\n", escape(&row.id), e.message())),
            },
            Err(why) => warnings.push(format!(
                "moira: warning: trash entry {} was left as it is: {why}\n",
                escape(&row.id)
            )),
        }
    }
    if !stuck.is_empty() {
        warnings.push(format!(
            "moira: warning: stuck trash entries, left as they are until the operator acts: {}; \
             `moira trash ls` shows why, `moira trash restore <id>` handles one\n",
            stuck.join(", ")
        ));
    }
    Ok((warnings, settled))
}

enum Step {
    Done,
    /// Recovery cannot put the row back; the reason is noted on it.
    Stuck(String),
}

fn recover_row(reg: &mut Registry, protect: &ProtectSet, revocations: &[Revocation], row: &TrashRow) -> Result<Step, String> {
    if row.state == TrashState::Deleting {
        finish_deleting(reg, protect, revocations, row).map(|()| Step::Done)
    } else {
        put_back(reg, row)
    }
}

/// An `intent` or `staged` entry goes back to its original name, wherever it
/// lies. Absent, the rename never happened or was undone, and the row goes.
/// The trash being out of reach or the rename being refused leaves the row for
/// the next call; another object, or a place that is not as recorded, makes it stuck.
fn put_back(reg: &mut Registry, row: &TrashRow) -> Result<Step, String> {
    let text = |e: MoiraError| e.to_string();
    let original = path::normalize(&row.original_path, Path::new(r"C:\")).map_err(|e| e.to_string())?;
    let parent = original.parent().ok_or("the recorded place has no parent")?;
    let entry = trash::entry_place(row, &original)
        .map_err(text)?
        .ok_or("the trash cannot be found by its identity; the next call tries again")?;
    match std::fs::symlink_metadata(entry.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            reg.delete_trash(&row.id).map_err(text)?;
            return Ok(Step::Done);
        }
        Err(e) => return Err(e.to_string()),
    }
    if identity::open(&entry).map_err(text)?.identity != row.object {
        return Ok(Step::Stuck("the entry holds another object than the one recorded".into()));
    }
    match std::fs::symlink_metadata(parent.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Step::Stuck("its original parent is missing".into())),
        Err(e) => return Err(e.to_string()),
    }
    if let Err(e) = input_chain::check(&parent) {
        return Ok(Step::Stuck(format!("its original parent is not reached by a plain path: {}", e.message())));
    }
    if identity::open(&parent).map_err(text)?.identity != row.parent {
        return Ok(Step::Stuck("its original parent was replaced by another folder".into()));
    }
    match std::fs::symlink_metadata(original.to_extended()) {
        Ok(_) => return Ok(Step::Stuck("the original path is occupied".into())),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let name = original.file_name().ok_or("the recorded place has no name")?;
    detach::rename_into(&entry, &row.object, &parent, &row.parent, name).map_err(text)?;
    reg.delete_trash(&row.id).map_err(text)?;
    Ok(Step::Done)
}

/// A `deleting` row deletes only the objects its record lists; anything else
/// found under it, a protected object included, stops the recovery before
/// anything is deleted.
fn finish_deleting(reg: &mut Registry, protect: &ProtectSet, revocations: &[Revocation], row: &TrashRow) -> Result<(), String> {
    let text = |e: MoiraError| e.to_string();
    let original = path::normalize(&row.original_path, Path::new(r"C:\")).map_err(|e| e.to_string())?;
    let detached = trash::entry_place(row, &original)
        .map_err(text)?
        .ok_or("the trash cannot be found by its identity; the next call tries again")?;
    match std::fs::symlink_metadata(detached.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return reg.delete_trash(&row.id).map_err(text),
        Err(e) => return Err(e.to_string()),
    }
    let found = identity::open(&detached).map_err(text)?;
    if found.identity != row.object {
        return Err("the detached object is not the recorded one".into());
    }
    let mut allowed: HashSet<Identity> = reg.trash_entries(&row.id).map_err(text)?.into_iter().collect();
    let entries = walk::walk(&found, &Limits::default()).map_err(text)?;
    if let Some(e) = entries.iter().find(|e| e.reparse_tag.is_some()) {
        return Err(format!("{} is a junction or a link", escape(e.path.as_str())));
    }
    // The row's own placeholder makes the root a `TrashDir`; any other kind is a different protected object.
    if protect.kind_of(&found.identity).is_some_and(|k| k != ProtectedKind::TrashDir) {
        return Err("the detached folder is a protected object".into());
    }
    let ids: Vec<Identity> = once(found.identity).chain(entries.iter().map(|e| e.identity)).collect();
    if let Some(v) = guards::covering_revocation(revocations, &ids, &row.original_path, &|_| false)
        .or_else(|| revocations.iter().find(|v| guards::path_within(&row.original_path, &v.path)))
    {
        return Err(format!("it is covered by the revocation of {}", escape(&v.path)));
    }
    if let Some(h) = protect.contains_protected(&entries).first() {
        return Err(format!("{} is a protected object", escape(h.path.as_str())));
    }
    if let Some(e) = entries.iter().find(|e| !allowed.contains(&e.identity)) {
        return Err(format!("{} is not among the objects that were being removed", escape(e.path.as_str())));
    }
    // The row's own placeholder (a row beside its place stores its object as its trash) is the one protected object that may go.
    allowed.retain(|i| protect.kind_of(i).is_none() || (row.trash_dir == row.object && *i == row.object));
    detach::delete_tree(&detached, found.kind, &allowed).map_err(text)?;
    reg.delete_trash(&row.id).map_err(text)
}
