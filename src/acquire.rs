//! The acquisition rule of the observer: what a write tool changed on the disk
//! between its Pre and its Post, and the folder that change gives a right on.
//! Every fact comes from moira's own reading of the disk. The hook payload only
//! names the path to look at: it can be forged from a tool call, so it never
//! stands for a change.

use std::os::windows::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;

use crate::ancestry;
use crate::candidates::Role;
use crate::config::{self, Config, Mode};
use crate::error::{escape, Code, MoiraError};
use crate::guards;
use crate::identity::{self, Identity, Kind, Resolved};
use crate::input_chain;
use crate::path::{self, WinPath};
use crate::protect::ProtectSet;
use crate::registry::Revocation;
use crate::trash::DETACHED_PREFIX;

fn fail(msg: impl Into<String>) -> MoiraError {
    MoiraError::new(Code::Path, msg)
}

/// What identifies a file's content for this rule. The identity is in hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileState {
    pub identity: String,
    pub size: u64,
    pub mtime: u64,
}

/// The highest folder on the declared path that did not exist at the Pre, and
/// the existing folder (identity in hex) it would appear in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Absent {
    pub path: String,
    pub parent: String,
}

/// What the Pre measured. `file` is `None` when the declared file did not exist,
/// and `absent` is `None` when it did. When the file is the first absent
/// object, `absent.path` is the file itself. `parent` is the identity (hex) of
/// the folder holding the file, whenever that folder existed. `opened` is the
/// instant of the Pre in file system ticks, read from the clock that stamps
/// creation dates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub target: String,
    pub file: Option<FileState>,
    pub absent: Option<Absent>,
    pub parent: Option<String>,
    pub opened: u64,
}

/// The coarse system clock, which is the one NTFS stamps creation dates with:
/// a precise reading can run ahead of the date of an object made just after it.
pub fn now_filetime() -> u64 {
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// The drive of a canonical path is a network drive: reading it can take
/// longer than a whole call may spend, so a candidate there is not looked at.
pub fn on_remote_drive(path: &str) -> bool {
    const DRIVE_REMOTE: u32 = 4;
    let Some(letter) = path.chars().next().filter(char::is_ascii_alphabetic) else { return false };
    let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
}

/// The new folder as the Post found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    /// Creation time in file system ticks.
    pub creation: u64,
}

/// What the Post measured of the objects the Pre noted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measure {
    pub file: Option<FileState>,
    pub created: Option<Created>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Nothing,
    /// The highest folder created between the Pre and the Post.
    Creation(String),
    /// The folder that holds a file written between the Pre and the Post.
    Modification(String),
}

fn hex(id: &Identity) -> String {
    id.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// A payload path is trusted only when it is already the canonical Windows form
/// of itself: absolute, backslashes, no `.` or `..`, no `\\?\` prefix, no
/// trailing dot or separator.
pub fn declared(text: &str) -> Result<WinPath, MoiraError> {
    let wp = path::normalize(text, Path::new(r"C:\")).map_err(MoiraError::from)?;
    if !wp.as_str().eq_ignore_ascii_case(text) {
        return Err(fail(format!("the payload path {} is not in canonical form", escape(text))));
    }
    Ok(wp)
}

/// The canonical final path of a payload working directory.
pub fn canonical_folder(text: &str) -> Result<WinPath, MoiraError> {
    let wp = declared(text)?;
    Ok(plain_folder(&wp)?.final_path)
}

fn absent_kind(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
}

fn read_err(p: &WinPath, e: &std::io::Error) -> MoiraError {
    MoiraError::new(Code::Io, format!("cannot examine {}: {}", escape(p.as_str()), escape(&e.to_string())))
}

fn plain_folder(p: &WinPath) -> Result<Resolved, MoiraError> {
    input_chain::check(p)?;
    let r = identity::open(p)?;
    if r.kind != Kind::Directory || r.reparse_tag.is_some() {
        return Err(fail(format!("{} is not a plain folder", escape(p.as_str()))));
    }
    Ok(r)
}

fn file_state(p: &WinPath) -> Result<Option<FileState>, MoiraError> {
    let meta = match std::fs::symlink_metadata(p.to_extended()) {
        Ok(m) => m,
        Err(e) if absent_kind(&e) => return Ok(None),
        Err(e) => return Err(read_err(p, &e)),
    };
    input_chain::check(p)?;
    let r = identity::open(p)?;
    if r.kind != Kind::File || r.reparse_tag.is_some() {
        return Err(fail(format!("{} is not a plain file", escape(p.as_str()))));
    }
    Ok(Some(FileState {
        identity: hex(&r.identity),
        size: meta.file_size(),
        mtime: meta.last_write_time(),
    }))
}

/// The Pre reading. Anything unusual on the path is an error: no snapshot, no
/// right later.
pub fn snapshot(text: &str, opened: u64) -> Result<Snapshot, MoiraError> {
    let wp = declared(text)?;
    if wp.is_root() {
        return Err(fail("the payload path is a volume root"));
    }
    let prefixes = wp.prefixes();
    let mut first_absent = None;
    for (i, p) in prefixes.iter().enumerate() {
        match std::fs::symlink_metadata(p.to_extended()) {
            Ok(_) => {}
            Err(e) if absent_kind(&e) => {
                first_absent = Some(i);
                break;
            }
            Err(e) => return Err(read_err(p, &e)),
        }
    }
    let target = wp.as_str().to_string();
    match first_absent {
        None => {
            let file = file_state(&wp)?.ok_or_else(|| fail("the declared file vanished while it was examined"))?;
            let holder = plain_folder(&prefixes[prefixes.len() - 2])?;
            Ok(Snapshot { target, file: Some(file), absent: None, parent: Some(hex(&holder.identity)), opened })
        }
        Some(0) => Err(fail("the volume of the payload path does not exist")),
        Some(i) => {
            let parent = plain_folder(&prefixes[i - 1])?;
            let holds_the_file = i == prefixes.len() - 1;
            Ok(Snapshot {
                target,
                file: None,
                absent: Some(Absent { path: prefixes[i].as_str().to_string(), parent: hex(&parent.identity) }),
                parent: holds_the_file.then(|| hex(&parent.identity)),
                opened,
            })
        }
    }
}

/// The Post reading of the objects the Pre noted.
pub fn measure(snap: &Snapshot) -> Result<Measure, MoiraError> {
    let target = declared(&snap.target)?;
    if let Some(noted) = &snap.parent {
        let holder = target.parent().ok_or_else(|| fail("the declared file has no parent"))?;
        if hex(&plain_folder(&holder)?.identity) != *noted {
            return Err(fail(format!(
                "the folder holding {} is no longer the one seen at the Pre",
                escape(target.as_str())
            )));
        }
    }
    let file = file_state(&target)?;
    let created = match &snap.absent {
        Some(a) if a.path != snap.target => created_folder(a)?,
        _ => None,
    };
    Ok(Measure { file, created })
}

fn created_folder(a: &Absent) -> Result<Option<Created>, MoiraError> {
    let wp = declared(&a.path)?;
    let meta = match std::fs::symlink_metadata(wp.to_extended()) {
        Ok(m) => m,
        Err(e) if absent_kind(&e) => return Ok(None),
        Err(e) => return Err(read_err(&wp, &e)),
    };
    plain_folder(&wp)?;
    let parent = wp.parent().ok_or_else(|| fail("a new folder has no parent"))?;
    if hex(&plain_folder(&parent)?.identity) != a.parent {
        return Err(fail(format!(
            "the folder that was to hold {} at the Pre is no longer the one that does",
            escape(wp.as_str())
        )));
    }
    Ok(Some(Created { creation: meta.creation_time() }))
}

/// The pure decision. A new folder whose creation time predates the Pre
/// arrived by a rename, which keeps the date: it is no creation, and nothing
/// under it is granted. A creation also needs the declared file to be there:
/// a folder another process made, with nothing of the tool's in it, is not
/// the tool's.
pub fn decide(snap: &Snapshot, after: &Measure) -> Decision {
    if let Some(a) = &snap.absent {
        if a.path != snap.target {
            return match &after.created {
                Some(c) if c.creation >= snap.opened && after.file.is_some() => Decision::Creation(a.path.clone()),
                _ => Decision::Nothing,
            };
        }
    }
    let changed = match (&snap.file, &after.file) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(before), Some(now)) => before != now,
    };
    if !changed {
        return Decision::Nothing;
    }
    match declared(&snap.target).ok().and_then(|t| t.parent()) {
        Some(folder) => Decision::Modification(folder.as_str().to_string()),
        None => Decision::Nothing,
    }
}

/// The folder holding the observed file and the identity of that folder and of
/// each of its ancestors, nearest first, all read by handle. A path through a
/// link, an ancestor that is itself a reparse point, or a folder that is not
/// the one the Pre noted, is an error.
pub fn holder_chain(snap: &Snapshot) -> Result<(WinPath, Vec<Identity>), MoiraError> {
    let holder = declared(&snap.target)?.parent().ok_or_else(|| fail("the observed file has no parent"))?;
    let folder = plain_folder(&holder)?;
    if snap.parent.as_deref().is_some_and(|noted| hex(&folder.identity) != noted) {
        return Err(fail(format!(
            "the folder holding {} is no longer the one seen at the Pre",
            escape(snap.target.as_str())
        )));
    }
    chain_of(folder)
}

fn chain_of(folder: Resolved) -> Result<(WinPath, Vec<Identity>), MoiraError> {
    let chain = ancestry::chain(&folder.final_path)?;
    if chain.iter().any(|r| r.reparse_tag.is_some()) {
        return Err(fail(format!("{} has an ancestor that is a reparse point", escape(folder.final_path.as_str()))));
    }
    let ids = std::iter::once(&folder).chain(&chain).map(|r| r.identity).collect();
    Ok((folder.final_path, ids))
}

/// What the Post measured of a candidate a shell command named. Unlike a file
/// a write tool declared, the candidate may have come out as a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateMeasure {
    pub measure: Measure,
    /// The candidate itself is a plain folder now.
    pub folder: bool,
}

/// [`measure`] for a candidate that may be a folder. A candidate that was not
/// absent at the Pre and is a folder now is no creation: it measures nothing.
pub fn measure_candidate(snap: &Snapshot) -> Result<CandidateMeasure, MoiraError> {
    let target = declared(&snap.target)?;
    let is_folder = std::fs::symlink_metadata(target.to_extended()).is_ok_and(|m| m.file_type().is_dir());
    if !is_folder {
        return Ok(CandidateMeasure { measure: measure(snap)?, folder: false });
    }
    let now = plain_folder(&target)?;
    if let Some(noted) = &snap.parent {
        let holder = target.parent().ok_or_else(|| fail("the candidate has no parent"))?;
        if hex(&plain_folder(&holder)?.identity) != *noted {
            return Err(fail(format!(
                "the folder holding {} is no longer the one seen at the Pre",
                escape(target.as_str())
            )));
        }
    }
    let Some(a) = &snap.absent else {
        return Ok(CandidateMeasure { measure: Measure { file: None, created: None }, folder: true });
    };
    let created = created_folder(a)?;
    let file = (a.path != snap.target).then(|| FileState { identity: hex(&now.identity), size: 0, mtime: 0 });
    Ok(CandidateMeasure { measure: Measure { file, created }, folder: true })
}

/// [`decide`] for a candidate: a folder that appeared at the candidate path
/// itself is a creation of that folder. A candidate a move verb named decides
/// nothing: across volumes a move leaves a fresh creation date, so a folder
/// that appeared there cannot be told from a creation.
pub fn decide_candidate(snap: &Snapshot, after: &CandidateMeasure, role: Role) -> Decision {
    if role.moved || role.read {
        return Decision::Nothing;
    }
    if after.folder {
        if let Some(a) = &snap.absent {
            if a.path == snap.target {
                return match &after.measure.created {
                    Some(c) if c.creation >= snap.opened => Decision::Creation(a.path.clone()),
                    _ => Decision::Nothing,
                };
            }
        }
    }
    match decide(snap, &after.measure) {
        Decision::Modification(_) if !role.writer => Decision::Nothing,
        d => d,
    }
}

/// [`holder_chain`] for a candidate: when the candidate came out as a folder,
/// its own identity heads the chain, so a right on it can be granted.
pub fn candidate_chain(snap: &Snapshot, folder: bool) -> Result<(WinPath, Vec<Identity>), MoiraError> {
    if !folder {
        return holder_chain(snap);
    }
    chain_of(plain_folder(&declared(&snap.target)?)?)
}

/// The Pre side of a folder that a flat reading found new in `holder`: it was
/// absent from there at `opened`. Its creation date is checked by the reader.
pub fn appeared_snapshot(path: &str, holder: &Identity, opened: u64) -> Snapshot {
    Snapshot {
        target: path.to_string(),
        file: None,
        absent: Some(Absent { path: path.to_string(), parent: hex(holder) }),
        parent: None,
        opened,
    }
}

/// A snapshot that only names `path`, for what a decision reports it by.
pub fn named_snapshot(path: &str, opened: u64) -> Snapshot {
    Snapshot { target: path.to_string(), file: None, absent: None, parent: None, opened }
}

/// The folder at `path` and its physical ancestors, nearest first: the
/// identities a right covering the folder is looked for on.
pub fn folder_chain(path: &str) -> Result<(WinPath, Vec<Identity>), MoiraError> {
    chain_of(plain_folder(&declared(path)?)?)
}

/// The folder a decision gives a right on, once the location mode and every
/// protection have been applied; `None` grants nothing. Read only.
pub fn resolve_unit(
    decision: &Decision,
    config: &Config,
    protect: &ProtectSet,
    revocations: &[Revocation],
) -> Result<Option<Resolved>, MoiraError> {
    let (folder, creation) = match decision {
        Decision::Nothing => return Ok(None),
        Decision::Creation(p) => (p, true),
        Decision::Modification(p) => (p, false),
    };
    let wp = declared(folder)?;
    let unit = plain_folder(&wp)?;
    let chain = ancestry::chain(&unit.final_path)?;
    if chain.is_empty() {
        return Ok(None);
    }
    let shown = unit.final_path.as_str();
    let named_off_limits = shown
        .split('\\')
        .any(|c| ProtectSet::is_git_name(c) || c.to_ascii_lowercase().starts_with(DETACHED_PREFIX));
    if named_off_limits || ProtectSet::has_trash_name(&unit.final_path) {
        return Ok(None);
    }
    if protect.check_target(&unit, &chain).is_some() {
        return Ok(None);
    }
    if !creation {
        let git = unit.final_path.join_trusted(".git");
        match std::fs::symlink_metadata(git.to_extended()) {
            Ok(_) => return Ok(None),
            Err(e) if absent_kind(&e) => {}
            Err(e) => return Err(read_err(&git, &e)),
        }
    }
    if config.locations.iter().any(|l| l.link.identity == unit.identity || l.target.identity == unit.identity) {
        return Ok(None);
    }
    let mode = config::select(config, &chain, &unit).mode;
    let allowed = if creation { mode != Mode::Protected } else { mode == Mode::Touched };
    if !allowed {
        return Ok(None);
    }
    let ids: Vec<Identity> = std::iter::once(&unit).chain(&chain).map(|r| r.identity).collect();
    if guards::covering_revocation(revocations, &ids, shown, &|_| false).is_some() {
        return Ok(None);
    }
    Ok(Some(unit))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENED: u64 = 1_000;

    fn file(tag: &str, size: u64, mtime: u64) -> FileState {
        FileState { identity: tag.into(), size, mtime }
    }

    fn snap(file: Option<FileState>, absent: Option<(&str, &str)>) -> Snapshot {
        Snapshot {
            target: r"C:\r\n\f.txt".into(),
            file,
            absent: absent.map(|(path, parent)| Absent { path: path.into(), parent: parent.into() }),
            parent: None,
            opened: OPENED,
        }
    }

    const TICKS_PER_SECOND: u64 = 10_000_000;

    fn after(file: Option<FileState>, created: Option<u64>) -> Measure {
        Measure { file, created: created.map(|creation| Created { creation }) }
    }

    #[test]
    fn a_new_ancestor_with_a_creation_time_since_the_opening_is_a_creation_of_the_highest_one() {
        let s = snap(None, Some((r"C:\r\n", "p")));
        let a = after(Some(file("x", 1, 5)), Some(OPENED));
        assert_eq!(decide(&s, &a), Decision::Creation(r"C:\r\n".into()));
    }

    #[test]
    fn a_folder_that_appeared_with_an_older_creation_time_grants_nothing() {
        let s = snap(None, Some((r"C:\r\n", "p")));
        let a = after(Some(file("x", 1, 5)), Some(OPENED - 1));
        assert_eq!(decide(&s, &a), Decision::Nothing);
    }

    #[test]
    fn the_pre_is_compared_at_the_tick_not_at_the_second() {
        let pre = 100 * TICKS_PER_SECOND + TICKS_PER_SECOND / 2;
        let mut s = snap(None, Some((r"C:\r\n", "p")));
        s.opened = pre;
        let made = |creation| after(Some(file("x", 1, 5)), Some(creation));
        assert_eq!(decide(&s, &made(pre - TICKS_PER_SECOND / 2)), Decision::Nothing, "half a second before the Pre");
        assert_eq!(decide(&s, &made(pre - 1)), Decision::Nothing);
        assert_eq!(decide(&s, &made(pre)), Decision::Creation(r"C:\r\n".into()));
    }

    #[test]
    fn a_new_folder_without_the_declared_file_is_not_a_creation_of_the_tool() {
        let s = snap(None, Some((r"C:\r\n", "p")));
        assert_eq!(decide(&s, &after(None, Some(OPENED))), Decision::Nothing);
    }

    #[test]
    fn an_ancestor_that_is_still_absent_grants_nothing() {
        let s = snap(None, Some((r"C:\r\n", "p")));
        assert_eq!(decide(&s, &after(None, None)), Decision::Nothing);
    }

    #[test]
    fn a_file_new_in_an_existing_folder_is_a_modification_of_its_folder() {
        let s = snap(None, Some((r"C:\r\n\f.txt", "p")));
        assert_eq!(decide(&s, &after(Some(file("x", 1, 5)), None)), Decision::Modification(r"C:\r\n".into()));
        assert_eq!(decide(&s, &after(None, None)), Decision::Nothing);
    }

    #[test]
    fn a_change_of_identity_size_or_time_is_a_modification_and_no_change_is_nothing() {
        let before = file("a", 10, 100);
        let s = snap(Some(before.clone()), None);
        for changed in [file("b", 10, 100), file("a", 11, 100), file("a", 10, 101)] {
            assert_eq!(decide(&s, &after(Some(changed), None)), Decision::Modification(r"C:\r\n".into()));
        }
        assert_eq!(decide(&s, &after(Some(before), None)), Decision::Nothing);
        assert_eq!(decide(&s, &after(None, None)), Decision::Nothing);
    }

    #[test]
    fn only_a_canonical_payload_path_is_declared() {
        for ok in [r"C:\a\b.txt", r"c:\a\b.txt"] {
            assert!(declared(ok).is_ok(), "{ok}");
        }
        for bad in [
            "b.txt",
            r"C:\a\..\b.txt",
            r"C:\a\.\b.txt",
            r"\\?\C:\a\b.txt",
            r"C:\a\b.",
            r"C:\a\\b.txt",
            r"C:\a\b\",
            "C:/a/b.txt",
            "/c/a/b.txt",
            "",
        ] {
            assert!(declared(bad).is_err(), "{bad}");
        }
    }

    fn temp() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let r = identity::open(&path::normalize(d.path().to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap();
        let root = std::path::PathBuf::from(r.final_path.as_str());
        (d, root)
    }

    #[test]
    fn a_snapshot_names_the_highest_absent_folder_and_the_measure_sees_it_appear() {
        let (_d, root) = temp();
        let target = root.join("a").join("b").join("c.txt");
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        let absent = s.absent.clone().unwrap();
        assert_eq!(absent.path, root.join("a").to_str().unwrap());
        assert!(s.file.is_none());
        assert_eq!(measure(&s).unwrap(), Measure { file: None, created: None });
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "x").unwrap();
        let m = measure(&s).unwrap();
        assert!(m.file.is_some() && m.created.is_some());
        assert_eq!(decide(&s, &m), Decision::Creation(absent.path));
    }

    #[test]
    fn the_folder_holding_the_file_is_noted_at_the_pre_and_a_replacement_is_refused_at_the_post() {
        let (_d, root) = temp();
        let target = root.join("d").join("f.txt");
        put_file(&target);
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        assert!(s.parent.is_some());
        std::fs::rename(root.join("d"), root.join("old")).unwrap();
        put_file(&target);
        assert!(measure(&s).is_err());
    }

    #[test]
    fn the_holder_chain_refuses_a_folder_other_than_the_one_the_pre_noted() {
        let (_d, root) = temp();
        let target = root.join("d").join("f.txt");
        put_file(&target);
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        let (holder, ids) = holder_chain(&s).unwrap();
        assert_eq!(holder.as_str(), root.join("d").to_str().unwrap());
        assert_eq!(hex(&ids[0]), s.parent.clone().unwrap());
        std::fs::rename(root.join("d"), root.join("old")).unwrap();
        put_file(&target);
        assert!(holder_chain(&s).is_err());
    }

    fn put_file(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x").unwrap();
    }

    #[test]
    fn a_snapshot_of_an_existing_file_sees_a_rewrite() {
        let (_d, root) = temp();
        let target = root.join("f.txt");
        std::fs::write(&target, "one").unwrap();
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        assert!(s.absent.is_none() && s.file.is_some());
        assert_eq!(decide(&s, &measure(&s).unwrap()), Decision::Nothing);
        std::fs::write(&target, "longer").unwrap();
        assert_eq!(decide(&s, &measure(&s).unwrap()), Decision::Modification(root.to_str().unwrap().into()));
    }

    #[test]
    fn a_folder_that_appears_at_the_candidate_path_is_a_creation_of_that_folder_with_its_own_chain() {
        let (_d, root) = temp();
        let target = root.join("out");
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        std::fs::create_dir(&target).unwrap();
        let after = measure_candidate(&s).unwrap();
        assert!(after.folder);
        assert_eq!(decide_candidate(&s, &after, Role::default()), Decision::Creation(target.to_str().unwrap().into()));
        let (holder, ids) = candidate_chain(&s, true).unwrap();
        assert_eq!(holder.as_str(), target.to_str().unwrap());
        assert_eq!(hex(&ids[0]), hex(&identity::open(&declared(target.to_str().unwrap()).unwrap()).unwrap().identity));
    }

    #[test]
    fn a_deeper_candidate_under_a_new_folder_is_a_creation_of_the_highest_one() {
        let (_d, root) = temp();
        let target = root.join("a").join("b");
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        let after = measure_candidate(&s).unwrap();
        assert_eq!(decide_candidate(&s, &after, Role::default()), Decision::Creation(root.join("a").to_str().unwrap().into()));
        let missing = snapshot(root.join("c").join("d").to_str().unwrap(), now_filetime()).unwrap();
        assert_eq!(decide_candidate(&missing, &measure_candidate(&missing).unwrap(), Role::default()), Decision::Nothing);
    }

    #[test]
    fn a_folder_that_appeared_at_a_moved_candidate_decides_nothing() {
        let (_d, root) = temp();
        let target = root.join("out");
        let s = snapshot(target.to_str().unwrap(), now_filetime()).unwrap();
        std::fs::create_dir(&target).unwrap();
        let after = measure_candidate(&s).unwrap();
        assert_eq!(decide_candidate(&s, &after, Role { moved: true, ..Role::default() }), Decision::Nothing);
        assert_ne!(decide_candidate(&s, &after, Role::default()), Decision::Nothing);
    }

    #[test]
    fn a_local_drive_is_not_remote() {
        let (_d, root) = temp();
        assert!(!on_remote_drive(root.to_str().unwrap()));
        assert!(!on_remote_drive(""));
    }

    #[test]
    fn a_candidate_that_already_is_a_folder_has_no_snapshot() {
        let (_d, root) = temp();
        std::fs::create_dir(root.join("there")).unwrap();
        assert!(snapshot(root.join("there").to_str().unwrap(), now_filetime()).is_err());
    }

    #[test]
    fn a_folder_that_replaces_a_file_candidate_measures_nothing() {
        let (_d, root) = temp();
        let file = root.join("f");
        std::fs::write(&file, "x").unwrap();
        let s = snapshot(file.to_str().unwrap(), now_filetime()).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(decide_candidate(&s, &measure_candidate(&s).unwrap(), Role::default()), Decision::Nothing);
    }

    #[test]
    fn a_snapshot_refuses_a_folder_a_volume_root_and_a_file_in_the_way() {
        let (_d, root) = temp();
        assert!(snapshot(root.to_str().unwrap(), now_filetime()).is_err());
        assert!(snapshot(r"C:\", now_filetime()).is_err());
        let file = root.join("plain.txt");
        std::fs::write(&file, "x").unwrap();
        assert!(snapshot(file.join("inside").to_str().unwrap(), now_filetime()).is_err());
    }
}
