use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

use crate::ancestry::ChainCache;
use crate::config::{Applies, Config, Mode};
use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Identity, Resolved};
use crate::path::{self, WinPath};
use crate::paths::Dirs;
use crate::registry::{Registry, ScopeRow};
use crate::walk::Entry;

const DRIVE_FIXED: u32 = 3;

/// A root is opened only if `GetDriveTypeW` calls it fixed, so that an empty
/// reader or a disconnected share is never touched; the handle then has the
/// final say.
fn worth_opening(drive_type: u32) -> bool {
    drive_type == DRIVE_FIXED
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectedKind {
    VolumeRoot,
    Location,
    ConfigDir,
    DbDir,
    Executable,
    ClaudeSettings,
    ClaudeHooks,
    MainRepoRoot,
    GitCommonDir,
    TrashDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The target is itself a protected object.
    Protected(ProtectedKind),
    /// The target is a physical ancestor of a protected object.
    AncestorOfProtected,
    /// A proper ancestor of the target is the root of a protected tree.
    UnderTree,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub path: WinPath,
    pub kind: ProtectedKind,
}

/// Protected identities, held in memory and compared by identity only. A
/// protected link is stored under two identities, the link's and its target's,
/// and the physical parents of both count as ancestors of a protected object.
#[derive(Debug, Default)]
pub struct ProtectSet {
    exact: HashMap<Identity, ProtectedKind>,
    trees: HashSet<Identity>,
    ancestors: HashSet<Identity>,
    recorded: Recorded,
}

/// The identities of the database that a build reads, to tell whether another
/// process has recorded a scope or a trash since.
#[derive(Debug, Default, PartialEq, Eq)]
struct Recorded {
    trash_dirs: Vec<Identity>,
    scopes: Vec<(Option<Identity>, Option<Identity>)>,
}

fn scope_identities(scopes: &[ScopeRow]) -> Vec<(Option<Identity>, Option<Identity>)> {
    let mut ids: Vec<_> = scopes
        .iter()
        .map(|s| (s.main_root.as_ref().map(|(id, _)| *id), s.common_dir.as_ref().map(|(id, _)| *id)))
        .collect();
    ids.sort_by_key(|(a, b)| (a.map(|i| i.to_bytes()), b.map(|i| i.to_bytes())));
    ids
}

impl ProtectSet {
    /// Whether the database still records the scopes and trashes this set was
    /// built from. A database that cannot be read counts as changed.
    pub fn is_current(&self, registry: &Registry) -> bool {
        let (Ok(scopes), Ok(mut trash_dirs)) = (registry.scopes(), registry.trash_dirs()) else { return false };
        trash_dirs.sort_by_key(Identity::to_bytes);
        let now = Recorded {
            trash_dirs,
            scopes: scope_identities(&scopes),
        };
        now == self.recorded
    }

    pub fn build(config: &Config, registry: &Registry, dirs: &Dirs) -> Result<ProtectSet, MoiraError> {
        ProtectSet::build_with(config, registry, dirs, None)
    }

    /// Like [`ProtectSet::build`], and protects as well a scope row that is
    /// resolved but not recorded yet.
    pub fn build_with(
        config: &Config,
        registry: &Registry,
        dirs: &Dirs,
        pending: Option<&ScopeRow>,
    ) -> Result<ProtectSet, MoiraError> {
        let mut set = ProtectSet::default();
        let cache = ChainCache::default();

        // What the database holds is read once, before anything else, and is
        // both what this set protects and what `is_current` compares against.
        let mut scopes = registry.scopes()?;
        let mut trash_dirs = registry.trash_dirs()?;
        trash_dirs.sort_by_key(Identity::to_bytes);
        set.recorded = Recorded {
            trash_dirs: trash_dirs.clone(),
            scopes: scope_identities(&scopes),
        };
        scopes.extend(pending.cloned());

        // Only drives that are not fixed local disks are filtered out
        // silently; a fixed volume that cannot be resolved fails the whole build.
        let mut volumes: HashMap<u64, WinPath> = HashMap::new();
        let drives = unsafe { GetLogicalDrives() };
        for letter in 'A'..='Z' {
            if drives & (1u32 << (letter as u8 - b'A')) == 0 {
                continue;
            }
            let root = WinPath::from_root(letter);
            let wide: Vec<u16> = root.as_str().encode_utf16().chain(std::iter::once(0)).collect();
            if !worth_opening(unsafe { GetDriveTypeW(wide.as_ptr()) }) {
                continue;
            }
            let Some(r) = identity::open_if_fixed(&root)? else { continue };
            volumes.insert(r.identity.volume_serial(), root);
            set.add(&cache, ProtectedKind::VolumeRoot, &r, None, false)?;
        }

        for l in &config.locations {
            let tree = l.mode == Mode::Protected && l.applies == Applies::Tree;
            set.add(&cache, ProtectedKind::Location, &l.link, Some(&l.target), tree)?;
        }

        for (dir, kind) in [(&dirs.config_dir, ProtectedKind::ConfigDir), (&dirs.db_dir, ProtectedKind::DbDir)] {
            if let Some((link, target)) = resolve_pair(dir)? {
                set.add(&cache, kind, &link, Some(&target), true)?;
            }
        }

        let exe = std::env::current_exe()
            .map_err(|e| MoiraError::new(Code::Io, format!("cannot locate the moira executable: {e}")))?;
        if let Some((link, target)) = resolve_pair(&exe)? {
            set.add(&cache, ProtectedKind::Executable, &link, Some(&target), false)?;
        }

        let claude = config.profile.join(".claude");
        if let Some((link, target)) = resolve_pair(&claude.join("settings.json"))? {
            set.add(&cache, ProtectedKind::ClaudeSettings, &link, Some(&target), false)?;
        }
        if let Some((link, target)) = resolve_pair(&claude.join("hooks"))? {
            set.add(&cache, ProtectedKind::ClaudeHooks, &link, Some(&target), true)?;
        }

        for s in scopes {
            if let Some((id, path)) = s.main_root {
                set.add_stored(&cache, ProtectedKind::MainRepoRoot, &id, false, Some(&path), &volumes)?;
            }
            if let Some((id, path)) = s.common_dir {
                set.add_stored(&cache, ProtectedKind::GitCommonDir, &id, true, Some(&path), &volumes)?;
            }
        }

        for id in trash_dirs {
            set.add_stored(&cache, ProtectedKind::TrashDir, &id, true, None, &volumes)?;
        }

        Ok(set)
    }

    /// An object known only by the identity the database stored. Its parents
    /// are found by opening it by id, so a repository moved since it was
    /// recorded is still protected, and so are the folders now above it. An
    /// object that cannot be found adds no ancestors.
    fn add_stored(
        &mut self,
        cache: &ChainCache,
        kind: ProtectedKind,
        id: &Identity,
        tree: bool,
        recorded_path: Option<&str>,
        volumes: &HashMap<u64, WinPath>,
    ) -> Result<(), MoiraError> {
        self.add_stored_with(kind, id, tree, recorded_path, volumes, &|p| cache.chain(p))
    }

    fn add_stored_with(
        &mut self,
        kind: ProtectedKind,
        id: &Identity,
        tree: bool,
        recorded_path: Option<&str>,
        volumes: &HashMap<u64, WinPath>,
        chain_of: &dyn Fn(&WinPath) -> Result<Vec<Resolved>, MoiraError>,
    ) -> Result<(), MoiraError> {
        self.exact.entry(*id).or_insert(kind);
        if tree {
            self.trees.insert(*id);
        }
        if let Some(root) = volumes.get(&id.volume_serial()) {
            let fail = |e: MoiraError| stored_failure(kind, id, recorded_path, &e);
            if let Some(found) = identity::open_by_id(root, id).map_err(fail)? {
                for a in chain_of(&found.final_path).map_err(fail)? {
                    self.ancestors.insert(a.identity);
                }
            }
        }
        Ok(())
    }

    fn add(
        &mut self,
        cache: &ChainCache,
        kind: ProtectedKind,
        link: &Resolved,
        target: Option<&Resolved>,
        tree: bool,
    ) -> Result<(), MoiraError> {
        for r in std::iter::once(link).chain(target) {
            self.exact.entry(r.identity).or_insert(kind);
            if tree {
                self.trees.insert(r.identity);
            }
            for a in cache.chain(&r.final_path)? {
                self.ancestors.insert(a.identity);
            }
        }
        Ok(())
    }

    pub fn kind_of(&self, id: &Identity) -> Option<ProtectedKind> {
        self.exact.get(id).copied()
    }

    pub fn is_protected(&self, id: &Identity) -> bool {
        self.exact.contains_key(id)
    }

    pub fn is_ancestor_of_protected(&self, id: &Identity) -> bool {
        self.ancestors.contains(id)
    }

    /// `chain` is `ancestry::chain` of the target: proper ancestors only.
    pub fn is_under_tree(&self, chain: &[Resolved]) -> bool {
        chain.iter().any(|a| self.trees.contains(&a.identity))
    }

    pub fn check_target(&self, target: &Resolved, chain: &[Resolved]) -> Option<Refusal> {
        if let Some(k) = self.kind_of(&target.identity) {
            return Some(Refusal::Protected(k));
        }
        if self.is_ancestor_of_protected(&target.identity) {
            return Some(Refusal::AncestorOfProtected);
        }
        self.is_under_tree(chain).then_some(Refusal::UnderTree)
    }

    /// Protected objects found inside a walked tree, compared by identity.
    pub fn contains_protected(&self, entries: &[Entry]) -> Vec<Hit> {
        entries
            .iter()
            .filter_map(|e| self.kind_of(&e.identity).map(|kind| Hit { path: e.path.clone(), kind }))
            .collect()
    }

    /// A `.git` entry is refused whatever its identity.
    pub fn is_git_name(name: &str) -> bool {
        name.eq_ignore_ascii_case(".git")
    }

    /// A component named like a volume's trash anywhere in `p` is refused,
    /// whether or not that trash is registered.
    pub fn has_trash_name(p: &WinPath) -> bool {
        p.as_str().split('\\').any(|c| c.eq_ignore_ascii_case(TRASH_NAME))
    }
}

pub const TRASH_NAME: &str = ".moira-trash";

/// Fails closed, naming the recorded object so the operator knows what to look at.
fn stored_failure(kind: ProtectedKind, id: &Identity, recorded_path: Option<&str>, cause: &MoiraError) -> MoiraError {
    let hex: String = id.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    MoiraError::new(
        cause.code(),
        format!(
            "cannot examine the recorded {kind:?} (recorded path {}, identity {hex}): {}; \
             its protection cannot be established and the operator must intervene",
            escape(recorded_path.unwrap_or("none recorded")),
            cause.message()
        ),
    )
}

/// Link and target identities of `p`; `None` when it does not exist, an error
/// when it exists but cannot be resolved.
fn resolve_pair(p: &Path) -> Result<Option<(Resolved, Resolved)>, MoiraError> {
    let text = p
        .to_str()
        .ok_or_else(|| MoiraError::new(Code::Path, "a protected path is not valid UTF-8"))?;
    let wp = path::normalize(text, Path::new("")).map_err(MoiraError::from)?;
    match std::fs::symlink_metadata(wp.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(MoiraError::new(
                Code::Io,
                format!("cannot examine the protected path {}: {e}", escape(wp.as_str())),
            ))
        }
    }
    Ok(Some((identity::open(&wp)?, identity::open_following(&wp)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ancestry;

    #[test]
    fn only_a_root_reported_fixed_is_opened() {
        // DRIVE_UNKNOWN, NO_ROOT_DIR, REMOVABLE, FIXED, REMOTE, CDROM, RAMDISK, and a value outside the range.
        for (drive_type, opened) in [(0, false), (1, false), (2, false), (3, true), (4, false), (5, false), (6, false), (99, false)] {
            assert_eq!(worth_opening(drive_type), opened, "drive type {drive_type}");
        }
    }

    #[test]
    fn failure_on_a_recorded_object_names_it_and_asks_for_the_operator() {
        let cause = MoiraError::new(Code::Io, "access is denied");
        let id = Identity::new(0xC0C4_D9BF_C4D9_B7BC, [7; 16]);
        let e = stored_failure(ProtectedKind::MainRepoRoot, &id, Some("repo-path-marker"), &cause);
        assert_eq!(e.code(), Code::Io);
        for needle in ["MainRepoRoot", "repo-path-marker", "c0c4d9bfc4d9b7bc", "operator must intervene", "access is denied"] {
            assert!(e.message().contains(needle), "{needle} missing from {e}");
        }
    }

    #[test]
    fn a_failing_ancestor_walk_of_a_recorded_object_stops_the_build() {
        let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let wp = path::normalize(dir.path().to_str().unwrap(), std::path::Path::new("")).unwrap();
        let found = identity::open(&wp).unwrap();
        let root = ancestry::chain(&found.final_path).unwrap().last().unwrap().final_path.clone();
        let mut volumes = HashMap::new();
        volumes.insert(found.identity.volume_serial(), root);

        let broken = |_: &WinPath| -> Result<Vec<Resolved>, MoiraError> {
            Err(MoiraError::new(Code::Io, "an ancestor cannot be opened"))
        };
        let mut set = ProtectSet::default();
        let e = set
            .add_stored_with(ProtectedKind::GitCommonDir, &found.identity, true, Some("recorded"), &volumes, &broken)
            .unwrap_err();
        assert!(e.message().contains("an ancestor cannot be opened"), "{e}");
        assert!(e.message().contains("operator must intervene"), "{e}");

        let mut ok = ProtectSet::default();
        ok.add_stored_with(ProtectedKind::GitCommonDir, &found.identity, true, Some("recorded"), &volumes, &ancestry::chain)
            .unwrap();
        assert!(!ok.ancestors.is_empty());
    }

    #[test]
    fn an_error_that_is_not_absence_stops_the_build_instead_of_being_swallowed() {
        let id = Identity::new(5, [1; 16]);
        let mut volumes = HashMap::new();
        volumes.insert(5u64, WinPath::from_trusted(r"C:\moira-no-such-volume-root".to_string()));
        let mut set = ProtectSet::default();
        let e = set.add_stored(&ChainCache::default(), ProtectedKind::TrashDir, &id, true, None, &volumes).unwrap_err();
        assert!(e.message().contains("operator must intervene"), "{e}");
        assert!(e.message().contains("TrashDir"), "{e}");
        assert!(set.is_protected(&id), "the identity itself stays protected");
    }
}
