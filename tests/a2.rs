use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::cell::RefCell;
use std::rc::{Rc, Weak};
use std::sync::{RwLock, RwLockReadGuard};

use moira::config::{self, Mode, Source, TrashPolicy};
use moira::startup;
use moira::error::{Code, MoiraError};
use moira::folders::FolderSource;
use moira::identity::{self, Resolved};
use moira::path;
use moira::paths::Dirs;
use moira::protect::{ProtectSet, ProtectedKind, Refusal};
use moira::registry::{Registry, ScopeRow, TrashRow, TrashState};
use moira::walk::{self, Limits};
use moira::ancestry;

const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn sandbox() -> Sandbox {
    let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
    let root = PathBuf::from(r(dir.path()).final_path.as_str());
    Sandbox { _dir: dir, root }
}

fn r(p: &Path) -> Resolved {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

fn chain_of(res: &Resolved) -> Vec<Resolved> {
    ancestry::chain(&res.final_path).unwrap()
}

#[derive(Clone, Default)]
struct Fake {
    profile: Option<PathBuf>,
    app: Option<PathBuf>,
    local: Option<PathBuf>,
    user_temp: Option<PathBuf>,
    process_temp: Option<PathBuf>,
}

fn unavailable() -> MoiraError {
    MoiraError::new(Code::Config, "folder unavailable")
}

impl FolderSource for Fake {
    fn profile(&self) -> Result<PathBuf, MoiraError> {
        self.profile.clone().ok_or_else(unavailable)
    }
    fn app_data(&self) -> Result<PathBuf, MoiraError> {
        self.app.clone().ok_or_else(unavailable)
    }
    fn local_app_data(&self) -> Result<PathBuf, MoiraError> {
        self.local.clone().ok_or_else(unavailable)
    }
    fn user_temp(&self) -> Result<PathBuf, MoiraError> {
        self.user_temp.clone().ok_or_else(unavailable)
    }
    fn process_temp(&self) -> Option<PathBuf> {
        self.process_temp.clone()
    }
}

/// A `subst` drive is visible to the whole logon session and every
/// `ProtectSet::build` enumerates the drives, so the test that creates one
/// holds this for writing and every other world holds it for reading.
static DRIVES: RwLock<()> = RwLock::new(());

thread_local! {
    static HELD: RefCell<Weak<RwLockReadGuard<'static, ()>>> = const { RefCell::new(Weak::new()) };
}

/// One read guard per test thread, shared by its worlds: a second `read()` on a
/// thread that already holds one deadlocks once a writer is queued.
fn shared_drives() -> Rc<RwLockReadGuard<'static, ()>> {
    HELD.with(|held| {
        if let Some(guard) = held.borrow().upgrade() {
            return guard;
        }
        let guard = Rc::new(DRIVES.read().unwrap_or_else(|e| e.into_inner()));
        *held.borrow_mut() = Rc::downgrade(&guard);
        guard
    })
}

/// `reg` comes before `sb`: fields drop in order, and the database files must
/// be closed before the sandbox folder is removed.
struct World {
    reg: Registry,
    fake: Fake,
    dirs: Dirs,
    sb: Sandbox,
    _drives: Option<Rc<RwLockReadGuard<'static, ()>>>,
}

impl World {
    fn profile(&self) -> PathBuf {
        self.sb.root.join("profile")
    }
    fn temp(&self) -> PathBuf {
        self.sb.root.join("temp")
    }
    /// A configuration file nobody accepted yet is accepted first, as the
    /// operator would; every later load is a plain one.
    fn load(&mut self) -> Result<config::Config, MoiraError> {
        let in_state = moira::state::read(&self.dirs.config_dir).unwrap().and_then(|s| s.policy);
        if self.dirs.config_file().is_file() && self.reg.policy_seen().unwrap().is_none() && in_state.is_none() {
            config::accept_locations(&self.fake, &self.dirs, &mut self.reg, 100)?;
        }
        config::load_with(&self.fake, &self.dirs, &mut self.reg, 100)
    }
    fn write_config(&self, text: &str) {
        std::fs::create_dir_all(&self.dirs.config_dir).unwrap();
        std::fs::write(self.dirs.config_file(), text).unwrap();
    }
}

fn world() -> World {
    World {
        _drives: Some(shared_drives()),
        ..world_without_drive_lock()
    }
}

fn world_without_drive_lock() -> World {
    let sb = sandbox();
    let root = sb.root.clone();
    for d in ["profile/.claude", "temp", "app", "local", "cfg", "db"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let fake = Fake {
        profile: Some(root.join("profile")),
        app: Some(root.join("app")),
        local: Some(root.join("local")),
        user_temp: Some(root.join("temp")),
        process_temp: Some(root.join("temp")),
    };
    let dirs = Dirs {
        config_dir: root.join("cfg"),
        db_dir: root.join("db"),
    };
    let reg = Registry::create(&dirs.db_dir).unwrap();
    World { reg, fake, dirs, sb, _drives: None }
}

fn symlink_dir(link: &Path, target: &Path) -> bool {
    match std::os::windows::fs::symlink_dir(target, link) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            eprintln!("skipped: the symbolic link privilege is not held (error 1314)");
            false
        }
        Err(e) => panic!("{e}"),
    }
}

fn symlink_file(link: &Path, target: &Path) -> bool {
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            eprintln!("skipped: the symbolic link privilege is not held (error 1314)");
            false
        }
        Err(e) => panic!("{e}"),
    }
}

fn junction(link: &Path, target: &Path) {
    let out = Command::new("cmd")
        .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

// ---------------------------------------------------------------- config

#[test]
fn absent_file_before_any_load_yields_the_built_in_table() {
    let mut w = world();
    let c = w.load().unwrap();
    assert_eq!(c.source, Source::BuiltIn);
    let seen: Vec<(&str, Mode)> = c.locations.iter().map(|l| (l.configured.as_str(), l.mode)).collect();
    assert_eq!(
        seen,
        [("%USERPROFILE%", Mode::Protected), ("~/.claude", Mode::Protected), ("%TEMP%", Mode::Touched)]
    );
    assert_eq!(c.default.mode, Mode::Created);
    assert_eq!(c.default.trash, TrashPolicy::Keep(72 * 3600));
    assert_eq!(w.reg.config_seen().unwrap(), None);
}

#[test]
fn file_is_loaded_and_recorded_then_its_disappearance_is_refused() {
    let mut w = world();
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&w.temp())
    );
    w.write_config(&text);
    let c = w.load().unwrap();
    assert_eq!(c.source, Source::File);
    assert_eq!(c.locations.len(), 1);
    assert!(w.reg.config_seen().unwrap().is_some());

    std::fs::remove_file(w.dirs.config_file()).unwrap();
    let e = w.load().unwrap_err();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("disappeared"), "{e}");
}

#[test]
fn invalid_configurations_are_all_refused_with_the_config_code() {
    let mut w = world();
    let t = lit(&w.temp());
    let p = lit(&w.profile());
    let dflt = "[default]\nmode = \"created\"\ntrash = \"72h\"\n";
    let cases: Vec<(&str, String)> = vec![
        ("malformed toml", "schema = = 1".to_string()),
        ("unknown schema", format!("schema = 2\n{dflt}")),
        ("missing schema", dflt.to_string()),
        ("unknown top-level key", format!("schema = 1\nextra = 1\n{dflt}")),
        ("unknown location key", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"touched\"\ntrash = \"none\"\nbogus = 1\n{dflt}")),
        ("touched without trash", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"touched\"\n{dflt}")),
        ("created without trash", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"created\"\n{dflt}")),
        ("bad trash value", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"touched\"\ntrash = \"soon\"\n{dflt}")),
        ("protected without applies", format!("schema = 1\n[[location]]\npath = {p}\nmode = \"protected\"\n{dflt}")),
        ("protected with trash", format!("schema = 1\n[[location]]\npath = {p}\nmode = \"protected\"\napplies = \"self\"\ntrash = \"none\"\n{dflt}")),
        ("touched with applies", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"touched\"\napplies = \"self\"\ntrash = \"none\"\n{dflt}")),
        ("same object twice", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"touched\"\ntrash = \"none\"\n[[location]]\npath = {t}\nmode = \"created\"\ntrash = \"1h\"\n{dflt}")),
        ("relative path", format!("schema = 1\n[[location]]\npath = 'rel\\x'\nmode = \"touched\"\ntrash = \"none\"\n{dflt}")),
        ("dotdot path", format!("schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n{dflt}", lit(&w.temp().join("..").join("temp")))),
        ("unsupported variable", format!("schema = 1\n[[location]]\npath = '%HOME%\\x'\nmode = \"touched\"\ntrash = \"none\"\n{dflt}")),
        ("unknown default key", "schema = 1\n[default]\nmode = \"created\"\ntrash = \"72h\"\nbogus = 1\n".to_string()),
        ("trash beyond a year", format!("schema = 1\n[[location]]\npath = {t}\nmode = \"touched\"\ntrash = \"366d\"\n{dflt}")),
        ("no default section", "schema = 1\n".to_string()),
        ("protected default", "schema = 1\n[default]\nmode = \"protected\"\ntrash = \"none\"\n".to_string()),
    ];
    for (name, text) in cases {
        w.write_config(&text);
        let e = w.load().unwrap_err();
        assert_eq!(e.code(), Code::Config, "{name}: {e}");
    }
}

#[test]
fn failed_load_does_not_record_the_file_as_seen() {
    let mut w = world();
    w.write_config("schema = = 1");
    w.load().unwrap_err();
    assert_eq!(w.reg.config_seen().unwrap(), None);
    std::fs::remove_file(w.dirs.config_file()).unwrap();
    assert_eq!(w.load().unwrap().source, Source::BuiltIn);
}

#[test]
fn junction_and_its_target_listed_together_are_the_same_object() {
    let mut w = world();
    let real = w.sb.root.join("real");
    std::fs::create_dir(&real).unwrap();
    let link = w.sb.root.join("lnk");
    junction(&link, &real);
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&real),
        lit(&link)
    );
    w.write_config(&text);
    assert_eq!(w.load().unwrap_err().code(), Code::Config);
}

#[test]
fn the_same_object_refusal_names_both_entries_with_their_position_in_the_file() {
    let mut w = world();
    let real = w.sb.root.join("real");
    std::fs::create_dir(&real).unwrap();
    let link = w.sb.root.join("lnk");
    junction(&link, &real);
    let entry = |p: &Path| format!("[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n", lit(p));
    let text = format!(
        "schema = 1\n{}{}{}{}[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        entry(&w.profile()),
        entry(&real),
        entry(&w.sb.root.join("missing")),
        entry(&link)
    );
    w.write_config(&text);
    let e = w.load().unwrap_err();
    assert_eq!(e.code(), Code::Config);
    let expected = format!(
        "locations #2 {} and #4 {} designate the same object",
        real.to_str().unwrap(),
        link.to_str().unwrap()
    );
    assert!(e.message().contains(&expected), "{e}");
    let conflict = config::conflict_of(&text, &w.fake).expect("a conflict is reported");
    assert_eq!((conflict.first, conflict.second), (1, 3), "zero-based rows, an absent row counted");
    let fine = text.replacen(&entry(&link), "", 1);
    assert!(config::conflict_of(&fine, &w.fake).is_none());
}

#[test]
fn location_that_does_not_exist_is_ignored() {
    let mut w = world();
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&w.sb.root.join("missing").join("deeper")),
        lit(&w.temp())
    );
    w.write_config(&text);
    assert_eq!(w.load().unwrap().locations.len(), 1);
}

#[test]
fn location_that_exists_but_cannot_be_resolved_invalidates_the_configuration() {
    let mut w = world();
    let real = w.sb.root.join("gone");
    std::fs::create_dir(&real).unwrap();
    let dangling = w.sb.root.join("dangling");
    junction(&dangling, &real);
    std::fs::remove_dir(&real).unwrap();
    assert!(std::fs::symlink_metadata(&dangling).is_ok());

    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&dangling)
    );
    w.write_config(&text);
    let e = w.load().unwrap_err();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("cannot resolve location"), "{e}");
}

#[test]
fn unavailable_known_folder_is_a_config_error_not_a_fallback() {
    let mut w = world();
    w.fake.profile = None;
    assert_eq!(w.load().unwrap_err().code(), Code::Config);

    let mut w = world();
    w.fake.user_temp = None;
    assert_eq!(w.load().unwrap_err().code(), Code::Config);
}

#[test]
fn temp_of_the_process_is_compared_with_the_registry_temp_by_identity() {
    let mut w = world();
    assert!(!w.load().unwrap().temp_mismatch);

    let other = w.sb.root.join("other");
    std::fs::create_dir(&other).unwrap();
    w.fake.process_temp = Some(other);
    assert!(w.load().unwrap().temp_mismatch);

    w.fake.process_temp = None;
    assert!(w.load().unwrap().temp_mismatch);

    w.fake.process_temp = Some(w.sb.root.join("nonexistent"));
    assert!(w.load().unwrap().temp_mismatch);
}

// ------------------------------------------------------------- selection

fn selection_world() -> World {
    let w = world();
    let text = format!(
        "schema = 1
[[location]]
path = {profile}
mode = \"protected\"
applies = \"self\"
[[location]]
path = {claude}
mode = \"protected\"
applies = \"tree\"
[[location]]
path = {temp}
mode = \"touched\"
trash = \"none\"
[[location]]
path = {work}
mode = \"created\"
trash = \"24h\"
[default]
mode = \"created\"
trash = \"72h\"
",
        profile = lit(&w.profile()),
        claude = lit(&w.temp().join("claude")),
        temp = lit(&w.temp()),
        work = lit(&w.profile().join("work")),
    );
    for d in ["temp/claude/y", "temp/x", "profile/work/proj/sub", "profile/other"] {
        std::fs::create_dir_all(w.sb.root.join(d)).unwrap();
    }
    w.write_config(&text);
    w
}

fn select_for(w: &mut World, rel: &str) -> config::Selection {
    let cfg = w.load().unwrap();
    let t = r(&w.sb.root.join(rel));
    config::select(&cfg, &chain_of(&t), &t)
}

#[test]
fn mode_comes_from_the_nearest_non_protected_location() {
    let mut w = selection_world();
    let s = select_for(&mut w, "profile/work/proj/sub");
    assert_eq!((s.mode, s.trash), (Mode::Created, TrashPolicy::Keep(24 * 3600)));
    assert!(!s.protected && !s.tree);

    let s = select_for(&mut w, "temp/x");
    assert_eq!((s.mode, s.trash), (Mode::Touched, TrashPolicy::None));
}

#[test]
fn protected_ancestor_location_gives_no_mode_so_the_default_applies() {
    let mut w = selection_world();
    let s = select_for(&mut w, "profile/other");
    assert_eq!((s.mode, s.trash), (Mode::Created, TrashPolicy::Keep(72 * 3600)));
    assert!(!s.protected && !s.tree);
}

#[test]
fn self_location_matches_only_its_own_object() {
    let mut w = selection_world();
    let s = select_for(&mut w, "profile");
    assert!(s.protected && !s.tree);
    let s = select_for(&mut w, "profile/work");
    assert!(!s.protected && !s.tree);
}

#[test]
fn tree_location_protects_its_root_and_reports_everything_below_it() {
    let mut w = selection_world();
    let s = select_for(&mut w, "temp/claude");
    assert!(s.protected && !s.tree);
    let s = select_for(&mut w, "temp/claude/y");
    assert!(!s.protected && s.tree);
    assert_eq!((s.mode, s.trash), (Mode::Touched, TrashPolicy::None));
}

#[test]
fn location_given_through_a_junction_is_selected_by_its_target_identity() {
    let mut w = world();
    let real = w.sb.root.join("real");
    std::fs::create_dir_all(real.join("child")).unwrap();
    let link = w.sb.root.join("lnk");
    junction(&link, &real);
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&link)
    );
    w.write_config(&text);
    let cfg = w.load().unwrap();
    let loc = &cfg.locations[0];
    assert_ne!(loc.link.identity, loc.target.identity);
    assert_eq!(loc.target.identity, r(&real).identity);

    let child = r(&real.join("child"));
    let s = config::select(&cfg, &chain_of(&child), &child);
    assert_eq!((s.mode, s.trash), (Mode::Touched, TrashPolicy::None));
}

// --------------------------------------------------------------- protect

fn build_set(w: &mut World) -> (config::Config, ProtectSet) {
    let cfg = w.load().unwrap();
    let set = ProtectSet::build(&cfg, &w.reg, &w.dirs).unwrap();
    (cfg, set)
}

#[test]
fn protected_directory_symlink_is_stored_under_link_and_target_identities() {
    let mut w = world();
    let cc = w.profile().join(".claude").join("dotfiles");
    std::fs::create_dir_all(cc.join("hooks")).unwrap();
    std::fs::write(cc.join("hooks").join("h.sh"), b"x").unwrap();
    let link = w.profile().join(".claude").join("hooks");
    if !symlink_dir(&link, &cc.join("hooks")) {
        return;
    }
    let (_, set) = build_set(&mut w);

    let link_id = r(&link).identity;
    let target = r(&cc.join("hooks"));
    assert_eq!(set.kind_of(&link_id), Some(ProtectedKind::ClaudeHooks));
    assert_eq!(set.kind_of(&target.identity), Some(ProtectedKind::ClaudeHooks));
    assert!(set.is_ancestor_of_protected(&r(&cc).identity));

    let cc_res = r(&cc);
    assert_eq!(set.check_target(&cc_res, &chain_of(&cc_res)), Some(Refusal::AncestorOfProtected));
    let file = r(&cc.join("hooks").join("h.sh"));
    assert_eq!(set.check_target(&file, &chain_of(&file)), Some(Refusal::UnderTree));
    assert_eq!(set.check_target(&target, &chain_of(&target)), Some(Refusal::Protected(ProtectedKind::ClaudeHooks)));
}

#[test]
fn protected_file_symlink_protects_the_link_the_target_and_the_targets_parent() {
    let mut w = world();
    let cc = w.profile().join(".claude").join("dotfiles");
    std::fs::create_dir_all(&cc).unwrap();
    std::fs::write(cc.join("settings.json"), b"{}").unwrap();
    let link = w.profile().join(".claude").join("settings.json");
    if !symlink_file(&link, &cc.join("settings.json")) {
        return;
    }
    let (_, set) = build_set(&mut w);
    assert_eq!(set.kind_of(&r(&link).identity), Some(ProtectedKind::ClaudeSettings));
    assert_eq!(set.kind_of(&r(&cc.join("settings.json")).identity), Some(ProtectedKind::ClaudeSettings));
    assert!(set.is_ancestor_of_protected(&r(&cc).identity));
}

#[test]
fn plain_settings_and_hooks_are_protected_without_links() {
    let mut w = world();
    let claude = w.profile().join(".claude");
    std::fs::write(claude.join("settings.json"), b"{}").unwrap();
    std::fs::create_dir(claude.join("hooks")).unwrap();
    let (_, set) = build_set(&mut w);
    assert_eq!(set.kind_of(&r(&claude.join("settings.json")).identity), Some(ProtectedKind::ClaudeSettings));
    assert_eq!(set.kind_of(&r(&claude.join("hooks")).identity), Some(ProtectedKind::ClaudeHooks));
    assert!(set.is_ancestor_of_protected(&r(&claude).identity));
}

#[test]
fn volume_root_locations_config_and_database_folders_are_protected() {
    let mut w = world();
    let (_, set) = build_set(&mut w);
    let root = r(&path_root(&w.sb.root));
    assert_eq!(set.kind_of(&root.identity), Some(ProtectedKind::VolumeRoot));
    assert_eq!(set.kind_of(&r(&w.profile()).identity), Some(ProtectedKind::Location));
    assert_eq!(set.kind_of(&r(&w.dirs.config_dir).identity), Some(ProtectedKind::ConfigDir));
    assert_eq!(set.kind_of(&r(&w.dirs.db_dir).identity), Some(ProtectedKind::DbDir));
    assert!(set.is_ancestor_of_protected(&r(w.sb.root.as_path()).identity));

    std::fs::write(w.dirs.db_dir.join("note.txt"), b"x").unwrap();
    let inside = r(&w.dirs.db_dir.join("note.txt"));
    assert_eq!(set.check_target(&inside, &chain_of(&inside)), Some(Refusal::UnderTree));
}

fn path_root(p: &Path) -> PathBuf {
    PathBuf::from(format!("{}\\", &p.to_str().unwrap()[..2]))
}

#[test]
fn current_executable_is_protected() {
    let mut w = world();
    let (_, set) = build_set(&mut w);
    let exe = r(&std::env::current_exe().unwrap());
    assert_eq!(set.kind_of(&exe.identity), Some(ProtectedKind::Executable));
}

#[test]
fn object_under_a_protected_tree_location_is_reported() {
    let mut w = world();
    std::fs::create_dir_all(w.temp().join("claude").join("y")).unwrap();
    let (_, set) = build_set(&mut w);
    let y = r(&w.temp().join("claude").join("y"));
    assert_eq!(set.check_target(&y, &chain_of(&y)), Some(Refusal::UnderTree));
    let claude = r(&w.temp().join("claude"));
    assert_eq!(set.check_target(&claude, &chain_of(&claude)), Some(Refusal::Protected(ProtectedKind::Location)));
    let plain = r(&w.sb.root.join("app"));
    assert_eq!(set.check_target(&plain, &chain_of(&plain)), None);
}

#[test]
fn walk_result_containing_a_repo_root_a_git_dir_and_a_trash_dir_is_reported() {
    let mut w = world();
    let outer = w.sb.root.join("outer");
    let repo = outer.join("repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    let trash = outer.join("bin");
    std::fs::create_dir_all(&trash).unwrap();
    std::fs::write(trash.join("x.txt"), b"x").unwrap();
    std::fs::create_dir_all(outer.join("plain")).unwrap();

    let repo_id = r(&repo).identity;
    let git_id = r(&repo.join(".git")).identity;
    w.reg
        .put_scope(&ScopeRow {
            scope: "repo:test".into(),
            main_root: Some((repo_id, repo.display().to_string())),
            common_dir: Some((git_id, repo.join(".git").display().to_string())),
            last_seen_at: 1,
        })
        .unwrap();
    let trash_id = r(&trash).identity;
    w.reg
        .insert_trash(&TrashRow {
            id: "T1".into(),
            trash_dir: trash_id,
            object: git_id,
            original_path: "p".into(),
            parent: repo_id,
            scope: "repo:test".into(),
            state: TrashState::Moved,
            created_at: 1,
            purge_after: 2,
            owner_pid: None,
            owner_start: None,
            entry_count: None,
        })
        .unwrap();
    let (_, set) = build_set(&mut w);

    let root = r(&outer);
    let entries = walk::walk(&root, &Limits::default()).unwrap();
    let mut kinds: Vec<ProtectedKind> = set.contains_protected(&entries).into_iter().map(|h| h.kind).collect();
    kinds.sort_by_key(|k| format!("{k:?}"));
    assert_eq!(kinds, [ProtectedKind::GitCommonDir, ProtectedKind::MainRepoRoot, ProtectedKind::TrashDir]);

    let git_res = r(&repo.join(".git"));
    assert_eq!(set.check_target(&git_res, &chain_of(&git_res)), Some(Refusal::Protected(ProtectedKind::GitCommonDir)));
    let inside = r(&trash.join("x.txt"));
    assert_eq!(set.check_target(&inside, &chain_of(&inside)), Some(Refusal::UnderTree));
}

#[test]
fn entries_of_a_plain_tree_are_not_reported() {
    let mut w = world();
    let outer = w.sb.root.join("outer");
    std::fs::create_dir_all(outer.join("a").join("b")).unwrap();
    let (_, set) = build_set(&mut w);
    let entries = walk::walk(&r(&outer), &Limits::default()).unwrap();
    assert!(set.contains_protected(&entries).is_empty());
}

#[test]
fn a_git_named_entry_is_recognised_whatever_its_case() {
    assert!(ProtectSet::is_git_name(".git"));
    assert!(ProtectSet::is_git_name(".GIT"));
    assert!(!ProtectSet::is_git_name(".github"));
    assert!(!ProtectSet::is_git_name("git"));
}

#[test]
fn repository_moved_after_it_was_recorded_stays_protected_and_its_new_parent_is_reported() {
    let mut w = world();
    let root = w.sb.root.clone();
    std::fs::create_dir_all(root.join("old").join("repo").join(".git")).unwrap();
    std::fs::create_dir_all(root.join("newparent")).unwrap();
    std::fs::create_dir_all(root.join("t1").join("bin")).unwrap();
    std::fs::create_dir_all(root.join("t2")).unwrap();

    let repo_id = r(&root.join("old").join("repo")).identity;
    let git_id = r(&root.join("old").join("repo").join(".git")).identity;
    let bin_id = r(&root.join("t1").join("bin")).identity;
    w.reg
        .put_scope(&ScopeRow {
            scope: "repo:moved".into(),
            main_root: Some((repo_id, "stale".into())),
            common_dir: Some((git_id, "stale".into())),
            last_seen_at: 1,
        })
        .unwrap();
    w.reg
        .insert_trash(&TrashRow {
            id: "T9".into(),
            trash_dir: bin_id,
            object: git_id,
            original_path: "p".into(),
            parent: repo_id,
            scope: "repo:moved".into(),
            state: TrashState::Moved,
            created_at: 1,
            purge_after: 2,
            owner_pid: None,
            owner_start: None,
            entry_count: None,
        })
        .unwrap();

    std::fs::rename(root.join("old").join("repo"), root.join("newparent").join("repo")).unwrap();
    std::fs::rename(root.join("t1").join("bin"), root.join("t2").join("bin")).unwrap();
    let (_, set) = build_set(&mut w);

    assert_eq!(set.kind_of(&repo_id), Some(ProtectedKind::MainRepoRoot));
    assert!(set.is_ancestor_of_protected(&r(&root.join("newparent")).identity));
    assert!(set.is_ancestor_of_protected(&r(&root.join("t2")).identity));
    assert!(!set.is_ancestor_of_protected(&r(&root.join("old")).identity));
    assert!(!set.is_ancestor_of_protected(&r(&root.join("t1")).identity));
}

#[test]
fn recorded_object_that_is_gone_adds_no_ancestors_and_does_not_fail_the_build() {
    let mut w = world();
    let gone = w.sb.root.join("gone");
    std::fs::create_dir(&gone).unwrap();
    let id = r(&gone).identity;
    std::fs::remove_dir(&gone).unwrap();
    w.reg
        .put_scope(&ScopeRow { scope: "repo:gone".into(), main_root: Some((id, "x".into())), common_dir: None, last_seen_at: 1 })
        .unwrap();
    let (_, set) = build_set(&mut w);
    assert_eq!(set.kind_of(&id), Some(ProtectedKind::MainRepoRoot));
}

// -------------------------------------------------------- protect coverage

fn protect_world() -> World {
    let w = world();
    let text = format!(
        "schema = 1
[[location]]
path = {profile}
mode = \"protected\"
applies = \"self\"
[[location]]
path = {claude}
mode = \"protected\"
applies = \"tree\"
[[location]]
path = {temp}
mode = \"touched\"
trash = \"none\"
[default]
mode = \"created\"
trash = \"72h\"
",
        profile = lit(&w.profile()),
        claude = lit(&w.temp().join("claude")),
        temp = lit(&w.temp()),
    );
    std::fs::create_dir_all(w.profile().join("other").join("deep")).unwrap();
    std::fs::create_dir_all(w.temp().join("claude").join("a").join("b").join("c")).unwrap();
    w.write_config(&text);
    w
}

fn refusal(set: &ProtectSet, p: &Path) -> Option<Refusal> {
    let t = r(p);
    set.check_target(&t, &chain_of(&t))
}

#[test]
fn self_protected_location_protects_its_own_object_but_not_its_subtree() {
    let mut w = protect_world();
    let (_, set) = build_set(&mut w);
    assert_eq!(refusal(&set, &w.profile()), Some(Refusal::Protected(ProtectedKind::Location)));
    assert_eq!(refusal(&set, &w.profile().join("other")), None);
    assert_eq!(refusal(&set, &w.profile().join("other").join("deep")), None);
}

#[test]
fn every_depth_below_a_protected_tree_is_under_it() {
    let mut w = protect_world();
    let (_, set) = build_set(&mut w);
    let claude = w.temp().join("claude");
    assert_eq!(refusal(&set, &claude.join("a")), Some(Refusal::UnderTree));
    assert_eq!(refusal(&set, &claude.join("a").join("b")), Some(Refusal::UnderTree));
    assert_eq!(refusal(&set, &claude.join("a").join("b").join("c")), Some(Refusal::UnderTree));
}

#[test]
fn root_of_a_touched_location_is_protected_too() {
    let mut w = protect_world();
    let (_, set) = build_set(&mut w);
    assert_eq!(refusal(&set, &w.temp()), Some(Refusal::Protected(ProtectedKind::Location)));
}

// -------------------------------------------------------- select coverage

fn nested_world() -> World {
    let w = world();
    let work = w.temp().join("work");
    let proj = work.join("proj");
    std::fs::create_dir_all(proj.join("leaf")).unwrap();
    std::fs::create_dir_all(work.join("sibling")).unwrap();
    let text = format!(
        "schema = 1
[[location]]
path = {temp}
mode = \"touched\"
trash = \"none\"
[[location]]
path = {work}
mode = \"created\"
trash = \"24h\"
[[location]]
path = {proj}
mode = \"touched\"
trash = \"6h\"
[default]
mode = \"created\"
trash = \"72h\"
",
        temp = lit(&w.temp()),
        work = lit(&work),
        proj = lit(&proj),
    );
    w.write_config(&text);
    w
}

#[test]
fn nested_non_protected_locations_the_nearest_one_wins_whatever_the_table_order() {
    let mut w = nested_world();
    let cfg = w.load().unwrap();
    let pick = |rel: &str| {
        let t = r(&w.temp().join(rel));
        let s = config::select(&cfg, &chain_of(&t), &t);
        (s.mode, s.trash)
    };
    assert_eq!(pick("work/proj/leaf"), (Mode::Touched, TrashPolicy::Keep(6 * 3600)));
    assert_eq!(pick("work/proj"), (Mode::Touched, TrashPolicy::Keep(6 * 3600)));
    assert_eq!(pick("work/sibling"), (Mode::Created, TrashPolicy::Keep(24 * 3600)));
    assert_eq!(pick("work"), (Mode::Created, TrashPolicy::Keep(24 * 3600)));
    let t = r(&w.temp());
    assert_eq!(config::select(&cfg, &chain_of(&t), &t).trash, TrashPolicy::None);
}

#[test]
fn selection_tells_a_links_identity_from_its_targets_in_both_directions() {
    let mut w = world();
    let real = w.sb.root.join("real");
    let realp = w.sb.root.join("realp");
    std::fs::create_dir_all(real.join("child")).unwrap();
    std::fs::create_dir(&realp).unwrap();
    let lnk = w.sb.root.join("lnk");
    let lnkp = w.sb.root.join("lnkp");
    junction(&lnk, &real);
    junction(&lnkp, &realp);
    let text = format!(
        "schema = 1
[[location]]
path = {lnk}
mode = \"touched\"
trash = \"none\"
[[location]]
path = {lnkp}
mode = \"protected\"
applies = \"self\"
[default]
mode = \"created\"
trash = \"72h\"
",
        lnk = lit(&lnk),
        lnkp = lit(&lnkp),
    );
    w.write_config(&text);
    let cfg = w.load().unwrap();
    let sel = |res: &Resolved| config::select(&cfg, &chain_of(res), res);

    // Mode follows the target: an object under the real folder takes it,
    // the junction object itself does not.
    let child = r(&real.join("child"));
    assert_eq!(sel(&child).mode, Mode::Touched);
    let link_object = r(&lnk);
    assert!(link_object.reparse_tag.is_some());
    assert_eq!((sel(&link_object).mode, sel(&link_object).trash), (Mode::Created, TrashPolicy::Keep(72 * 3600)));

    // Protection matches the link object and the object it designates.
    assert!(sel(&r(&lnkp)).protected);
    assert!(sel(&r(&realp)).protected);
    assert!(!sel(&r(&real)).protected);
}

// ------------------------------------------------------- start and markers

struct Fresh {
    sb: Sandbox,
    fake: Fake,
    dirs: Dirs,
}

fn fresh() -> Fresh {
    let sb = sandbox();
    let root = sb.root.clone();
    for d in ["profile/.claude", "temp", "app", "local"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let fake = Fake {
        profile: Some(root.join("profile")),
        app: Some(root.join("app")),
        local: Some(root.join("local")),
        user_temp: Some(root.join("temp")),
        process_temp: Some(root.join("temp")),
    };
    let dirs = Dirs {
        config_dir: root.join("roaming").join("moira"),
        db_dir: root.join("localdata").join("moira"),
    };
    Fresh { sb, fake, dirs }
}

impl Fresh {
    fn start(&self) -> Result<startup::Started, MoiraError> {
        startup::start(&self.fake, &self.dirs, 100)
    }
    fn write_config(&self) {
        std::fs::create_dir_all(&self.dirs.config_dir).unwrap();
        let text = format!(
            "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
            lit(&self.sb.root.join("temp"))
        );
        std::fs::write(self.dirs.config_file(), text).unwrap();
        if self.dirs.db_file().is_file() {
            let mut reg = moira::registry::Registry::open(&self.dirs.db_dir).unwrap();
            config::accept_locations(&self.fake, &self.dirs, &mut reg, 100).unwrap();
        }
    }
    fn remove_db(&self) {
        for f in ["moira.db", "moira.db-wal", "moira.db-shm"] {
            let _ = std::fs::remove_file(self.dirs.db_dir.join(f));
        }
    }
}

#[test]
fn first_start_creates_the_folder_the_state_and_the_database_and_uses_the_defaults() {
    let f = fresh();
    assert!(!f.dirs.config_dir.exists() && !f.dirs.db_dir.exists());
    let s = f.start().unwrap();
    assert_eq!(s.config.source, Source::BuiltIn);
    drop(s);
    assert!(f.dirs.config_dir.join("state").is_file());
    assert!(f.dirs.db_file().is_file());
    assert_eq!(f.start().unwrap().config.source, Source::BuiltIn);
}

#[test]
fn configuration_removed_after_it_was_accepted_is_refused() {
    let f = fresh();
    drop(f.start().unwrap());
    f.write_config();
    assert_eq!(f.start().unwrap().config.source, Source::File);
    std::fs::remove_file(f.dirs.config_file()).unwrap();
    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Config, "{e}");
}

impl Fresh {
    /// First start, then a configuration accepted by the operator.
    fn start_with_accepted_config(&self) {
        drop(self.start().unwrap());
        self.write_config();
        drop(self.start().unwrap());
    }
}

#[test]
fn deleting_the_state_file_and_the_configuration_still_leaves_the_database_marker() {
    let f = fresh();
    f.start_with_accepted_config();
    std::fs::remove_file(f.dirs.config_file()).unwrap();
    std::fs::remove_file(f.dirs.config_dir.join("state")).unwrap();
    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Config, "{e}");
}

#[test]
fn deleting_the_database_and_the_configuration_still_leaves_the_state_marker() {
    let f = fresh();
    f.start_with_accepted_config();
    std::fs::remove_file(f.dirs.config_file()).unwrap();
    f.remove_db();
    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Db, "{e}");
    assert!(!f.dirs.db_file().exists());
}

#[test]
fn database_deleted_alone_is_reported_and_never_recreated() {
    let f = fresh();
    drop(f.start().unwrap());
    f.remove_db();
    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Db, "{e}");
    assert!(e.message().contains("disappeared"), "{e}");
    assert!(!f.dirs.db_file().exists());
}

#[test]
fn state_and_database_deleted_while_the_configuration_stays_is_a_database_error() {
    let f = fresh();
    f.start_with_accepted_config();
    std::fs::remove_file(f.dirs.config_dir.join("state")).unwrap();
    f.remove_db();
    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Db, "{e}");
    assert!(e.message().contains("disappeared"), "{e}");
    assert!(!f.dirs.db_file().exists());
}

#[test]
fn emptied_folder_is_refused_and_only_a_missing_folder_is_a_first_start() {
    let f = fresh();
    f.start_with_accepted_config();
    std::fs::remove_file(f.dirs.config_file()).unwrap();
    std::fs::remove_file(f.dirs.config_dir.join("state")).unwrap();
    f.remove_db();
    assert!(f.dirs.config_dir.is_dir());

    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("reset command"), "{e}");
    assert!(!e.message().contains("remove the folder"), "{e}");
    assert!(!f.dirs.db_file().exists());

    std::fs::remove_dir(&f.dirs.config_dir).unwrap();
    assert_eq!(f.start().unwrap().config.source, Source::BuiltIn);
}

#[test]
fn state_file_deleted_alone_is_rebuilt_from_the_database() {
    let f = fresh();
    f.start_with_accepted_config();
    std::fs::remove_file(f.dirs.config_dir.join("state")).unwrap();
    drop(f.start().unwrap());
    let st = moira::state::read(&f.dirs.config_dir).unwrap().unwrap();
    assert!(st.db_created && st.config_seen.is_some() && st.locations.is_some());
}

#[test]
fn existing_folder_with_no_state_database_or_configuration_is_refused() {
    let f = fresh();
    std::fs::create_dir_all(&f.dirs.config_dir).unwrap();
    let e = f.start().err().unwrap();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(!f.dirs.db_file().exists());
}

#[test]
fn location_retargeted_behind_the_same_path_is_refused_until_the_operator_accepts() {
    let mut w = world();
    let one = w.sb.root.join("one");
    let two = w.sb.root.join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    let lnk = w.sb.root.join("lnk");
    junction(&lnk, &one);
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&lnk)
    );
    w.write_config(&text);
    w.load().unwrap();
    w.load().unwrap();

    std::fs::remove_dir(&lnk).unwrap();
    junction(&lnk, &two);
    let e = w.load().unwrap_err();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("locations changed"), "{e}");

    config::accept_locations(&w.fake, &w.dirs, &mut w.reg, 200).unwrap();
    w.load().unwrap();
}

#[test]
fn state_marker_alone_refuses_a_vanished_configuration() {
    let mut w = world();
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&w.temp())
    );
    w.write_config(&text);
    w.load().unwrap();

    let placeholder = Registry::create(&w.sb.root.join("placeholder")).unwrap();
    drop(std::mem::replace(&mut w.reg, placeholder));
    for f in ["moira.db", "moira.db-wal", "moira.db-shm"] {
        let _ = std::fs::remove_file(w.dirs.db_dir.join(f));
    }
    w.reg = Registry::create(&w.dirs.db_dir).unwrap();
    assert_eq!(w.reg.config_seen().unwrap(), None);

    std::fs::remove_file(w.dirs.config_file()).unwrap();
    assert_eq!(w.load().unwrap_err().code(), Code::Config);
}

fn loc_config(path: &Path, mode_lines: &str) -> String {
    format!("schema = 1\n[[location]]\npath = {}\n{mode_lines}\n[default]\nmode = \"created\"\ntrash = \"72h\"\n", lit(path))
}

const TOUCHED: &str = "mode = \"touched\"\ntrash = \"none\"";
const PROTECTED_TREE: &str = "mode = \"protected\"\napplies = \"tree\"";

/// A configuration with one location, `lnk`, a junction to `one`.
fn junction_world(mode_lines: &str) -> (World, PathBuf, PathBuf, PathBuf) {
    let w = world();
    let one = w.sb.root.join("one");
    let two = w.sb.root.join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    let lnk = w.sb.root.join("lnk");
    junction(&lnk, &one);
    w.write_config(&loc_config(&lnk, mode_lines));
    (w, lnk, one, two)
}

fn retarget(lnk: &Path, to: &Path) {
    std::fs::remove_dir(lnk).unwrap();
    junction(lnk, to);
}

fn assert_changed(e: MoiraError) {
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("locations changed"), "{e}");
}

#[test]
fn protected_folder_recreated_is_accepted_silently() {
    let mut w = world();
    let zone = w.sb.root.join("zone");
    std::fs::create_dir(&zone).unwrap();
    w.write_config(&loc_config(&zone, PROTECTED_TREE));
    w.load().unwrap();
    std::fs::remove_dir(&zone).unwrap();
    std::fs::create_dir(&zone).unwrap();
    w.load().unwrap();
}

#[test]
fn protected_link_retargeted_is_refused() {
    let (mut w, lnk, _one, two) = junction_world(PROTECTED_TREE);
    w.load().unwrap();
    retarget(&lnk, &two);
    assert_changed(w.load().unwrap_err());
}

#[test]
fn location_missing_for_one_call_keeps_its_accepted_identity() {
    let (mut w, lnk, _one, two) = junction_world(TOUCHED);
    w.load().unwrap();
    let away = w.sb.root.join("lnk-away");
    std::fs::rename(&lnk, &away).unwrap();
    assert!(w.load().unwrap().locations.is_empty());

    junction(&lnk, &two);
    assert_changed(w.load().unwrap_err());
}

#[test]
fn retargeting_and_editing_the_file_elsewhere_is_still_refused() {
    let (mut w, lnk, _one, two) = junction_world(TOUCHED);
    w.load().unwrap();
    retarget(&lnk, &two);
    let mut text = std::fs::read_to_string(w.dirs.config_file()).unwrap();
    text.push_str("\n# edited\n");
    std::fs::write(w.dirs.config_file(), text).unwrap();
    assert_changed(w.load().unwrap_err());
}

#[test]
fn state_marker_alone_detects_a_retarget() {
    let (mut w, lnk, _one, two) = junction_world(TOUCHED);
    w.load().unwrap();
    let placeholder = Registry::create(&w.sb.root.join("placeholder")).unwrap();
    drop(std::mem::replace(&mut w.reg, placeholder));
    for f in ["moira.db", "moira.db-wal", "moira.db-shm"] {
        let _ = std::fs::remove_file(w.dirs.db_dir.join(f));
    }
    w.reg = Registry::create(&w.dirs.db_dir).unwrap();
    assert_eq!(w.reg.locations_seen().unwrap(), None);

    retarget(&lnk, &two);
    assert_changed(w.load().unwrap_err());
}

#[test]
fn database_marker_alone_detects_a_retarget() {
    let (mut w, lnk, _one, two) = junction_world(TOUCHED);
    w.load().unwrap();
    std::fs::remove_file(w.dirs.config_dir.join("state")).unwrap();
    retarget(&lnk, &two);
    assert_changed(w.load().unwrap_err());
}

/// The built-in table, with `%TEMP%` being a junction to a first folder.
fn builtin_junction_world() -> (World, PathBuf, PathBuf) {
    let mut w = world();
    let one = w.sb.root.join("one");
    let two = w.sb.root.join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    let lnk = w.sb.root.join("lnk");
    junction(&lnk, &one);
    w.fake.user_temp = Some(lnk.clone());
    w.fake.process_temp = Some(lnk.clone());
    assert_eq!(w.load().unwrap().source, Source::BuiltIn);
    (w, lnk, two)
}

#[test]
fn built_in_table_state_copy_alone_detects_a_retarget() {
    let (mut w, lnk, two) = builtin_junction_world();
    let placeholder = Registry::create(&w.sb.root.join("placeholder")).unwrap();
    drop(std::mem::replace(&mut w.reg, placeholder));
    for f in ["moira.db", "moira.db-wal", "moira.db-shm"] {
        let _ = std::fs::remove_file(w.dirs.db_dir.join(f));
    }
    w.reg = Registry::create(&w.dirs.db_dir).unwrap();
    assert_eq!(w.reg.locations_seen().unwrap(), None);

    retarget(&lnk, &two);
    assert_changed(w.load().unwrap_err());
}

#[test]
fn built_in_table_database_copy_alone_detects_a_retarget() {
    let (mut w, lnk, two) = builtin_junction_world();
    std::fs::remove_file(w.dirs.config_dir.join("state")).unwrap();
    retarget(&lnk, &two);
    assert_changed(w.load().unwrap_err());
}

#[test]
fn absent_location_that_appears_as_a_link_is_refused_until_accepted() {
    let mut w = world();
    let victim = w.sb.root.join("victim");
    std::fs::create_dir(&victim).unwrap();
    let late = w.sb.root.join("late");
    w.write_config(&loc_config(&late, TOUCHED));
    assert!(w.load().unwrap().locations.is_empty());

    junction(&late, &victim);
    let e = w.load().unwrap_err();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("location appeared as a link"), "{e}");

    config::accept_locations(&w.fake, &w.dirs, &mut w.reg, 300).unwrap();
    w.load().unwrap();
}

#[test]
fn parent_component_that_becomes_a_junction_is_refused_until_accepted() {
    let mut w = world();
    let victim = w.sb.root.join("x");
    std::fs::create_dir_all(victim.join("b").join("scratch")).unwrap();
    let scratch = w.sb.root.join("a").join("b").join("scratch");
    w.write_config(&loc_config(&scratch, TOUCHED));
    assert!(w.load().unwrap().locations.is_empty());

    junction(&w.sb.root.join("a"), &victim);
    let e = w.load().unwrap_err();
    assert_eq!(e.code(), Code::Config, "{e}");
    assert!(e.message().contains("location appeared as a link"), "{e}");

    let cfg = config::accept_locations(&w.fake, &w.dirs, &mut w.reg, 300).unwrap();
    assert!(cfg.locations[0].redirected);
    w.load().unwrap();
}

struct SubstGuard(char);

impl Drop for SubstGuard {
    fn drop(&mut self) {
        let _ = Command::new("subst").arg(format!("{}:", self.0)).arg("/D").output();
    }
}

#[test]
fn location_appearing_behind_a_subst_drive_is_refused() {
    let _drives = DRIVES.write().unwrap_or_else(|e| e.into_inner());
    let mut w = world_without_drive_lock();
    let victim = w.sb.root.join("x");
    std::fs::create_dir_all(victim.join("scratch")).unwrap();
    let Some(letter) = ('H'..='Z').rev().find(|c| !Path::new(&format!("{c}:\\")).exists()) else {
        eprintln!("skipped: no free drive letter for subst");
        return;
    };
    w.write_config(&loc_config(Path::new(&format!("{letter}:\\scratch")), TOUCHED));
    assert!(w.load().unwrap().locations.is_empty());

    let made = Command::new("subst")
        .arg(format!("{letter}:"))
        .arg(&victim)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !made {
        eprintln!("skipped: subst could not create the drive");
        return;
    }
    let _guard = SubstGuard(letter);
    let e = w.load().unwrap_err();
    assert!(e.message().contains("location appeared as a link"), "{e}");
}

#[test]
fn built_in_table_zone_absent_at_first_and_a_link_later_is_refused() {
    let mut w = world();
    let victim = w.sb.root.join("victim");
    std::fs::create_dir(&victim).unwrap();
    assert_eq!(w.load().unwrap().source, Source::BuiltIn);

    junction(&w.profile().join(".agent-scratch"), &victim);
    let e = w.load().unwrap_err();
    assert!(e.message().contains("location appeared as a link"), "{e}");
}

#[test]
fn built_in_table_folder_zone_may_appear_later() {
    let mut w = world();
    assert_eq!(w.load().unwrap().source, Source::BuiltIn);
    std::fs::create_dir(w.profile().join(".agent-scratch")).unwrap();
    assert_eq!(w.load().unwrap().locations.len(), 4);
}

#[test]
fn built_in_table_follows_the_temp_folder_by_identity() {
    let mut w = world();
    let one = w.sb.root.join("one");
    let two = w.sb.root.join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    let lnk = w.sb.root.join("lnk");
    junction(&lnk, &one);
    w.fake.user_temp = Some(lnk.clone());
    w.fake.process_temp = Some(lnk.clone());
    assert_eq!(w.load().unwrap().source, Source::BuiltIn);

    retarget(&lnk, &two);
    assert_changed(w.load().unwrap_err());
    config::accept_locations(&w.fake, &w.dirs, &mut w.reg, 300).unwrap();
    w.load().unwrap();
}

#[test]
fn id_with_a_wrong_sequence_number_opens_nothing() {
    let sb = sandbox();
    let dir = sb.root.join("d");
    std::fs::create_dir(&dir).unwrap();
    let res = r(&dir);
    let root = chain_of(&res).last().unwrap().final_path.clone();

    let found = identity::open_by_id(&root, &res.identity).unwrap().unwrap();
    assert_eq!(found.identity, res.identity);

    let mut bytes = res.identity.to_bytes();
    bytes[8 + 7] ^= 0x55;
    let stale = identity::Identity::from_bytes(bytes);
    assert!(identity::open_by_id(&root, &stale).unwrap().is_none());
}

#[test]
fn database_marker_alone_refuses_a_vanished_configuration() {
    let mut w = world();
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&w.temp())
    );
    w.write_config(&text);
    w.load().unwrap();
    std::fs::remove_file(w.dirs.config_dir.join("state")).unwrap();
    std::fs::remove_file(w.dirs.config_file()).unwrap();
    assert!(w.reg.config_seen().unwrap().is_some());
    assert_eq!(w.load().unwrap_err().code(), Code::Config);
}

#[test]
fn location_appearing_later_is_not_a_change() {
    let mut w = world();
    let late = w.sb.root.join("late");
    let text = format!(
        "schema = 1\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[[location]]\npath = {}\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        lit(&w.temp()),
        lit(&late)
    );
    w.write_config(&text);
    assert_eq!(w.load().unwrap().locations.len(), 1);
    std::fs::create_dir(&late).unwrap();
    assert_eq!(w.load().unwrap().locations.len(), 2);
}
