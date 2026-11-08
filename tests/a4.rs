//! `moira rm`: authorization, detaching by handle, removal and recovery. Most
//! tests drive `cli::run` in process; the crash tests launch the binary built
//! with the `test-hooks` feature. Every folder, link and deletion lives under
//! a temporary folder owned by the test.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use moira::caller::{Env, HostPaths, ProcInfo};
use moira::cli::{self, Context, Failure};
use moira::confirm::{Action, Confirmer};
use moira::error::{Code, MoiraError};
use moira::folders::FolderSource;
use moira::identity::{self, Identity};
use moira::path;
use moira::paths::Dirs;
use moira::registry::{Origin, Registry, Revocation, Right, TrashRow, TrashState};

const SESSION_A: &str = "11111111-1111-4111-8111-111111111111";
const DEAD_PID: i64 = 4_000_000_000;

fn real_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn r(p: &Path) -> identity::Resolved {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

fn sandbox() -> Sandbox {
    let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
    let root = PathBuf::from(r(dir.path()).final_path.as_str());
    Sandbox { _dir: dir, root }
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

fn fake_hosts() -> HostPaths {
    HostPaths {
        windows_dir: Some(r"C:\Windows".into()),
        git_install: Some(r"C:\Program Files\Git".into()),
        program_files: Some(r"C:\Program Files".into()),
        local_app_data: Some(r"C:\Users\u\AppData\Local".into()),
    }
}

struct Accept;
impl Confirmer for Accept {
    fn confirm(&self, _: &Action) -> Result<(), MoiraError> {
        Ok(())
    }
}

/// A terminal under an Explorer session: the operator.
fn operator_chain() -> Option<Vec<ProcInfo>> {
    let image = |n: &str| match n {
        "explorer.exe" => r"C:\Windows\explorer.exe".to_string(),
        _ => r"C:\Program Files\Git\usr\bin\mintty.exe".to_string(),
    };
    Some(
        ["mintty.exe", "explorer.exe"]
            .iter()
            .enumerate()
            .map(|(i, n)| ProcInfo {
                pid: 500 + i as u32,
                parent: 501 + i as u32,
                exe: n.to_string(),
                image: Some(image(n)),
            })
            .collect(),
    )
}

struct World {
    fake: Fake,
    dirs: Dirs,
    sb: Sandbox,
    now: i64,
}

impl World {
    fn root(&self) -> &Path {
        &self.sb.root
    }
    fn temp(&self) -> PathBuf {
        self.sb.root.join("temp")
    }
    fn ctx<'a>(&'a self, env: Env, cwd: &Path, now: i64) -> Context<'a> {
        Context {
            env,
            cwd: cwd.to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now,
            ancestors: &operator_chain,
            hosts: &fake_hosts,
            confirmer: &Accept,
            fault: None,
            trash_root: Some(self.sb.root.join("trash-root")),
        }
    }
    fn run_with(&self, now: i64, fault: Option<&str>, env: &Env, cwd: &Path, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut ctx = self.ctx(env.clone(), cwd, now);
        ctx.fault = fault.map(str::to_string);
        cli::run(&args, &ctx)
    }
    fn run(&self, env: &Env, cwd: &Path, args: &[&str]) -> Result<String, Failure> {
        self.run_with(self.now, None, env, cwd, args)
    }
    /// `moira rm` as the session of `SESSION_A`, from the sandbox root.
    fn rm(&self, operands: &[&Path]) -> Result<String, Failure> {
        self.rm_with(self.now, None, operands)
    }
    fn rm_with(&self, now: i64, fault: Option<&str>, operands: &[&Path]) -> Result<String, Failure> {
        let mut args = vec!["rm"];
        let texts: Vec<String> = operands.iter().map(|p| p.display().to_string()).collect();
        args.extend(texts.iter().map(String::as_str));
        self.run_with(now, fault, &session_env(), self.root(), &args)
    }
    fn start(&self) {
        moira::startup::start(&self.fake, &self.dirs, self.now).unwrap();
    }
    fn registry(&self) -> Registry {
        Registry::open(&self.dirs.db_dir).unwrap()
    }
    /// The operator accepts the configuration as it stands.
    fn accept(&self) {
        moira::config::accept_locations(&self.fake, &self.dirs, &mut self.registry(), self.now).unwrap();
    }
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.root().join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    /// A folder made by `moira mktemp` for the session of `SESSION_A`.
    fn mktemp(&self) -> PathBuf {
        let out = self.run(&session_env(), self.root(), &["mktemp"]).unwrap();
        PathBuf::from(out.trim())
    }
    fn mktemp_at(&self, now: i64) -> PathBuf {
        let out = self.run_with(now, None, &session_env(), self.root(), &["mktemp"]).unwrap();
        PathBuf::from(out.trim())
    }
    /// A right made by the operator, as a fixture.
    fn grant(&self, dir: &Path) {
        self.grant_in(dir, &format!("session:{SESSION_A}"));
    }
    fn grant_in(&self, dir: &Path, scope: &str) {
        self.registry()
            .put_right(&Right {
                identity: r(dir).identity,
                path: dir.display().to_string(),
                scope: scope.to_string(),
                origin: Origin::Grant,
                created_at: self.now,
                last_seen_at: self.now,
                expires_at: self.now + 86_400,
                moved_in_floor: None,
            })
            .unwrap();
    }
    fn rights(&self) -> Vec<Right> {
        self.registry().rights().unwrap()
    }
}

fn world() -> World {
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
        config_dir: root.join("cfg"),
        db_dir: root.join("db"),
    };
    let w = World {
        fake,
        dirs,
        sb,
        now: real_now(),
    };
    w.start();
    w
}

fn plain_env() -> Env {
    let keep = ["PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"];
    Env::from_pairs(std::env::vars().filter(|(k, _)| keep.contains(&k.to_ascii_uppercase().as_str())))
}

fn session_env() -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("CLAUDE_CODE_SESSION_ID".into(), SESSION_A.into()));
    Env::from_pairs(pairs)
}

fn git(dir: &Path, args: &[&str]) {
    let mut c = Command::new("git");
    c.args(args).current_dir(dir).env_clear();
    for (k, v) in plain_env().iter() {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn repo(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).unwrap();
    git(path, &["init", "-q"]);
    git(path, &["config", "core.hooksPath", "no-such-hooks-folder"]);
    git(path, &["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"]);
    path.to_path_buf()
}

fn repo_key(repo: &Path) -> String {
    let id = r(&repo.join(".git")).identity;
    format!("repo:{}", id.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn junction(root: &Path, link: &Path, target: &Path) {
    assert!(target.starts_with(root) && link.starts_with(root), "a test link stays inside the test folder");
    let out = Command::new("cmd")
        .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

fn expect_code(res: Result<String, Failure>, code: Code, exit: u8) -> Failure {
    let f = res.expect_err("a refusal was expected");
    assert_eq!(f.code, exit, "{}", f.stderr);
    assert!(f.stderr.contains(code.as_str()), "{} not in {}", code.as_str(), f.stderr);
    f
}

fn removed(p: &Path) -> String {
    format!("removed {}\n", r(p).final_path)
}

fn filled(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub/deeper")).unwrap();
    std::fs::write(dir.join("a.txt"), "a").unwrap();
    std::fs::write(dir.join("sub/b.txt"), "b").unwrap();
    std::fs::write(dir.join("sub/deeper/c.txt"), "c").unwrap();
}

fn detached_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".moira-del-"))
        .collect()
}

fn trash_rows(w: &World) -> Vec<TrashRow> {
    w.registry().trash_rows().unwrap()
}

/// What a refusal must leave as it was.
fn snap(w: &World) -> (Vec<Right>, Vec<TrashRow>) {
    (w.rights(), trash_rows(w))
}

// ------------------------------------------------------------- the happy path

#[test]
fn a_folder_made_by_mktemp_is_removed_with_its_tree_and_its_right() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let line = removed(&m);
    assert_eq!(w.rm(&[&m]).unwrap(), line);
    assert!(!m.exists());
    assert!(detached_names(&w.temp()).is_empty());
    assert!(w.rights().is_empty());
    assert!(trash_rows(&w).is_empty());
    let listing = w.run(&session_env(), w.root(), &["ls"]).unwrap();
    assert!(!listing.contains(&m.display().to_string()), "{listing}");
}

#[test]
fn a_file_under_a_granted_folder_is_removed_alone() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let file = m.join("sub/b.txt");
    let line = removed(&file);
    assert_eq!(w.rm(&[&file]).unwrap(), line);
    assert!(!file.exists() && m.join("a.txt").exists());
    assert_eq!(w.rights().len(), 1);
}

#[test]
fn read_only_files_and_folders_inside_the_tree_are_removed() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    for p in [m.join("a.txt"), m.join("sub/deeper/c.txt"), m.join("sub/deeper")] {
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(&p, perm).unwrap();
    }
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
}

#[test]
fn a_hard_link_inside_the_tree_removes_only_its_own_name() {
    let w = world();
    let outside = w.dir("outside");
    std::fs::write(outside.join("x.txt"), "kept").unwrap();
    let m = w.mktemp();
    std::fs::hard_link(outside.join("x.txt"), m.join("link.txt")).unwrap();
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    assert_eq!(std::fs::read_to_string(outside.join("x.txt")).unwrap(), "kept");
}

#[test]
fn a_duplicate_operand_and_an_operand_inside_another_are_absorbed() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let child = m.join("sub");
    let line = removed(&m);
    assert_eq!(w.rm(&[&m, &child, &m]).unwrap(), line);
    assert!(!m.exists());
    assert!(trash_rows(&w).is_empty());
}

#[test]
fn a_target_under_a_protected_self_location_is_detached_beside_it() {
    let w = world();
    let profile = w.root().join("profile");
    std::fs::write(
        w.dirs.config_file(),
        format!(
            "schema = 1\n[[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"self\"\n[default]\nmode = \"created\"\ntrash = \"none\"\n",
            profile.display()
        ),
    )
    .unwrap();
    w.accept();
    let d = w.dir("profile/granted");
    filled(&d);
    w.grant(&d);
    let line = removed(&d);
    assert_eq!(w.rm(&[&d]).unwrap(), line);
    assert!(!d.exists() && profile.exists());
}

// ------------------------------------------------------------------ refusals

#[test]
fn a_folder_never_granted_is_refused_and_stays_intact() {
    let w = world();
    let d = w.dir("temp/plain");
    filled(&d);
    let before = snap(&w);
    let f = expect_code(w.rm(&[&d]), Code::NotGranted, 1);
    assert_eq!(snap(&w), before);
    assert!(f.stderr.contains("moira mktemp"), "{}", f.stderr);
    assert!(f.stderr.starts_with("moira: refused "), "{}", f.stderr);
    assert!(d.join("sub/deeper/c.txt").exists());
}

#[test]
fn an_expired_right_is_refused_as_expired_and_the_folder_stays() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let before = snap(&w);
    expect_code(w.rm_with(w.now + 90_000, None, &[&m]), Code::Expired, 1);
    assert_eq!(snap(&w), before);
    assert!(m.join("a.txt").exists());
}

#[test]
fn an_eligible_right_above_wins_over_an_expired_one_below() {
    let w = world();
    let m = w.mktemp();
    let sub = m.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    w.registry()
        .put_right(&Right {
            identity: r(&sub).identity,
            path: sub.display().to_string(),
            scope: format!("session:{SESSION_A}"),
            origin: Origin::Grant,
            created_at: 1,
            last_seen_at: 1,
            expires_at: 2,
            moved_in_floor: None,
        })
        .unwrap();
    w.rm(&[&sub]).unwrap();
    assert!(!sub.exists());
}

#[test]
fn a_right_of_another_scope_does_not_cover() {
    let w = world();
    let d = w.dir("other");
    w.grant_in(&d, "session:22222222-2222-4222-8222-222222222222");
    let before = snap(&w);
    expect_code(w.rm(&[&d]), Code::NotGranted, 1);
    assert_eq!(snap(&w), before);
    assert!(d.exists());
}

fn revocation(identity: Identity, path: &Path) -> Revocation {
    Revocation {
        identity,
        path: if path.exists() { r(path).final_path.as_str().to_string() } else { path.display().to_string() },
        scope: "session:22222222-2222-4222-8222-222222222222".into(),
        reason: "test".into(),
        created_at: 1,
    }
}

#[test]
fn a_revocation_of_an_ancestor_refuses_a_descendant_that_has_its_own_right() {
    let w = world();
    let d = w.mktemp();
    let a = d.join("a");
    std::fs::create_dir_all(&a).unwrap();
    w.grant(&a);
    w.registry().put_revocation(&revocation(r(&d).identity, &d)).unwrap();
    let before = snap(&w);
    expect_code(w.rm(&[&a]), Code::Revoked, 1);
    assert_eq!(snap(&w), before);
    assert!(a.exists());
}

#[test]
fn a_revocation_found_only_by_path_is_honoured() {
    let w = world();
    let d = w.mktemp();
    let a = d.join("a");
    std::fs::create_dir_all(&a).unwrap();
    w.registry().put_revocation(&revocation(Identity::new(1, [9; 16]), &d)).unwrap();
    let before = snap(&w);
    expect_code(w.rm(&[&a]), Code::Revoked, 1);
    assert_eq!(snap(&w), before);
    assert!(a.exists());
}

#[test]
fn a_revocation_of_something_inside_the_tree_refuses_the_whole_tree() {
    let w = world();
    let d = w.mktemp();
    let inner = d.join("inner");
    std::fs::create_dir_all(&inner).unwrap();
    w.registry().put_revocation(&revocation(r(&inner).identity, Path::new(r"C:\elsewhere"))).unwrap();
    let before = snap(&w);
    expect_code(w.rm(&[&d]), Code::Revoked, 1);
    assert_eq!(snap(&w), before);
    assert!(inner.exists());
    let d2 = w.mktemp();
    let deep = d2.join("deep");
    std::fs::create_dir_all(&deep).unwrap();
    w.registry().put_revocation(&revocation(Identity::new(1, [8; 16]), &deep)).unwrap();
    let before = snap(&w);
    expect_code(w.rm(&[&d2]), Code::Revoked, 1);
    assert_eq!(snap(&w), before);
    assert!(deep.exists());
}

#[test]
fn a_junction_inside_the_tree_is_refused_before_anything_moves() {
    let w = world();
    let witness = w.dir("witness");
    std::fs::write(witness.join("keep.txt"), "kept").unwrap();
    let m = w.mktemp();
    filled(&m);
    junction(w.root(), &m.join("link"), &witness);
    let before = snap(&w);
    let f = expect_code(w.rm(&[&m]), Code::Reparse, 1);
    assert_eq!(snap(&w), before);
    assert!(f.stderr.contains("link"), "{}", f.stderr);
    assert_eq!(std::fs::read_to_string(witness.join("keep.txt")).unwrap(), "kept");
    assert!(m.join("sub/deeper/c.txt").exists());
    assert!(detached_names(&w.temp()).is_empty());
    assert!(trash_rows(&w).is_empty());
    std::fs::remove_dir(m.join("link")).unwrap();
}

#[test]
fn a_directory_symlink_inside_the_tree_is_refused() {
    let w = world();
    let witness = w.dir("witness");
    std::fs::write(witness.join("keep.txt"), "kept").unwrap();
    let m = w.mktemp();
    if std::os::windows::fs::symlink_dir(&witness, m.join("sym")).is_err() {
        eprintln!("skipped: this account may not create symbolic links");
        return;
    }
    expect_code(w.rm(&[&m]), Code::Reparse, 1);
    assert!(witness.join("keep.txt").exists() && m.exists());
    std::fs::remove_dir(m.join("sym")).unwrap();
}

#[test]
fn a_zone_root_is_refused_even_under_a_covering_right() {
    let w = world();
    let zone = w.temp();
    w.grant(&zone);
    let before = snap(&w);
    expect_code(w.rm(&[&zone]), Code::Protected, 1);
    assert_eq!(snap(&w), before);
    assert!(zone.exists());
}

#[test]
fn an_ancestor_of_the_database_is_refused_even_under_a_covering_right() {
    let w = world();
    let root = w.root().to_path_buf();
    w.grant(&root);
    let before = snap(&w);
    expect_code(w.rm(&[&root]), Code::Protected, 1);
    assert_eq!(snap(&w), before);
    assert!(w.dirs.db_dir.exists());
}

#[test]
fn a_main_repository_root_and_its_git_common_dir_are_refused_under_a_covering_right() {
    let w = world();
    let repo = repo(&w.root().join("repo"));
    w.run(&plain_env(), &repo, &["mktemp"]).unwrap();
    let key = repo_key(&repo);
    w.grant_in(&repo, &key);
    for target in [repo.clone(), repo.join(".git")] {
        let f = w.run(&plain_env(), &repo, &["rm", target.to_str().unwrap()]).unwrap_err();
        assert_eq!(f.code, 1, "{}", f.stderr);
        assert!(f.stderr.contains("MOIRA-E-PROTECTED"), "{}", f.stderr);
        assert!(target.exists());
    }
}

#[test]
fn a_folder_named_git_is_refused_whatever_its_case() {
    let w = world();
    let g = w.mktemp();
    let dot = g.join(".GiT");
    std::fs::create_dir_all(&dot).unwrap();
    let before = snap(&w);
    let f = expect_code(w.rm(&[&dot]), Code::Protected, 1);
    assert_eq!(snap(&w), before);
    assert!(f.stderr.contains(".GiT"), "{}", f.stderr);
    assert!(dot.exists());
}

#[test]
fn a_target_that_contains_the_working_directory_is_busy() {
    let w = world();
    let m = w.mktemp();
    let inside = m.join("sub");
    std::fs::create_dir_all(&inside).unwrap();
    let f = w
        .run(&session_env(), &inside, &["rm", m.to_str().unwrap()])
        .unwrap_err();
    assert_eq!(f.code, 1);
    assert!(f.stderr.contains("MOIRA-E-BUSY") && f.stderr.contains("cd .."), "{}", f.stderr);
    assert!(m.exists());
}

#[test]
fn a_target_whose_location_keeps_a_trash_is_refused_when_the_trash_is_unavailable_and_nothing_changes() {
    let w = world();
    std::fs::write(w.root().join("trash-root"), "a file where the trash should be").unwrap();
    let d = w.dir("kept");
    filled(&d);
    w.grant(&d);
    let before = snap(&w);
    expect_code(w.rm(&[&d]), Code::NoTrash, 1);
    assert_eq!(snap(&w), before);
    assert!(d.join("sub/deeper/c.txt").exists());
    assert!(detached_names(w.root()).is_empty());
    assert_eq!(w.rights().len(), 1);
}

#[test]
fn a_main_repository_moved_into_a_mktemp_folder_is_refused_as_protected() {
    let w = world();
    let repo = repo(&w.root().join("repo"));
    let out = w.run(&session_env(), &repo, &["mktemp"]).unwrap();
    let m = PathBuf::from(out.trim());
    std::fs::rename(&repo, m.join("repo")).unwrap();
    let before = snap(&w);
    expect_code(w.rm(&[&m]), Code::Protected, 1);
    assert_eq!(snap(&w), before);
    assert!(m.join("repo/.git").exists());
}

#[test]
fn a_repository_cloned_inside_the_folder_after_the_right_is_removed() {
    let w = world();
    let source = repo(&w.root().join("source"));
    let m = w.mktemp();
    git(&m, &["clone", "-q", "--no-hardlinks", source.to_str().unwrap(), "clone"]);
    assert!(m.join("clone/.git").is_dir());
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    assert!(source.join(".git").exists());
}

#[test]
fn the_git_file_of_a_worktree_inside_the_folder_is_accepted() {
    let w = world();
    let main = repo(&w.root().join("main"));
    let m = w.mktemp();
    git(&main, &["worktree", "add", "-q", "--detach", m.join("wt").to_str().unwrap()]);
    assert!(m.join("wt/.git").is_file());
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    assert!(main.join(".git").is_dir());
}

#[test]
fn a_folder_with_older_creation_time_moved_in_is_refused_as_moved_in() {
    let w = world();
    let old = w.dir("old");
    std::fs::write(old.join("f.txt"), "f").unwrap();
    let later = w.now + 3_600;
    let m = w.mktemp_at(later);
    std::fs::rename(&old, m.join("old")).unwrap();
    let before = snap(&w);
    expect_code(w.rm_with(later, None, &[&m]), Code::MovedIn, 1);
    assert_eq!(snap(&w), before);
    assert!(m.join("old/f.txt").exists());
    let direct = m.join("old");
    let before = snap(&w);
    expect_code(w.rm_with(later, None, &[&direct]), Code::MovedIn, 1);
    assert_eq!(snap(&w), before);
}

/// A file written before the folder `mktemp_at(later)` makes, so it counts as older than the right.
fn older_file(w: &World, rel: &str) -> PathBuf {
    let p = w.root().join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, "kept").unwrap();
    p
}

/// Fails if the exception for files with a name outside the trees is removed.
#[test]
fn an_older_file_with_a_name_outside_the_tree_is_removed_and_the_other_name_survives() {
    let w = world();
    let x = older_file(&w, "outside/x.txt");
    let later = w.now + 3_600;
    let m = w.mktemp_at(later);
    std::fs::hard_link(&x, m.join("l.txt")).unwrap();
    w.rm_with(later, None, &[&m]).unwrap();
    assert!(!m.exists());
    assert_eq!(std::fs::read_to_string(&x).unwrap(), "kept");
}

/// Fails if a file is accepted on `links >= 1` instead of `links > names inside the trees`.
#[test]
fn an_older_file_with_a_single_name_is_refused_as_moved_in() {
    let w = world();
    let f = older_file(&w, "old/f.txt");
    let later = w.now + 3_600;
    let m = w.mktemp_at(later);
    std::fs::rename(&f, m.join("f.txt")).unwrap();
    let before = snap(&w);
    let f = expect_code(w.rm_with(later, None, &[&m]), Code::MovedIn, 1);
    assert!(!f.stderr.contains("every other name"), "{}", f.stderr);
    assert_eq!(snap(&w), before);
    assert_eq!(std::fs::read_to_string(m.join("f.txt")).unwrap(), "kept");
}

fn short_name(p: &Path) -> String {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), 1024) };
    assert!(n > 0 && n < 1024, "GetShortPathNameW failed for {}", p.display());
    let short = std::ffi::OsString::from_wide(&buf[..n as usize]);
    Path::new(&short).file_name().unwrap().to_string_lossy().into_owned()
}

/// Fails if the link count counts the 8.3 short name as a second name.
#[test]
fn an_older_file_with_a_long_and_a_short_name_but_one_link_is_refused_as_moved_in() {
    let w = world();
    let f = older_file(&w, "old/a long file name.txt");
    let later = w.now + 3_600;
    let m = w.mktemp_at(later);
    let moved = m.join("a long file name.txt");
    std::fs::rename(&f, &moved).unwrap();
    assert_ne!(short_name(&moved), "a long file name.txt", "the volume gives this file no 8.3 name");
    let before = snap(&w);
    expect_code(w.rm_with(later, None, &[&m]), Code::MovedIn, 1);
    assert_eq!(snap(&w), before);
    assert_eq!(std::fs::read_to_string(&moved).unwrap(), "kept");
}

/// Fails if names inside the trees are not subtracted, or are counted once per file instead of once per name.
#[test]
fn an_older_file_whose_names_all_lie_in_the_tree_is_refused_as_moved_in() {
    let w = world();
    let x = older_file(&w, "outside/x.txt");
    let later = w.now + 3_600;
    let m = w.mktemp_at(later);
    std::fs::hard_link(&x, m.join("a.txt")).unwrap();
    std::fs::hard_link(&x, m.join("b.txt")).unwrap();
    std::fs::remove_file(&x).unwrap();
    let before = snap(&w);
    let f = expect_code(w.rm_with(later, None, &[&m]), Code::MovedIn, 1);
    assert!(f.stderr.contains("every other name of this file lies in the trees being removed"), "{}", f.stderr);
    assert_eq!(snap(&w), before);
    assert_eq!(std::fs::read_to_string(m.join("a.txt")).unwrap(), "kept");
}

/// Fails if names are counted per tree instead of over the union of the operands.
#[test]
fn two_operands_that_hold_the_only_two_names_of_an_older_file_are_refused() {
    let w = world();
    let x = older_file(&w, "outside/x.txt");
    let later = w.now + 3_600;
    let (m1, m2) = (w.mktemp_at(later), w.mktemp_at(later));
    std::fs::hard_link(&x, m1.join("a.txt")).unwrap();
    std::fs::hard_link(&x, m2.join("b.txt")).unwrap();
    std::fs::remove_file(&x).unwrap();
    let before = snap(&w);
    expect_code(w.rm_with(later, None, &[&m1, &m2]), Code::MovedIn, 1);
    assert_eq!(snap(&w), before);
    assert!(m1.join("a.txt").exists() && m2.join("b.txt").exists());
}

/// Fails if folders older than the floor are left out of the moved-in check.
#[test]
fn an_older_folder_is_refused_even_when_its_files_have_names_outside() {
    let w = world();
    let x = older_file(&w, "outside/x.txt");
    let old = w.dir("old");
    std::fs::hard_link(&x, old.join("l.txt")).unwrap();
    let later = w.now + 3_600;
    let m = w.mktemp_at(later);
    std::fs::rename(&old, m.join("old")).unwrap();
    let before = snap(&w);
    expect_code(w.rm_with(later, None, &[&m]), Code::MovedIn, 1);
    assert_eq!(snap(&w), before);
    assert!(m.join("old/l.txt").exists());
}

#[test]
fn a_granted_folder_is_not_subject_to_the_moved_in_rule() {
    let w = world();
    let d = w.dir("temp/older");
    std::fs::write(d.join("f.txt"), "f").unwrap();
    let g = w.now + 3_600;
    w.registry()
        .put_right(&Right {
            identity: r(&d).identity,
            path: d.display().to_string(),
            scope: format!("session:{SESSION_A}"),
            origin: Origin::Grant,
            created_at: g,
            last_seen_at: g,
            expires_at: g + 86_400,
            moved_in_floor: None,
        })
        .unwrap();
    w.rm_with(g, None, &[&d]).unwrap();
    assert!(!d.exists());
}

// -------------------------------------------------------------- all or nothing

#[test]
fn a_refused_operand_leaves_the_others_untouched() {
    let w = world();
    let a = w.mktemp();
    filled(&a);
    let b = w.dir("temp/never-granted");
    let before = snap(&w);
    let f = expect_code(w.rm(&[&a, &b]), Code::NotGranted, 1);
    assert_eq!(snap(&w), before);
    assert_eq!(f.stderr.matches("moira: refused ").count(), 1, "{}", f.stderr);
    assert!(a.join("sub/deeper/c.txt").exists() && b.exists());
}

#[test]
fn every_refused_operand_gets_its_own_line() {
    let w = world();
    let b = w.dir("temp/b");
    let c = w.dir("temp/c");
    let f = expect_code(w.rm(&[&b, &c]), Code::NotGranted, 1);
    assert_eq!(f.stderr.matches("moira: refused ").count(), 2, "{}", f.stderr);
}

#[test]
fn a_busy_operand_puts_the_one_already_detached_back() {
    let w = world();
    let a = w.mktemp();
    filled(&a);
    let b = w.mktemp();
    std::fs::write(b.join("open.txt"), "o").unwrap();
    let held = std::fs::File::open(b.join("open.txt")).unwrap();
    let f = expect_code(w.rm(&[&a, &b]), Code::Busy, 1);
    assert!(f.stderr.contains("open"), "{}", f.stderr);
    drop(held);
    assert_eq!(std::fs::read_to_string(a.join("sub/b.txt")).unwrap(), "b");
    assert!(b.join("open.txt").exists());
    assert!(detached_names(&w.temp()).is_empty());
    assert!(trash_rows(&w).is_empty());
    assert_eq!(w.rights().len(), 2);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_target_replaced_before_the_move_is_refused_as_changed() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let before = snap(&w);
    expect_code(w.rm_with(w.now, Some("rm_replace_target"), &[&m]), Code::Changed, 1);
    assert_eq!(snap(&w), before);
    let swapped = PathBuf::from(format!("{}.swapped", m.display()));
    assert!(swapped.join("sub/deeper/c.txt").exists() && m.is_dir());
    assert!(detached_names(&w.temp()).is_empty());
    assert!(trash_rows(&w).is_empty());
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_target_gone_before_the_move_is_refused_as_changed() {
    let w = world();
    let m = w.mktemp();
    expect_code(w.rm_with(w.now, Some("rm_vanish_target"), &[&m]), Code::Changed, 1);
    assert!(trash_rows(&w).is_empty());
    assert_eq!(w.rights().len(), 1);
}

#[test]
fn a_locked_database_is_refused_as_db_after_the_timeout_and_nothing_changes() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let lock = rusqlite::Connection::open(w.dirs.db_dir.join("moira.db")).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let before = snap(&w);
    expect_code(w.rm_with(w.now + 1_000, None, &[&m]), Code::Db, 1);
    assert_eq!(snap(&w), before);
    lock.execute_batch("ROLLBACK").unwrap();
    assert!(m.join("sub/deeper/c.txt").exists());
    assert!(detached_names(&w.temp()).is_empty());
}

#[test]
fn a_clock_moved_back_refuses_everything() {
    let w = world();
    let m = w.mktemp();
    w.mktemp_at(w.now + 1_000);
    let before = snap(&w);
    expect_code(w.rm(&[&m]), Code::Clock, 1);
    assert_eq!(snap(&w), before);
    assert!(m.exists());
}

// ------------------------------------------------------------------ usage

fn usage(args: &[&str]) -> Failure {
    let w = world();
    let f = w.run(&session_env(), w.root(), args).unwrap_err();
    assert_eq!(f.code, 2, "{}", f.stderr);
    f
}

#[test]
fn recursive_and_force_options_are_usage_errors() {
    for flag in ["-r", "-f", "-rf", "-fr", "-R", "--recursive"] {
        let f = usage(&["rm", flag, "x"]);
        assert!(f.stderr.contains("moira rm is always recursive"), "{flag}: {}", f.stderr);
    }
}

#[test]
fn rm_without_an_operand_or_with_an_unknown_option_is_a_usage_error() {
    usage(&["rm"]);
    usage(&["rm", "--"]);
    usage(&["rm", "--bogus", "x"]);
}

#[test]
fn double_dash_ends_the_options() {
    let w = world();
    let f = w.run(&session_env(), w.root(), &["rm", "--", "-r"]).unwrap_err();
    assert_eq!(f.code, 1, "{}", f.stderr);
    assert!(f.stderr.starts_with("moira: refused "), "{}", f.stderr);
}

#[test]
fn rm_is_allowed_from_a_tool_call() {
    let w = world();
    let m = w.mktemp();
    let claude = || {
        Some(vec![ProcInfo {
            pid: 1,
            parent: 2,
            exe: "claude.exe".into(),
            image: Some(r"C:\Elsewhere\claude.exe".into()),
        }])
    };
    let mut ctx = w.ctx(session_env(), w.root(), w.now);
    ctx.ancestors = &claude;
    let args = vec!["rm".to_string(), m.display().to_string()];
    cli::run(&args, &ctx).unwrap();
    assert!(!m.exists());
}

// ------------------------------------------------------------------ recovery

/// What an `rm` that died after detaching leaves behind.
fn strand(w: &World, dir: &Path, state: TrashState, owner: (i64, i64)) -> (PathBuf, String) {
    let now = r(dir);
    let parent = r(dir.parent().unwrap());
    let id = "ABCDEFGHIJKLMNOP".to_string();
    let detached = dir.parent().unwrap().join(format!(".moira-del-{id}"));
    let mut reg = w.registry();
    reg.insert_trash(&TrashRow {
        id: id.clone(),
        trash_dir: now.identity,
        object: now.identity,
        original_path: now.final_path.as_str().to_string(),
        parent: parent.identity,
        scope: format!("session:{SESSION_A}"),
        state: TrashState::Staged,
        created_at: w.now,
        purge_after: w.now,
        owner_pid: Some(owner.0),
        owner_start: Some(owner.1),
        entry_count: Some(0),
    })
    .unwrap();
    if state == TrashState::Deleting {
        let tree: Vec<Identity> = std::iter::once(now.identity)
            .chain(moira::walk::walk(&now, &moira::walk::Limits::default()).unwrap().iter().map(|e| e.identity))
            .collect();
        let item = moira::registry::Deleting {
            id: &id,
            tree,
            ancestors: &[],
            path: now.final_path.as_str(),
        };
        reg.start_deleting(&[item]).unwrap();
    }
    std::fs::rename(dir, &detached).unwrap();
    (detached, id)
}

#[test]
fn a_staged_folder_of_a_finished_rm_is_put_back_by_the_next_rm() {
    let w = world();
    let lost = w.mktemp();
    filled(&lost);
    let (detached, _) = strand(&w, &lost, TrashState::Staged, (DEAD_PID, 1));
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(!detached.exists());
    assert_eq!(std::fs::read_to_string(lost.join("sub/b.txt")).unwrap(), "b");
    assert!(trash_rows(&w).is_empty());
    assert_eq!(w.rights().len(), 1);
}

#[test]
fn a_deleting_folder_of_a_finished_rm_is_finished_by_the_next_rm() {
    let w = world();
    let lost = w.mktemp();
    filled(&lost);
    let (detached, _) = strand(&w, &lost, TrashState::Deleting, (DEAD_PID, 1));
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(!detached.exists() && !lost.exists());
    assert!(trash_rows(&w).is_empty());
}

#[test]
fn a_row_whose_folder_was_never_detached_is_just_dropped() {
    let w = world();
    let lost = w.mktemp();
    let (detached, _) = strand(&w, &lost, TrashState::Staged, (DEAD_PID, 1));
    std::fs::rename(&detached, &lost).unwrap();
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(lost.exists());
    assert!(trash_rows(&w).is_empty());
}

#[test]
fn a_row_that_cannot_be_settled_stays_and_does_not_stop_the_rm() {
    let w = world();
    let lost = w.mktemp();
    let (detached, _) = strand(&w, &lost, TrashState::Staged, (DEAD_PID, 1));
    std::fs::create_dir(&lost).unwrap();
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(detached.exists());
    assert_eq!(trash_rows(&w).len(), 1);
}

#[test]
fn a_folder_detached_by_a_running_rm_is_left_alone() {
    let w = world();
    let busy = w.mktemp();
    filled(&busy);
    let me = (i64::from(std::process::id()), moira::detach::own_start().unwrap());
    let (detached, _) = strand(&w, &busy, TrashState::Staged, me);
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(detached.exists());
    assert_eq!(trash_rows(&w).len(), 1);
}

#[test]
fn a_folder_left_detached_is_refused_by_rm_and_by_grant() {
    let w = world();
    let busy = w.mktemp();
    let me = (i64::from(std::process::id()), moira::detach::own_start().unwrap());
    let (detached, _) = strand(&w, &busy, TrashState::Staged, me);
    w.grant(&detached);
    expect_code(w.rm(&[&detached]), Code::Protected, 1);
    let args = ["grant", detached.to_str().unwrap(), "--session", SESSION_A];
    expect_code(w.run(&plain_env(), w.root(), &args), Code::Protected, 1);
    assert!(detached.exists());
}

#[test]
fn a_folder_named_like_a_detached_one_is_refused_by_name() {
    let w = world();
    let m = w.mktemp();
    let look_alike = m.join(".moira-del-ZZZZ");
    std::fs::create_dir_all(&look_alike).unwrap();
    expect_code(w.rm(&[&look_alike]), Code::Protected, 1);
    assert!(look_alike.exists());
}

#[test]
fn a_protected_object_found_in_a_stranded_deleting_folder_stops_its_recovery() {
    let w = world();
    let lost = w.mktemp();
    filled(&lost);
    let (detached, _) = strand(&w, &lost, TrashState::Deleting, (DEAD_PID, 1));
    let claude = w.root().join("profile/.claude");
    std::fs::write(claude.join("settings.json"), "kept").unwrap();
    std::fs::rename(&claude, detached.join("claude")).unwrap();
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert_eq!(std::fs::read_to_string(detached.join("claude/settings.json")).unwrap(), "kept");
    assert!(detached.join("a.txt").exists());
    assert_eq!(trash_rows(&w).len(), 1);
}

#[test]
fn a_stranded_deleting_folder_under_a_revocation_is_not_recovered() {
    let w = world();
    let lost = w.mktemp();
    filled(&lost);
    let mut rev = revocation(Identity::new(1, [3; 16]), &lost);
    let (detached, _) = strand(&w, &lost, TrashState::Deleting, (DEAD_PID, 1));
    rev.path = r(&detached).final_path.as_str().replace(".moira-del-ABCDEFGHIJKLMNOP", lost.file_name().unwrap().to_str().unwrap());
    w.registry().put_revocation(&rev).unwrap();
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(detached.join("sub/deeper/c.txt").exists());
    assert_eq!(trash_rows(&w).len(), 1);
}

#[test]
fn a_stranded_deleting_folder_that_is_a_protected_object_is_not_recovered() {
    let w = world();
    let lost = w.mktemp();
    filled(&lost);
    let root = r(&lost);
    w.registry()
        .put_scope(&moira::registry::ScopeRow {
            scope: "repo:test".into(),
            main_root: Some((root.identity, root.final_path.as_str().to_string())),
            common_dir: None,
            last_seen_at: w.now,
        })
        .unwrap();
    let (detached, _) = strand(&w, &lost, TrashState::Deleting, (DEAD_PID, 1));
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(detached.join("sub/deeper/c.txt").exists());
    assert_eq!(trash_rows(&w).len(), 1);
}

// ------------------------------------------------------- what is deleted

#[test]
fn a_git_folder_older_than_the_right_is_refused() {
    let w = world();
    let d = w.dir("temp/elsewhere");
    std::fs::create_dir_all(d.join("src/.git")).unwrap();
    std::fs::write(d.join("src/.git/HEAD"), "ref").unwrap();
    let later = w.now + 3_600;
    w.registry()
        .put_right(&Right {
            identity: r(&d).identity,
            path: d.display().to_string(),
            scope: format!("session:{SESSION_A}"),
            origin: Origin::Grant,
            created_at: later,
            last_seen_at: later,
            expires_at: later + 86_400,
            moved_in_floor: None,
        })
        .unwrap();
    let before = snap(&w);
    let f = expect_code(w.rm_with(later, None, &[&d]), Code::Protected, 1);
    assert!(f.stderr.contains("git folder"), "{}", f.stderr);
    assert_eq!(snap(&w), before);
    assert!(d.join("src/.git/HEAD").exists());
}

#[test]
fn nested_rights_go_with_the_tree_and_the_right_of_the_parent_stays() {
    let w = world();
    let p = w.dir("temp/p");
    let d = w.dir("temp/p/d");
    let a = w.dir("temp/p/d/a");
    for x in [&p, &d, &a] {
        w.grant(x);
    }
    w.rm(&[&d]).unwrap();
    let left = w.rights();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].identity, r(&p).identity);
    assert!(p.exists() && !d.exists());
}

#[test]
fn a_read_only_file_reached_through_a_hard_link_keeps_its_attribute_and_content() {
    let w = world();
    let outside = w.dir("outside");
    let x = outside.join("x.txt");
    std::fs::write(&x, "kept").unwrap();
    let mut perm = std::fs::metadata(&x).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&x, perm).unwrap();
    let m = w.mktemp();
    std::fs::hard_link(&x, m.join("l.txt")).unwrap();
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    assert!(std::fs::metadata(&x).unwrap().permissions().readonly());
    assert_eq!(std::fs::read_to_string(&x).unwrap(), "kept");
}

// ------------------------------------------------------------------ the binary

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::process::Stdio;

    fn bin(home: &Path, cwd: &Path, extra: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("MOIRA_TEST", "1").env("MOIRA_HOME", home).env("CLAUDE_CODE_SESSION_ID", SESSION_A);
        c.env("MOIRA_TRASH_ROOT", home.with_file_name("trash-root"));
        for (k, v) in extra {
            c.env(k, v);
        }
        c.current_dir(cwd);
        c
    }

    struct Bin {
        sb: Sandbox,
        home: PathBuf,
        work: PathBuf,
    }

    fn bin_world() -> Bin {
        let sb = sandbox();
        let work = sb.root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let home = sb.root.join("home");
        Bin { sb, home, work }
    }

    impl Bin {
        fn mktemp(&self) -> PathBuf {
            let out = bin(&self.home, &self.sb.root, &[]).args(["mktemp", "--in"]).arg(&self.work).output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        }
        fn rm(&self, fault: &[(&str, &str)], target: &Path) -> std::process::Output {
            bin(&self.home, &self.sb.root, fault).arg("rm").arg(target).output().unwrap()
        }
        fn registry(&self) -> Registry {
            Registry::open(&self.home).unwrap()
        }
        /// An rm that stops once its removal is committed, until `flag` exists.
        fn rm_held(&self, target: &Path, flag: &Path) -> std::process::Child {
            let fault = format!("rm_wait_for_go:{}", flag.display());
            bin(&self.home, &self.sb.root, &[("MOIRA_FAULT", fault.as_str())])
                .arg("rm")
                .arg(target)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        }
        /// The folder the held rm detached, once its row says `deleting`.
        fn wait_until_deleting(&self) -> PathBuf {
            for _ in 0..400 {
                if let Ok(reg) = Registry::open_read_only(&self.home) {
                    if reg.trash_rows().is_ok_and(|rows| rows.iter().any(|t| t.state == TrashState::Deleting)) {
                        return self.work.join(detached_names(&self.work).pop().unwrap());
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            panic!("the held rm never reached the deleting state");
        }
    }

    #[test]
    fn a_file_held_open_during_the_removal_gives_partial_and_the_next_rm_finishes() {
        let b = bin_world();
        let (m, other) = (b.mktemp(), b.mktemp());
        filled(&m);
        let flag = b.sb.root.join("go");
        let child = b.rm_held(&m, &flag);
        let detached = b.wait_until_deleting();
        let held = std::fs::OpenOptions::new().read(true).share_mode(3).open(detached.join("sub/b.txt")).unwrap();
        std::fs::write(&flag, "").unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{err}");
        assert!(err.contains("MOIRA-E-PARTIAL") && err.contains(".moira-del-"), "{err}");
        assert!(out.stdout.is_empty());
        assert!(b.registry().rights().unwrap().iter().all(|r| r.identity == r_identity(&other)));
        assert_eq!(b.registry().trash_rows().unwrap()[0].state, TrashState::Deleting);

        drop(held);
        assert_eq!(b.rm(&[], &other).status.code(), Some(0));
        assert!(detached_names(&b.work).is_empty());
        assert!(b.registry().trash_rows().unwrap().is_empty());
    }

    fn r_identity(p: &Path) -> Identity {
        r(p).identity
    }

    #[test]
    fn a_revocation_written_after_the_authorization_puts_the_folder_back() {
        let b = bin_world();
        let m = b.mktemp();
        filled(&m);
        let before = b.registry().rights().unwrap();
        let flag = b.sb.root.join("go");
        let fault = format!("rm_wait_before_deleting:{}", flag.display());
        let child = bin(&b.home, &b.sb.root, &[("MOIRA_FAULT", fault.as_str())])
            .arg("rm")
            .arg(&m)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..400 {
            if !detached_names(&b.work).is_empty() && !b.registry().trash_rows().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(detached_names(&b.work).len(), 1);
        let inside = r(&b.work.join(&detached_names(&b.work)[0]).join("sub")).identity;
        b.registry()
            .put_revocation(&Revocation {
                identity: inside,
                path: r"C:\elsewhere".into(),
                scope: "session:22222222-2222-4222-8222-222222222222".into(),
                reason: "test".into(),
                created_at: 1,
            })
            .unwrap();
        std::fs::write(&flag, "").unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-REVOKED"), "{err}");
        assert!(m.join("sub/deeper/c.txt").exists());
        assert!(detached_names(&b.work).is_empty());
        assert!(b.registry().trash_rows().unwrap().is_empty());
        assert_eq!(b.registry().rights().unwrap(), before);
    }

    /// Fails if the moved-in check runs only at plan time and not again on the detached trees.
    #[test]
    fn the_outside_name_of_an_older_file_removed_after_the_plan_puts_the_folder_back() {
        let b = bin_world();
        let outside = b.sb.root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let x = outside.join("x.txt");
        std::fs::write(&x, "kept").unwrap();
        let later = (real_now() + 3_600).to_string();
        let clock = [("MOIRA_NOW", later.as_str())];
        let made = bin(&b.home, &b.sb.root, &clock).args(["mktemp", "--in"]).arg(&b.work).output().unwrap();
        assert_eq!(made.status.code(), Some(0), "{}", String::from_utf8_lossy(&made.stderr));
        let m = PathBuf::from(String::from_utf8_lossy(&made.stdout).trim());
        std::fs::hard_link(&x, m.join("l.txt")).unwrap();
        let before = b.registry().rights().unwrap();

        let flag = b.sb.root.join("go");
        let fault = format!("rm_wait_before_recheck:{}", flag.display());
        let child = bin(&b.home, &b.sb.root, &[("MOIRA_FAULT", fault.as_str()), clock[0]])
            .arg("rm")
            .arg(&m)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..400 {
            if !detached_names(&b.work).is_empty() && !b.registry().trash_rows().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(detached_names(&b.work).len(), 1);
        std::fs::remove_file(&x).unwrap();
        std::fs::write(&flag, "").unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-MOVED-IN"), "{err}");
        assert_eq!(std::fs::read_to_string(m.join("l.txt")).unwrap(), "kept");
        assert!(detached_names(&b.work).is_empty());
        assert!(b.registry().trash_rows().unwrap().is_empty());
        assert_eq!(b.registry().rights().unwrap(), before);
    }

    #[test]
    fn a_subfolder_replaced_by_a_junction_after_the_checks_is_not_followed() {
        let b = bin_world();
        let m = b.mktemp();
        filled(&m);
        let witness = b.sb.root.join("witness");
        std::fs::create_dir_all(&witness).unwrap();
        std::fs::write(witness.join("keep.txt"), "kept").unwrap();
        let flag = b.sb.root.join("go");
        let child = b.rm_held(&m, &flag);
        let detached = b.wait_until_deleting();
        std::fs::rename(detached.join("sub"), detached.join("sub.aside")).unwrap();
        junction(&b.sb.root, &detached.join("sub"), &witness);
        std::fs::write(&flag, "").unwrap();
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{err}");
        assert!(err.contains("MOIRA-E-PARTIAL") && err.contains("junction"), "{err}");
        assert_eq!(std::fs::read_to_string(witness.join("keep.txt")).unwrap(), "kept");
        std::fs::remove_dir(detached.join("sub")).unwrap();
    }

    #[test]
    fn content_moved_into_a_stranded_deleting_folder_is_not_deleted_by_its_recovery() {
        let b = bin_world();
        let (lost, other) = (b.mktemp(), b.mktemp());
        filled(&lost);
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_deleting")], &lost);
        assert_eq!(out.status.code(), Some(71), "{}", String::from_utf8_lossy(&out.stderr));
        let detached = b.work.join(detached_names(&b.work).pop().unwrap());
        let witness = b.sb.root.join("witness");
        std::fs::create_dir_all(&witness).unwrap();
        std::fs::write(witness.join("keep.txt"), "kept").unwrap();
        std::fs::rename(&witness, detached.join("moved-in")).unwrap();

        let next = b.rm(&[], &other);
        let err = String::from_utf8_lossy(&next.stderr);
        assert_eq!(next.status.code(), Some(0), "{err}");
        assert!(err.contains("warning") && err.contains("moved-in"), "{err}");
        assert_eq!(std::fs::read_to_string(detached.join("moved-in/keep.txt")).unwrap(), "kept");
        assert!(detached.join("a.txt").exists());
        assert_eq!(b.registry().trash_rows().unwrap().len(), 1);
    }

    #[test]
    fn the_binary_makes_fills_and_removes_a_folder() {
        let b = bin_world();
        let m = b.mktemp();
        filled(&m);
        let out = b.rm(&[], &m);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), removed_text(&m));
        assert!(!m.exists());
        let ls = bin(&b.home, &b.sb.root, &[]).args(["ls", "--all"]).output().unwrap();
        assert!(!String::from_utf8_lossy(&ls.stdout).contains("moira-"), "{}", String::from_utf8_lossy(&ls.stdout));
    }

    fn removed_text(gone: &Path) -> String {
        let parent = r(gone.parent().unwrap()).final_path;
        format!("removed {}\\{}\n", parent, gone.file_name().unwrap().to_string_lossy())
    }

    #[test]
    fn a_process_killed_after_the_detach_leaves_a_row_the_next_rm_puts_back() {
        let b = bin_world();
        let (lost, other) = (b.mktemp(), b.mktemp());
        filled(&lost);
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_detach")], &lost);
        assert_eq!(out.status.code(), Some(70), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!lost.exists());
        assert_eq!(detached_names(&b.work).len(), 1);
        let rows = b.registry().trash_rows().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, TrashState::Staged);

        let next = b.rm(&[], &other);
        assert_eq!(next.status.code(), Some(0), "{}", String::from_utf8_lossy(&next.stderr));
        assert_eq!(std::fs::read_to_string(lost.join("sub/b.txt")).unwrap(), "b");
        assert!(detached_names(&b.work).is_empty());
        assert!(b.registry().trash_rows().unwrap().is_empty());
        assert_eq!(b.rm(&[], &lost).status.code(), Some(0));
        assert!(!lost.exists());
    }

    #[test]
    fn a_process_killed_after_deleting_is_finished_by_the_next_rm() {
        let b = bin_world();
        let (lost, other) = (b.mktemp(), b.mktemp());
        filled(&lost);
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_deleting")], &lost);
        assert_eq!(out.status.code(), Some(71), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(detached_names(&b.work).len(), 1);
        assert_eq!(b.registry().trash_rows().unwrap()[0].state, TrashState::Deleting);
        assert_eq!(b.registry().rights().unwrap().len(), 1);

        let next = b.rm(&[], &other);
        assert_eq!(next.status.code(), Some(0), "{}", String::from_utf8_lossy(&next.stderr));
        assert!(detached_names(&b.work).is_empty() && !lost.exists());
        assert!(b.registry().trash_rows().unwrap().is_empty());
        assert!(b.registry().rights().unwrap().is_empty());
    }

    #[test]
    fn an_rm_given_no_operand_exits_with_a_usage_error() {
        let b = bin_world();
        let out = bin(&b.home, &b.sb.root, &[]).args(["rm", "-rf", "x"]).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("moira rm is always recursive"));
    }
}
