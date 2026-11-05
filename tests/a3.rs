//! Scope, tool-call detection, `mktemp`, `grant`, `ls` and the operator
//! commands. Most tests drive `cli::run` in process with an injected
//! environment, working directory, clock and process chain, so the Claude Code
//! session the tests themselves run in never leaks into a verdict.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use moira::caller::{Env, HostPaths, ProcInfo};
use moira::cli::{self, Context, Failure};
use moira::confirm::{Action, Confirmer};
use moira::error::{Code, MoiraError};
use moira::folders::FolderSource;
use moira::identity::{self, Identity};
use moira::mktemp;
use moira::path;
use moira::paths::Dirs;
use moira::registry::{Origin, Registry, Revocation, Right, TrashRow, TrashState};
use moira::scope::{self, GitProgram};
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

const NOW: i64 = 1_800_000_000;
const SESSION_A: &str = "11111111-1111-4111-8111-111111111111";
const SESSION_B: &str = "22222222-2222-4222-8222-222222222222";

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

struct World {
    fake: Fake,
    dirs: Dirs,
    sb: Sandbox,
}

fn chain_of(names: &[&str]) -> Option<Vec<ProcInfo>> {
    Some(
        names
            .iter()
            .enumerate()
            .map(|(i, n)| ProcInfo {
                pid: 500 + i as u32,
                parent: 501 + i as u32,
                exe: n.to_string(),
                image: Some(image_of(n)),
            })
            .collect(),
    )
}

/// Where each host name lives in the fabricated machine of `fake_hosts`;
/// any other name is a program from an arbitrary folder.
fn image_of(name: &str) -> String {
    match name {
        "explorer.exe" => r"C:\Windows\explorer.exe".into(),
        "mintty.exe" => r"C:\Program Files\Git\usr\bin\mintty.exe".into(),
        "WindowsTerminal.exe" => {
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.2_x64__abc\WindowsTerminal.exe".into()
        }
        "Code.exe" => r"C:\Program Files\Microsoft VS Code\Code.exe".into(),
        "impostor-mintty.exe" => r"D:\evil\mintty.exe".into(),
        other => format!(r"C:\Elsewhere\{other}"),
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

/// A confirmation that records what was shown and answers with `outcome`.
struct Asked {
    seen: std::cell::RefCell<Vec<Action>>,
    refuse: bool,
}
impl Confirmer for Asked {
    fn confirm(&self, a: &Action) -> Result<(), MoiraError> {
        self.seen.borrow_mut().push(a.clone());
        if self.refuse {
            Err(MoiraError::new(Code::NotConfirmed, "refused by the test"))
        } else {
            Ok(())
        }
    }
}

/// A terminal under an Explorer session: the operator.
fn no_ancestors() -> Option<Vec<ProcInfo>> {
    chain_of(&["mintty.exe", "explorer.exe"])
}

impl World {
    fn root(&self) -> &Path {
        &self.sb.root
    }
    fn temp(&self) -> PathBuf {
        self.sb.root.join("temp")
    }
    fn ctx<'a>(&'a self, env: Env, cwd: &Path) -> Context<'a> {
        Context {
            env,
            cwd: cwd.to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now: NOW,
            ancestors: &no_ancestors,
            hosts: &fake_hosts,
            confirmer: &Accept,
            fault: None,
            trash_root: Some(self.sb.root.join("trash-root")),
        }
    }
    fn run(&self, env: &Env, cwd: &Path, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        cli::run(&args, &self.ctx(env.clone(), cwd))
    }
    fn run_at(&self, now: i64, env: &Env, cwd: &Path, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut ctx = self.ctx(env.clone(), cwd);
        ctx.now = now;
        cli::run(&args, &ctx)
    }
    #[cfg(feature = "test-hooks")]
    fn run_fault(&self, fault: &str, env: &Env, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut ctx = self.ctx(env.clone(), self.root());
        ctx.fault = Some(fault.into());
        cli::run(&args, &ctx)
    }
    /// First start: creates the database and the state file.
    fn start(&self) {
        moira::startup::start(&self.fake, &self.dirs, NOW).unwrap();
    }
    fn registry(&self) -> Registry {
        Registry::open(&self.dirs.db_dir).unwrap()
    }
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.root().join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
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
    World { fake, dirs, sb }
}

/// The variables a child needs to run git, and nothing of a Claude Code session.
fn plain_env() -> Env {
    let keep = ["PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"];
    Env::from_pairs(std::env::vars().filter(|(k, _)| keep.contains(&k.to_ascii_uppercase().as_str())))
}

fn env_with(extra: &[(&str, &str)]) -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    Env::from_pairs(pairs)
}

fn session_env(id: &str) -> Env {
    env_with(&[("CLAUDE_CODE_SESSION_ID", id)])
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
    git(
        path,
        &["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"],
    );
    path.to_path_buf()
}

fn repo_key(repo: &Path) -> String {
    let id = r(&repo.join(".git")).identity;
    format!("repo:{}", id.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A `git` that records its invocation in the file named by FAKE_GIT_MARKER and fails.
fn fake_git_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fake-git");
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("fake_git.rs");
        std::fs::write(
            &src,
            "use std::io::Write;\nfn main() {\n    if let Ok(m) = std::env::var(\"FAKE_GIT_MARKER\") {\n        std::fs::write(m, \"called\").unwrap();\n    }\n    if std::env::var(\"FAKE_GIT_OUT\").as_deref() == Ok(\"invalid-utf8\") {\n        std::io::stdout().write_all(&[b'C', b':', 0xff, b'\\n']).unwrap();\n        return;\n    }\n    std::process::exit(1);\n}\n",
        )
        .unwrap();
        let out = Command::new("rustc")
            .args(["--edition", "2021", "-o"])
            .arg(dir.join("git.exe"))
            .arg(&src)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        dir
    })
}

/// The failing git, handed to the resolver as the program to run.
fn fake_program() -> Result<GitProgram, MoiraError> {
    Ok(GitProgram {
        exe: fake_git_dir().join("git.exe"),
        path: plain_env().get("PATH").unwrap().to_string(),
    })
}

fn resolve_fake(reg: &Registry, cwd: &Path, env: &Env) -> Result<scope::Scope, MoiraError> {
    scope::resolve_with(reg, cwd, env, &fake_program)
}

fn env_with_fake_git(extra: &[(&str, &str)], marker: &Path) -> Env {
    let mut pairs: Vec<(String, String)> = extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("FAKE_GIT_MARKER".into(), marker.display().to_string()));
    pairs.extend(plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())));
    Env::from_pairs(pairs)
}

/// `extra` plus a PATH that finds the failing git first.
fn env_with_fake_git_on_path(extra: &[(&str, &str)], marker: &Path) -> Env {
    let real = plain_env().get("PATH").unwrap().to_string();
    let path = format!("{};{real}", fake_git_dir().display());
    let mut pairs: Vec<(String, String)> = extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("PATH".into(), path));
    pairs.push(("FAKE_GIT_MARKER".into(), marker.display().to_string()));
    let base = plain_env();
    for (k, v) in base.iter() {
        if k != "PATH" {
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    Env::from_pairs(pairs)
}

fn junction(link: &Path, target: &Path) {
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

fn right(identity: Identity, path: &Path, scope: &str, origin: Origin, created: i64, expires: i64) -> Right {
    Right {
        identity,
        path: path.display().to_string(),
        scope: scope.into(),
        origin,
        created_at: created,
        last_seen_at: created,
        expires_at: expires,
        moved_in_floor: None,
    }
}

fn revocation(identity: Identity, path: &str, scope: &str) -> Revocation {
    Revocation {
        identity,
        path: path.into(),
        scope: scope.into(),
        reason: "test".into(),
        created_at: NOW - 10,
    }
}

fn stranger() -> Identity {
    Identity::new(0xDEAD, [9; 16])
}

/// Every row of every table, as text.
fn dump(db_dir: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open_with_flags(db_dir.join("moira.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = Vec::new();
    for t in tables {
        let mut st = conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
        let n = st.column_count();
        let rows = st
            .query_map([], |row| {
                Ok((0..n).map(|i| format!("{:?}", row.get_ref(i).unwrap())).collect::<Vec<_>>().join("|"))
            })
            .unwrap();
        for line in rows {
            out.push(format!("{t}: {}", line.unwrap()));
        }
    }
    out
}

fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

// ------------------------------------------------------------------ scope

#[test]
fn a_cd_into_another_repository_keeps_the_scope_of_the_sessions_first_call() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let b = repo(&w.root().join("repo_b"));
    let mut reg = w.registry();
    let env = session_env(SESSION_A);

    let mut first = scope::resolve(&reg, &a, &env).unwrap();
    assert_eq!(first.key, repo_key(&a));
    scope::commit(&mut reg, &mut first, NOW).unwrap();

    let marker = w.root().join("git-called.txt");
    let later = resolve_fake(&reg, &b, &env_with_fake_git(&[("CLAUDE_CODE_SESSION_ID", SESSION_A)], &marker)).unwrap();
    assert_eq!(later.key, repo_key(&a));
    assert_ne!(later.key, repo_key(&b));
    assert!(!marker.exists(), "git was called on a later call of the session");
}

#[test]
fn without_a_session_id_each_call_uses_its_working_directory() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let b = repo(&w.root().join("repo_b"));
    let reg = w.registry();
    let env = plain_env();
    assert_eq!(scope::resolve(&reg, &a, &env).unwrap().key, repo_key(&a));
    assert_eq!(scope::resolve(&reg, &b, &env).unwrap().key, repo_key(&b));
}

#[test]
fn a_git_dir_in_the_environment_does_not_change_the_resolved_scope() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let b = repo(&w.root().join("repo_b"));
    let reg = w.registry();
    let hostile = env_with(&[
        ("GIT_DIR", b.join(".git").to_str().unwrap()),
        ("GIT_WORK_TREE", b.to_str().unwrap()),
        ("GIT_COMMON_DIR", b.join(".git").to_str().unwrap()),
    ]);
    assert_eq!(scope::resolve(&reg, &a, &hostile).unwrap().key, repo_key(&a));
}

#[test]
fn a_working_directory_outside_any_repository_makes_no_git_call() {
    let w = world();
    w.start();
    let outside = w.dir("plain/deep");
    let reg = w.registry();
    let marker = w.root().join("git-called.txt");

    let with_session = env_with_fake_git(&[("CLAUDE_CODE_SESSION_ID", SESSION_A)], &marker);
    let s = resolve_fake(&reg, &outside, &with_session).unwrap();
    assert_eq!(s.key, format!("session:{SESSION_A}"));

    let without = env_with_fake_git(&[], &marker);
    expect_code(resolve_fake(&reg, &outside, &without).map(|s| s.key).map_err(|e| Failure::refused("x", &e)), Code::Scope, 1);
    assert!(!marker.exists(), "git was started outside a repository");
}

#[test]
fn a_git_that_fails_inside_a_repository_is_a_scope_refusal_never_an_absence() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let reg = w.registry();
    let marker = w.root().join("git-called.txt");
    let env = env_with_fake_git(&[("CLAUDE_CODE_SESSION_ID", SESSION_A)], &marker);
    let err = resolve_fake(&reg, &a, &env).unwrap_err();
    assert_eq!(err.code(), Code::Scope);
    assert!(marker.exists(), "the failing git was never reached");
}

#[test]
fn git_is_the_registered_executable_and_the_callers_path_is_not_searched() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let reg = w.registry();
    let marker = w.root().join("git-called.txt");
    let env = env_with_fake_git_on_path(&[], &marker);
    assert_eq!(scope::resolve(&reg, &a, &env).unwrap().key, repo_key(&a));
    assert!(!marker.exists(), "the git found on the caller's PATH was run");
}

#[test]
fn a_git_that_cannot_be_found_is_a_scope_refusal_inside_a_repository_and_harmless_outside() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let outside = w.dir("plain");
    let reg = w.registry();
    let missing = || Err(MoiraError::new(Code::Scope, "Git for Windows is not installed"));
    let env = session_env(SESSION_A);
    assert_eq!(scope::resolve_with(&reg, &a, &env, &missing).unwrap_err().code(), Code::Scope);
    assert_eq!(scope::resolve_with(&reg, &outside, &env, &missing).unwrap().key, format!("session:{SESSION_A}"));
}

#[test]
fn the_system_git_program_is_an_absolute_path_with_a_fixed_search_path() {
    let g = scope::GitProgram::system().unwrap();
    assert!(g.exe.is_absolute() && g.exe.is_file(), "{:?}", g.exe);
    assert!(g.path.to_lowercase().contains("system32"), "{}", g.path);
    assert!(g.path.to_lowercase().contains(&g.exe.parent().unwrap().display().to_string().to_lowercase()));
}

#[test]
fn a_git_file_marks_a_repository_too() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    git(&a, &["worktree", "add", "-q", w.root().join("wt").to_str().unwrap()]);
    let reg = w.registry();
    let marker = w.root().join("git-called.txt");
    let env = env_with_fake_git(&[], &marker);
    assert_eq!(resolve_fake(&reg, &w.root().join("wt"), &env).unwrap_err().code(), Code::Scope);
    assert!(marker.exists());
}

#[test]
fn a_worktree_shares_the_scope_and_the_main_root_is_recorded() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let wt = w.root().join("wt");
    git(&a, &["worktree", "add", "-q", wt.to_str().unwrap()]);
    let mut reg = w.registry();
    let env = plain_env();

    let from_main = scope::resolve(&reg, &a, &env).unwrap().key;
    let mut from_wt = scope::resolve(&reg, &wt, &env).unwrap();
    assert_eq!(from_wt.key, from_main);
    scope::commit(&mut reg, &mut from_wt, NOW).unwrap();

    let rows = reg.scopes().unwrap();
    let row = rows.iter().find(|s| s.scope == from_main).expect("scope row");
    assert_eq!(row.main_root.as_ref().unwrap().0, r(&a).identity);
    assert_eq!(row.common_dir.as_ref().unwrap().0, r(&a.join(".git")).identity);
}

#[test]
fn a_session_whose_first_call_was_outside_a_repository_stays_in_its_session_scope() {
    let w = world();
    w.start();
    let outside = w.dir("plain");
    let a = repo(&w.root().join("repo_a"));
    let mut reg = w.registry();
    let env = session_env(SESSION_A);

    let mut first = scope::resolve(&reg, &outside, &env).unwrap();
    scope::commit(&mut reg, &mut first, NOW).unwrap();
    let later = scope::resolve(&reg, &a, &env).unwrap();
    assert_eq!(later.key, format!("session:{SESSION_A}"));
}

#[test]
fn a_session_id_that_is_not_a_uuid_is_a_scope_refusal() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let reg = w.registry();
    let env = env_with(&[("CLAUDE_CODE_SESSION_ID", "../../x")]);
    assert_eq!(scope::resolve(&reg, &a, &env).unwrap_err().code(), Code::Scope);
}

#[test]
fn two_first_calls_of_one_session_end_on_the_scope_recorded_first() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let b = repo(&w.root().join("repo_b"));
    let mut reg = w.registry();
    let env = session_env(SESSION_A);
    let mut sa = scope::resolve(&reg, &a, &env).unwrap();
    let mut sb = scope::resolve(&reg, &b, &env).unwrap();
    scope::commit(&mut reg, &mut sa, NOW).unwrap();
    scope::commit(&mut reg, &mut sb, NOW).unwrap();
    assert_eq!(sb.key, repo_key(&a));
}

// ------------------------------------------------------------- tool calls

#[test]
fn grant_is_refused_from_a_tool_call_for_each_of_the_four_variables_and_touches_nothing() {
    let w = world();
    let target = w.dir("work/x");
    for var in ["CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID"] {
        let value = if var == "CLAUDE_CODE_SESSION_ID" { SESSION_A } else { "1" };
        let env = env_with(&[(var, value)]);
        let f = expect_code(
            w.run(&env, w.root(), &["grant", target.to_str().unwrap(), "--session", SESSION_A]),
            Code::ToolCall,
            1,
        );
        assert!(f.stderr.starts_with("moira: refused "), "{}", f.stderr);
    }
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists(), "a refused grant created state");
}

#[test]
fn grant_is_refused_when_only_the_process_chain_shows_claude() {
    let w = world();
    let target = w.dir("work/x");
    let chain = || chain_of(&["claude.exe"]);
    let mut ctx = w.ctx(plain_env(), w.root());
    ctx.ancestors = &chain;
    let args = ["grant", target.to_str().unwrap(), "--session", SESSION_A].map(String::from);
    let f = cli::run(&args, &ctx).unwrap_err();
    assert!(f.stderr.contains("MOIRA-E-TOOL-CALL"), "{}", f.stderr);
}

#[test]
fn grant_is_refused_when_the_process_chain_cannot_be_read() {
    let w = world();
    let target = w.dir("work/x");
    let unreadable = || None;
    let mut ctx = w.ctx(plain_env(), w.root());
    ctx.ancestors = &unreadable;
    let args = ["grant", target.to_str().unwrap(), "--session", SESSION_A].map(String::from);
    assert!(cli::run(&args, &ctx).unwrap_err().stderr.contains("MOIRA-E-TOOL-CALL"));
}

#[test]
fn a_clean_environment_and_chain_is_the_operator_and_grant_succeeds() {
    let w = world();
    let target = w.dir("work/x");
    let out = w.run(&plain_env(), w.root(), &["grant", target.to_str().unwrap(), "--session", SESSION_A]).unwrap();
    assert!(out.starts_with("granted "), "{out}");
}

#[test]
fn every_operator_command_is_refused_from_a_tool_call() {
    let w = world();
    let env = env_with(&[("CLAUDECODE", "1")]);
    for cmd in [&["config", "accept"][..], &["db", "init"], &["clock", "reset"]] {
        expect_code(w.run(&env, w.root(), cmd), Code::ToolCall, 1);
    }
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists());
}

// ----------------------------------------------------------------- mktemp

#[test]
fn mktemp_creates_a_registered_folder_under_temp_and_prints_one_line() {
    let w = world();
    let out = w.run(&session_env(SESSION_A), w.root(), &["mktemp"]).unwrap();
    assert_eq!(out.matches('\n').count(), 1, "{out:?}");
    let line = out.trim_end();
    let made = PathBuf::from(line);
    assert!(made.is_dir(), "{line}");
    assert!(line.contains('/') && !line.contains('\\'), "{line}");
    let name = made.file_name().unwrap().to_str().unwrap();
    let tail = name.strip_prefix("moira-").unwrap();
    assert_eq!(tail.len(), 12);
    assert!(tail.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)), "{name}");
    assert!(r(&made).final_path.as_str().eq_ignore_ascii_case(&line.replace('/', "\\")));
    assert!(PathBuf::from(r(&w.temp()).final_path.as_str()).join(name).is_dir());

    let reg = w.registry();
    let rights = reg.rights_of(&r(&made).identity).unwrap();
    assert_eq!(rights.len(), 1);
    assert_eq!(rights[0].origin, Origin::Mktemp);
    assert_eq!(rights[0].scope, format!("session:{SESSION_A}"));
    assert_eq!((rights[0].created_at, rights[0].expires_at), (NOW, NOW + 86_400));
}

#[test]
fn mktemp_prints_the_requested_path_form() {
    let w = world();
    let env = session_env(SESSION_A);
    let posix = w.run(&env, w.root(), &["mktemp", "--format", "posix"]).unwrap();
    let wsl = w.run(&env, w.root(), &["mktemp", "--format", "wsl"]).unwrap();
    let win = w.run(&env, w.root(), &["mktemp", "--format", "win"]).unwrap();
    let drive = w.root().to_str().unwrap().chars().next().unwrap().to_ascii_lowercase();
    assert!(posix.starts_with(&format!("/{drive}/")), "{posix}");
    assert!(wsl.starts_with(&format!("/mnt/{drive}/")), "{wsl}");
    assert!(win.chars().nth(1) == Some(':') && win.chars().nth(2) == Some('/'), "{win}");
    for line in [&posix, &wsl, &win] {
        assert_eq!(line.matches('\n').count(), 1);
        assert!(!line.contains('\\'), "{line}");
    }
    let bad = w.run(&env, w.root(), &["mktemp", "--format", "dos"]).unwrap_err();
    assert_eq!(bad.code, 2);
}

fn short_form(p: &Path) -> Option<String> {
    let w: Vec<u16> = p.to_str().unwrap().encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let short = String::from_utf16_lossy(&buf[..n]);
    (n != 0 && !short.eq_ignore_ascii_case(p.to_str().unwrap())).then_some(short)
}

#[test]
fn mktemp_works_when_temp_contains_an_8dot3_component_and_prints_the_final_path() {
    let mut w = world();
    let long = w.dir("a long temporary folder name");
    let Some(short) = short_form(&long) else {
        eprintln!("skipped: the volume generates no 8.3 names");
        return;
    };
    w.fake.process_temp = Some(PathBuf::from(&short));
    w.fake.user_temp = Some(long.clone());
    let out = w.run(&session_env(SESSION_A), w.root(), &["mktemp"]).unwrap();
    let line = out.trim_end();
    assert!(!line.contains('~'), "{line}");
    assert!(line.to_lowercase().starts_with(&long.to_str().unwrap().replace('\\', "/").to_lowercase()), "{line}");
    let rights = w.registry().rights().unwrap();
    assert!(!rights[0].path.contains('~'), "{}", rights[0].path);
}

#[test]
fn mktemp_refuses_a_process_temp_that_is_not_the_registered_temp() {
    let mut w = world();
    w.fake.process_temp = Some(w.dir("elsewhere"));
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp"]), Code::Config, 1);
    assert!(leftovers(&w.temp()).is_empty());
    assert!(leftovers(&w.dir("elsewhere")).is_empty());
}

#[test]
fn mktemp_without_any_scope_creates_nothing() {
    let w = world();
    let outside = w.dir("plain");
    expect_code(w.run(&plain_env(), &outside, &["mktemp"]), Code::Scope, 1);
    assert!(leftovers(&w.temp()).is_empty());
}

#[test]
fn mktemp_in_a_repository_records_the_repository_scope() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    w.run(&plain_env(), &a, &["mktemp"]).unwrap();
    let rights = w.registry().rights().unwrap();
    assert_eq!(rights[0].scope, repo_key(&a));
}

#[test]
fn mktemp_in_refuses_a_parent_inside_a_protected_tree() {
    let w = world();
    let claude = w.dir("temp/claude/sub");
    let f = expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", claude.to_str().unwrap()]), Code::Protected, 1);
    assert!(f.stderr.contains("refused"));
    let root_of_tree = w.temp().join("claude");
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", root_of_tree.to_str().unwrap()]), Code::Protected, 1);
    assert!(leftovers(&claude).is_empty() && leftovers(&root_of_tree) == ["sub"]);
}

#[test]
fn mktemp_in_accepts_a_parent_that_is_protected_itself_but_not_a_tree() {
    let w = world();
    let profile = w.root().join("profile");
    let out = w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", profile.to_str().unwrap()]).unwrap();
    assert!(PathBuf::from(out.trim_end()).is_dir());
}

#[test]
fn mktemp_in_refuses_a_parent_under_the_trash() {
    let w = world();
    w.start();
    let trash = w.dir("trashed");
    let sub = w.dir("trashed/entry");
    let id = r(&trash).identity;
    w.registry()
        .insert_trash(&TrashRow {
            id: "t1".into(),
            trash_dir: id,
            object: id,
            original_path: r"C:\x".into(),
            parent: id,
            scope: "s".into(),
            state: TrashState::Moved,
            created_at: NOW,
            purge_after: NOW + 10,
            owner_pid: None,
            owner_start: None,
            entry_count: None,
        })
        .unwrap();
    for target in [&trash, &sub] {
        expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", target.to_str().unwrap()]), Code::Protected, 1);
    }
}

#[test]
fn mktemp_in_refuses_a_parent_under_a_revocation_by_identity_of_any_scope() {
    let w = world();
    w.start();
    let revoked = w.dir("work/revoked");
    let below = w.dir("work/revoked/below");
    w.registry().put_revocation(&revocation(r(&revoked).identity, "C:\\gone\\elsewhere", "repo:other")).unwrap();
    for target in [&revoked, &below] {
        let f = expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", target.to_str().unwrap()]), Code::Revoked, 1);
        assert!(f.stderr.contains("refused"));
    }
    assert!(leftovers(&below).is_empty());
}

#[test]
fn mktemp_in_refuses_a_parent_under_a_revocation_by_path_when_the_identity_changed() {
    let w = world();
    w.start();
    let recreated = w.dir("work/recreated");
    let path = r(&recreated).final_path.as_str().to_uppercase();
    w.registry().put_revocation(&revocation(stranger(), &path, "repo:other")).unwrap();
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", recreated.to_str().unwrap()]), Code::Revoked, 1);
    assert!(leftovers(&recreated).is_empty());
}

#[test]
fn mktemp_in_checks_the_input_chain_before_opening() {
    let w = world();
    let real = w.dir("real/inner");
    let link = w.root().join("link");
    junction(&link, &w.root().join("real"));
    let via = link.join("inner");
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", via.to_str().unwrap()]), Code::Reparse, 1);
    assert!(leftovers(&real).is_empty());
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", link.to_str().unwrap()]), Code::Reparse, 1);
}

#[test]
fn mktemp_in_refuses_a_parent_reached_by_its_8dot3_name() {
    let w = world();
    let long = w.dir("a long folder name");
    let Some(short) = short_form(&long) else {
        eprintln!("skipped: the volume generates no 8.3 names");
        return;
    };
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", &short]), Code::Reparse, 1);
    assert!(leftovers(&long).is_empty());
}

#[test]
fn mktemp_in_refuses_a_file_as_parent() {
    let w = world();
    let file = w.root().join("a_file");
    std::fs::write(&file, "x").unwrap();
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp", "--in", file.to_str().unwrap()]), Code::Path, 1);
}

#[cfg(feature = "test-hooks")]
#[test]
fn mktemp_removes_the_empty_folder_and_exits_3_when_recording_fails() {
    let w = world();
    let f = w.run_fault("mktemp_record", &session_env(SESSION_A), &["mktemp"]).unwrap_err();
    assert_eq!(f.code, 3, "{}", f.stderr);
    assert!(f.stderr.contains("MOIRA-E-DB"), "{}", f.stderr);
    assert!(leftovers(&w.temp()).is_empty(), "{:?}", leftovers(&w.temp()));
    assert!(w.registry().rights().unwrap().is_empty());
}

fn queue(names: &[&str]) -> impl FnMut() -> Result<String, MoiraError> {
    let mut it: Vec<String> = names.iter().rev().map(|s| s.to_string()).collect();
    move || Ok(it.pop().unwrap_or_else(|| "moira-fallbackname".into()))
}

#[test]
fn a_name_collision_is_retried_up_to_three_times_then_reported_as_io() {
    let w = world();
    let parent = r(&w.temp());
    for taken in ["moira-aaaaaaaaaaaa", "moira-bbbbbbbbbbbb", "moira-cccccccccccc", "moira-dddddddddddd"] {
        std::fs::create_dir(w.temp().join(taken)).unwrap();
    }
    let (made, _) = mktemp::create_dir_named(
        &parent,
        &mut queue(&["moira-aaaaaaaaaaaa", "moira-bbbbbbbbbbbb", "moira-cccccccccccc", "moira-eeeeeeeeeeee"]),
    )
    .unwrap();
    assert!(made.as_str().ends_with("moira-eeeeeeeeeeee"));

    let err = mktemp::create_dir_named(
        &parent,
        &mut queue(&["moira-aaaaaaaaaaaa", "moira-bbbbbbbbbbbb", "moira-cccccccccccc", "moira-dddddddddddd", "moira-ffffffffffff"]),
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Io);
    assert!(!w.temp().join("moira-ffffffffffff").exists(), "a fifth attempt was made");
}

// ------------------------------------------------------------------ grant

fn granted(w: &World, dir: &Path, session: &str) -> Result<String, Failure> {
    w.run(&plain_env(), w.root(), &["grant", dir.to_str().unwrap(), "--session", session])
}

#[test]
fn grant_records_a_directory_right_for_the_chosen_session() {
    let w = world();
    let d = w.dir("work/x");
    let out = granted(&w, &d, SESSION_A).unwrap();
    assert!(out.contains("granted") && out.contains(&format!("session:{SESSION_A}")), "{out}");
    let rights = w.registry().rights_of(&r(&d).identity).unwrap();
    assert_eq!(rights.len(), 1);
    assert_eq!(rights[0].origin, Origin::Grant);
    assert_eq!(rights[0].scope, format!("session:{SESSION_A}"));
    assert_eq!(rights[0].expires_at, NOW + 86_400);
}

#[test]
fn grant_without_a_session_option_uses_the_scope_of_the_working_directory() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let d = w.dir("work/x");
    w.run(&plain_env(), &a, &["grant", d.to_str().unwrap()]).unwrap();
    assert_eq!(w.registry().rights().unwrap()[0].scope, repo_key(&a));
}

#[test]
fn grant_without_any_scope_is_refused() {
    let w = world();
    let d = w.dir("work/x");
    let outside = w.dir("plain");
    expect_code(w.run(&plain_env(), &outside, &["grant", d.to_str().unwrap()]), Code::Scope, 1);
}

#[test]
fn the_no_scope_refusal_names_the_working_directory_and_the_three_ways_out() {
    let w = world();
    let d = w.dir("work/x");
    let outside = w.dir("plain");
    let f = expect_code(w.run(&plain_env(), &outside, &["grant", d.to_str().unwrap()]), Code::Scope, 1);
    assert!(f.stderr.contains("plain"), "{}", f.stderr);
    assert!(f.stderr.contains("moira ls") && f.stderr.contains("--repo") && f.stderr.contains("--session"), "{}", f.stderr);
    assert_eq!(f.stderr.trim_end().lines().count(), 1, "{}", f.stderr);
}

#[test]
fn grant_with_repo_from_outside_any_repository_records_the_repository_scope() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let d = w.dir("work/x");
    let outside = w.dir("plain");
    let out = w.run(&plain_env(), &outside, &["grant", d.to_str().unwrap(), "--repo", a.to_str().unwrap()]).unwrap();
    assert!(out.contains(&repo_key(&a)), "{out}");
    let rights = w.registry().rights_of(&r(&d).identity).unwrap();
    assert_eq!(rights.len(), 1);
    assert_eq!(rights[0].scope, repo_key(&a));
    assert!(w.registry().scopes().unwrap().iter().any(|s| s.scope == repo_key(&a)));
}

#[test]
fn grant_with_repo_on_a_subfolder_or_a_relative_path_gives_the_scope_of_the_repository_root() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let sub = w.root().join("repo_a").join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let d = w.dir("work/x");
    w.run(&plain_env(), &sub, &["grant", d.to_str().unwrap(), "--repo", sub.to_str().unwrap()]).unwrap();
    w.run(&plain_env(), w.root(), &["grant", d.to_str().unwrap(), "--repo", "repo_a/sub"]).unwrap();
    let rights = w.registry().rights_of(&r(&d).identity).unwrap();
    assert!(!rights.is_empty() && rights.iter().all(|x| x.scope == repo_key(&a)), "{rights:?}");
}

#[test]
fn grant_with_repo_on_a_worktree_gives_the_scope_of_the_common_git_directory() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let wt = w.root().join("wt");
    git(&a, &["worktree", "add", "-q", wt.to_str().unwrap()]);
    let d = w.dir("work/x");
    let outside = w.dir("plain");
    w.run(&plain_env(), &outside, &["grant", d.to_str().unwrap(), "--repo", wt.to_str().unwrap()]).unwrap();
    assert_eq!(w.registry().rights_of(&r(&d).identity).unwrap()[0].scope, repo_key(&a));
}

#[test]
fn grant_with_repo_outside_any_repository_is_refused_and_writes_nothing() {
    let w = world();
    let d = w.dir("work/x");
    let outside = w.dir("plain");
    let f = expect_code(
        w.run(&plain_env(), &outside, &["grant", d.to_str().unwrap(), "--repo", outside.to_str().unwrap()]),
        Code::Scope,
        1,
    );
    assert!(f.stderr.contains("not in a git repository"), "{}", f.stderr);
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists(), "a refused grant created state");
}

#[test]
fn grant_with_repo_ignores_the_repository_of_the_working_directory() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let plain = w.dir("plain");
    let d = w.dir("work/x");
    expect_code(w.run(&plain_env(), &a, &["grant", d.to_str().unwrap(), "--repo", plain.to_str().unwrap()]), Code::Scope, 1);
    assert!(!w.dirs.db_dir.exists());
}

#[test]
fn grant_with_repo_that_is_missing_or_a_file_is_refused_and_writes_nothing() {
    let w = world();
    let d = w.dir("work/x");
    let file = w.root().join("a_file.txt");
    std::fs::write(&file, b"x").unwrap();
    for bad in [w.root().join("nowhere"), file] {
        let res = w.run(&plain_env(), w.root(), &["grant", d.to_str().unwrap(), "--repo", bad.to_str().unwrap()]);
        assert_eq!(res.unwrap_err().code, 1, "{bad:?}");
    }
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists());
}

#[test]
fn grant_with_repo_and_session_together_or_a_malformed_repo_is_a_usage_error() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let (d, a) = (w.dir("work/x"), a.to_str().unwrap().to_string());
    let d = d.to_str().unwrap();
    for args in [
        vec!["grant", d, "--repo", &a, "--session", SESSION_A],
        vec!["grant", d, "--session", SESSION_A, "--repo", &a],
        vec!["grant", d, "--repo", &a, "--repo", &a],
        vec!["grant", d, "--repo"],
    ] {
        assert_eq!(w.run(&plain_env(), w.root(), &args).unwrap_err().code, 2, "{args:?}");
    }
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists());
}

#[test]
fn grant_refuses_a_file() {
    let w = world();
    let f = w.root().join("work_file");
    std::fs::write(&f, "x").unwrap();
    expect_code(granted(&w, &f, SESSION_A), Code::Path, 1);
    assert!(!w.dirs.db_dir.exists(), "a refused argument created the database");
}

#[test]
fn grant_refuses_protected_objects_their_ancestors_and_git_folders() {
    let w = world();
    let temp = w.temp();
    expect_code(granted(&w, &temp, SESSION_A), Code::Protected, 1);
    expect_code(granted(&w, w.root(), SESSION_A), Code::Protected, 1);
    let inside_tree = w.dir("temp/claude/x");
    expect_code(granted(&w, &inside_tree, SESSION_A), Code::Protected, 1);
    let a = repo(&w.root().join("repo_a"));
    expect_code(granted(&w, &a.join(".git"), SESSION_A), Code::Protected, 1);
    assert!(w.registry().rights().unwrap().is_empty());
}

#[test]
fn grant_of_an_existing_eligible_right_refreshes_the_row() {
    let w = world();
    let d = w.dir("work/x");
    granted(&w, &d, SESSION_A).unwrap();
    w.run_at(NOW + 3_600, &plain_env(), w.root(), &["grant", d.to_str().unwrap(), "--session", SESSION_A]).unwrap();
    let rights = w.registry().rights().unwrap();
    assert_eq!(rights.len(), 1);
    assert_eq!((rights[0].created_at, rights[0].expires_at), (NOW + 3_600, NOW + 3_600 + 86_400));
}

#[test]
fn grant_of_an_expired_right_revives_the_same_row() {
    let w = world();
    let d = w.dir("work/x");
    granted(&w, &d, SESSION_A).unwrap();
    w.run_at(NOW + 200_000, &plain_env(), w.root(), &["grant", d.to_str().unwrap(), "--session", SESSION_A]).unwrap();
    let rights = w.registry().rights().unwrap();
    assert_eq!(rights.len(), 1);
    assert!(rights[0].expires_at > NOW + 200_000);
}

#[test]
fn grant_lifts_the_revocations_of_its_scope_on_that_identity_and_keeps_other_scopes() {
    let w = world();
    w.start();
    let d = w.dir("work/x");
    let id = r(&d).identity;
    let other = w.dir("work/y");
    let other_id = r(&other).identity;
    {
        let mut reg = w.registry();
        reg.put_revocation(&revocation(id, r(&d).final_path.as_str(), &format!("session:{SESSION_A}"))).unwrap();
        reg.put_revocation(&revocation(other_id, r(&other).final_path.as_str(), &format!("session:{SESSION_A}"))).unwrap();
    }
    let out = granted(&w, &d, SESSION_A).unwrap();
    assert!(out.contains("lifted"), "{out}");
    let left: Vec<Identity> = w.registry().revocations().unwrap().into_iter().map(|v| v.identity).collect();
    assert_eq!(left, [other_id]);
}

#[test]
fn grant_does_not_lift_a_revocation_of_another_scope_and_refuses() {
    let w = world();
    w.start();
    let d = w.dir("work/x");
    w.registry().put_revocation(&revocation(r(&d).identity, r(&d).final_path.as_str(), &format!("session:{SESSION_B}"))).unwrap();
    expect_code(granted(&w, &d, SESSION_A), Code::Revoked, 1);
    assert_eq!(w.registry().revocations().unwrap().len(), 1);
    assert!(w.registry().rights().unwrap().is_empty());
}

#[test]
fn grant_of_a_descendant_of_a_revoked_identity_names_the_ancestor_to_grant_first() {
    let w = world();
    w.start();
    let ancestor = w.dir("work/revoked");
    let child = w.dir("work/revoked/child");
    w.registry()
        .put_revocation(&revocation(r(&ancestor).identity, r(&ancestor).final_path.as_str(), &format!("session:{SESSION_A}")))
        .unwrap();
    let f = expect_code(granted(&w, &child, SESSION_A), Code::Revoked, 1);
    assert!(f.stderr.contains(r(&ancestor).final_path.as_str()), "{}", f.stderr);
    assert!(f.stderr.contains("grant"), "{}", f.stderr);
    granted(&w, &ancestor, SESSION_A).unwrap();
    granted(&w, &child, SESSION_A).unwrap();
}

#[test]
fn grant_of_a_descendant_of_a_revoked_path_is_refused_when_the_identity_changed() {
    let w = world();
    w.start();
    let ancestor = w.dir("work/recreated");
    let child = w.dir("work/recreated/child");
    w.registry().put_revocation(&revocation(stranger(), &r(&ancestor).final_path.as_str().to_lowercase(), &format!("session:{SESSION_A}"))).unwrap();
    expect_code(granted(&w, &child, SESSION_A), Code::Revoked, 1);
    granted(&w, &ancestor, SESSION_A).unwrap();
    assert!(w.registry().revocations().unwrap().is_empty());
    granted(&w, &child, SESSION_A).unwrap();
}

#[test]
fn grant_checks_the_input_chain() {
    let w = world();
    let real = w.dir("real/inner");
    let link = w.root().join("link");
    junction(&link, &w.root().join("real"));
    expect_code(granted(&w, &link.join("inner"), SESSION_A), Code::Reparse, 1);
    expect_code(granted(&w, &link, SESSION_A), Code::Reparse, 1);
    assert!(real.exists());
}

#[test]
fn grant_with_a_session_that_is_not_a_uuid_is_a_usage_error() {
    let w = world();
    let d = w.dir("work/x");
    let f = granted(&w, &d, "not-a-uuid").unwrap_err();
    assert_eq!(f.code, 2);
    assert!(f.stderr.contains("UUID"));
}

#[test]
fn usage_errors_exit_2() {
    let w = world();
    for args in [&["mktemp", "--wat"][..], &["ls", "extra"], &["config"], &[]] {
        assert_eq!(w.run(&plain_env(), w.root(), args).unwrap_err().code, 2, "{args:?}");
    }
}

// --------------------------------------------------------------------- ls

#[test]
fn ls_lists_the_scope_of_the_caller_by_default_and_every_scope_with_all() {
    let w = world();
    w.start();
    let a = w.dir("work/a");
    let b = w.dir("work/b");
    granted(&w, &a, SESSION_A).unwrap();
    granted(&w, &b, SESSION_B).unwrap();
    let mine = w.run(&session_env(SESSION_A), w.root(), &["ls"]).unwrap();
    assert!(mine.contains(r(&a).final_path.as_str()) && !mine.contains(r(&b).final_path.as_str()), "{mine}");
    let every = w.run(&plain_env(), w.root(), &["ls", "--all"]).unwrap();
    assert!(every.contains(r(&a).final_path.as_str()) && every.contains(r(&b).final_path.as_str()), "{every}");
}

#[test]
fn ls_shows_eligible_or_expired_by_comparing_now_to_expires_at() {
    let w = world();
    w.start();
    let a = w.dir("work/a");
    let id = r(&a).identity;
    w.registry().put_right(&right(id, &a, &format!("session:{SESSION_A}"), Origin::Grant, NOW - 100, NOW + 50)).unwrap();
    let env = session_env(SESSION_A);
    let at = |now| w.run_at(now, &env, w.root(), &["ls"]).unwrap();
    assert!(at(NOW + 49).contains("eligible\t"));
    let after = at(NOW + 50);
    assert!(after.contains("expired\t") && !after.contains("eligible\t"), "{after}");
}

#[test]
fn ls_never_writes_the_database() {
    let w = world();
    w.start();
    let a = w.dir("work/a");
    granted(&w, &a, SESSION_A).unwrap();
    w.registry().put_revocation(&revocation(stranger(), "C:\\gone", &format!("session:{SESSION_A}"))).unwrap();
    let before = dump(&w.dirs.db_dir);
    let state = std::fs::read(w.dirs.config_dir.join("state")).ok();
    let env = session_env(SESSION_A);
    w.run_at(NOW + 7_200, &env, w.root(), &["ls"]).unwrap();
    w.run_at(NOW + 7_200, &env, w.root(), &["ls", "--all", "--json"]).unwrap();
    let repo_a = repo(&w.root().join("repo_a"));
    w.run_at(NOW + 7_200, &plain_env(), &repo_a, &["ls"]).unwrap();
    assert_eq!(dump(&w.dirs.db_dir), before);
    assert_eq!(std::fs::read(w.dirs.config_dir.join("state")).ok(), state);
}

#[test]
fn ls_json_is_valid_and_carries_rights_and_revocations() {
    let w = world();
    w.start();
    let a = w.dir("work/a");
    granted(&w, &a, SESSION_A).unwrap();
    w.registry().put_revocation(&revocation(stranger(), "C:\\gone \"quoted\"", &format!("session:{SESSION_A}"))).unwrap();
    let out = w.run(&session_env(SESSION_A), w.root(), &["ls", "--json"]).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["scope"], format!("session:{SESSION_A}"));
    assert_eq!(v["rights"].as_array().unwrap().len(), 1);
    assert_eq!(v["rights"][0]["state"], "eligible");
    assert_eq!(v["revocations"][0]["path"], "C:\\gone \"quoted\"");
    let all: serde_json::Value = serde_json::from_str(&w.run(&plain_env(), w.root(), &["ls", "--all", "--json"]).unwrap()).unwrap();
    assert!(all["scope"].is_null());
}

#[test]
fn ls_says_when_the_session_is_held_in_its_own_scope() {
    let w = world();
    w.start();
    let outside = w.dir("plain");
    w.run(&session_env(SESSION_A), &outside, &["mktemp"]).unwrap();
    let out = w.run(&session_env(SESSION_A), &outside, &["ls"]).unwrap();
    assert!(out.contains("note:") && out.contains("keeps this scope"), "{out}");
}

#[test]
fn ls_without_a_scope_and_without_all_is_refused_and_with_all_is_not() {
    let w = world();
    w.start();
    let outside = w.dir("plain");
    expect_code(w.run(&plain_env(), &outside, &["ls"]), Code::Scope, 1);
    w.run(&plain_env(), &outside, &["ls", "--all"]).unwrap();
}

#[test]
fn ls_is_allowed_from_a_tool_call() {
    let w = world();
    w.start();
    w.run(&env_with(&[("CLAUDECODE", "1"), ("CLAUDE_CODE_SESSION_ID", SESSION_A)]), w.root(), &["ls"]).unwrap();
}

// ----------------------------------------------------------- config check

fn line_of<'a>(out: &'a str, configured: &str) -> &'a str {
    out.lines().find(|l| l.starts_with(configured)).unwrap_or_else(|| panic!("no line for {configured} in {out}"))
}

#[test]
fn config_check_lists_each_location_with_path_mode_trash_and_fingerprint() {
    let w = world();
    w.start();
    let out = w.run(&env_with(&[("CLAUDECODE", "1")]), w.root(), &["config", "check"]).unwrap();
    let temp = line_of(&out, "%TEMP%\t");
    assert!(temp.contains(&format!("resolved={}", r(&w.temp()).final_path)), "{temp}");
    assert!(temp.contains("mode=touched") && temp.contains("trash=none") && temp.contains("fingerprint=accepted"), "{temp}");
    let profile = line_of(&out, "%USERPROFILE%\t");
    assert!(profile.contains("mode=protected") && profile.contains("applies=self") && profile.contains("trash=-"), "{profile}");
    let scratch = line_of(&out, "~/.agent-scratch\t");
    assert!(scratch.contains("resolved=-") && scratch.contains("fingerprint=absent"), "{scratch}");
    assert!(out.contains("source: built-in") && out.contains("default: mode=created trash=3d"), "{out}");
}

#[test]
fn config_check_reports_a_changed_location_with_exit_1_and_writes_nothing() {
    let mut w = world();
    w.start();
    let other = w.dir("other_temp");
    w.fake.user_temp = Some(other.clone());
    w.fake.process_temp = Some(other);
    let before = dump(&w.dirs.db_dir);
    let state = std::fs::read(w.dirs.config_dir.join("state")).unwrap();
    let f = expect_code(w.run(&plain_env(), w.root(), &["config", "check"]), Code::Config, 1);
    assert!(f.stdout.contains("fingerprint=changed"), "{}", f.stdout);
    assert!(f.stderr.contains("config accept"), "{}", f.stderr);
    assert_eq!(dump(&w.dirs.db_dir), before);
    assert_eq!(std::fs::read(w.dirs.config_dir.join("state")).unwrap(), state);
}

#[test]
fn config_check_reports_an_invalid_configuration_and_writes_nothing() {
    let w = world();
    w.start();
    std::fs::write(w.dirs.config_file(), "schema = 1\nthis is not toml").unwrap();
    let before = dump(&w.dirs.db_dir);
    let state = std::fs::read(w.dirs.config_dir.join("state")).unwrap();
    expect_code(w.run(&plain_env(), w.root(), &["config", "check"]), Code::Config, 1);
    assert_eq!(dump(&w.dirs.db_dir), before);
    assert_eq!(std::fs::read(w.dirs.config_dir.join("state")).unwrap(), state);
}

#[test]
fn config_check_of_a_good_file_writes_nothing() {
    let w = world();
    w.start();
    std::fs::write(
        w.dirs.config_file(),
        "schema = 1\n[[location]]\npath = \"%TEMP%\"\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
    )
    .unwrap();
    moira::config::accept_locations(&w.fake, &w.dirs, &mut w.registry(), NOW).unwrap();
    let before = dump(&w.dirs.db_dir);
    let state = std::fs::read(w.dirs.config_dir.join("state")).unwrap();
    let out = w.run(&plain_env(), w.root(), &["config", "check"]).unwrap();
    assert!(out.contains("source: file") && out.contains("content: accepted"), "{out}");
    assert_eq!(dump(&w.dirs.db_dir), before);
    assert_eq!(std::fs::read(w.dirs.config_dir.join("state")).unwrap(), state);
}

// ------------------------------------------------------ operator commands

#[test]
fn db_init_recreates_a_vanished_database() {
    let w = world();
    w.start();
    for f in leftovers(&w.dirs.db_dir) {
        std::fs::remove_file(w.dirs.db_dir.join(f)).unwrap();
    }
    let err = moira::startup::start(&w.fake, &w.dirs, NOW).err().expect("start must refuse");
    assert_eq!(err.code(), Code::Db);
    w.run(&plain_env(), w.root(), &["db", "init"]).unwrap();
    moira::startup::start(&w.fake, &w.dirs, NOW).unwrap();
}

#[test]
fn db_init_refuses_when_the_database_exists() {
    let w = world();
    w.start();
    expect_code(w.run(&plain_env(), w.root(), &["db", "init"]), Code::Db, 1);
}

fn age_database(w: &World) {
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    conn.execute_batch("DROP TABLE rm_refusals;").unwrap();
    conn.pragma_update(None, "user_version", moira::registry::Registry::latest_schema() - 1).unwrap();
}

fn schema_of(w: &World) -> i64 {
    rusqlite::Connection::open(w.dirs.db_file()).unwrap().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap()
}

#[test]
fn db_migrate_upgrades_an_older_database_from_a_console_and_from_a_tool_call() {
    let latest = moira::registry::Registry::latest_schema();
    for env in [plain_env(), env_with(&[("CLAUDECODE", "1")])] {
        let w = world();
        w.start();
        age_database(&w);
        let out = w.run(&env, w.root(), &["db", "migrate"]).unwrap();
        assert!(out.contains(&format!("schema {latest}")), "{out}");
        assert_eq!(schema_of(&w), latest);
    }
}

#[test]
fn db_migrate_leaves_a_current_database_file_byte_for_byte() {
    let w = world();
    w.start();
    let before = db_bytes(&w.dirs.db_dir)[0].clone();
    let out = w.run(&plain_env(), w.root(), &["db", "migrate"]).unwrap();
    assert!(out.contains("already"), "{out}");
    assert_eq!(db_bytes(&w.dirs.db_dir)[0], before);
}

#[test]
fn db_migrate_refuses_a_newer_database_and_never_downgrades_it() {
    let w = world();
    w.start();
    let newer = moira::registry::Registry::latest_schema() + 1;
    rusqlite::Connection::open(w.dirs.db_file()).unwrap().pragma_update(None, "user_version", newer).unwrap();
    let f = expect_code(w.run(&plain_env(), w.root(), &["db", "migrate"]), Code::Db, 1);
    assert!(f.stderr.contains("upgrade moira"), "{}", f.stderr);
    assert_eq!(schema_of(&w), newer);
}

#[test]
fn db_migrate_refuses_an_empty_database_file_and_names_db_init() {
    for env in [plain_env(), env_with(&[("CLAUDECODE", "1")])] {
        let w = world();
        w.start();
        std::fs::remove_file(w.dirs.db_file()).unwrap();
        for tail in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{tail}", w.dirs.db_file().display()));
        }
        std::fs::write(w.dirs.db_file(), b"").unwrap();
        let f = expect_code(w.run(&env, w.root(), &["db", "migrate"]), Code::Db, 1);
        assert!(f.stderr.contains("`moira db init`"), "{}", f.stderr);
        assert_eq!(std::fs::metadata(w.dirs.db_file()).unwrap().len(), 0);
    }
}

fn world_with_an_empty_database_file() -> World {
    let w = world();
    w.start();
    std::fs::remove_file(w.dirs.db_file()).unwrap();
    for tail in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{tail}", w.dirs.db_file().display()));
    }
    std::fs::write(w.dirs.db_file(), b"").unwrap();
    w
}

#[test]
fn a_writing_command_refuses_an_empty_database_file_and_leaves_it_empty() {
    let scope_key = format!("session:{SESSION_A}");
    let w = world_with_an_empty_database_file();
    let target = w.dir("work/x");
    let target = target.to_str().unwrap();
    let commands: Vec<(Env, Vec<&str>)> = vec![
        (session_env(SESSION_A), vec!["mktemp"]),
        (session_env(SESSION_A), vec!["rm", target]),
        (session_env(SESSION_A), vec!["purge"]),
        (plain_env(), vec!["mktemp"]),
        (plain_env(), vec!["grant", target, "--session", SESSION_A]),
        (plain_env(), vec!["forget", &scope_key]),
        (plain_env(), vec!["config", "accept"]),
        (plain_env(), vec!["clock", "reset"]),
    ];
    for (env, args) in commands {
        let f = expect_code(w.run(&env, w.root(), &args), Code::Db, 1);
        assert!(f.stderr.contains("`moira db init`"), "{args:?}: {}", f.stderr);
        assert_eq!(std::fs::metadata(w.dirs.db_file()).unwrap().len(), 0, "{args:?} wrote to the empty file");
    }
}

#[test]
fn db_init_recreates_a_working_database_once_the_empty_file_is_deleted() {
    let w = world_with_an_empty_database_file();
    std::fs::remove_file(w.dirs.db_file()).unwrap();
    w.run(&plain_env(), w.root(), &["db", "init"]).unwrap();
    assert_eq!(w.registry().user_version().unwrap(), moira::registry::Registry::latest_schema());
    assert!(w.run(&session_env(SESSION_A), w.root(), &["mktemp"]).is_ok());
}

#[test]
fn db_migrate_does_not_create_a_missing_database() {
    let w = world();
    expect_code(w.run(&plain_env(), w.root(), &["db", "migrate"]), Code::Db, 1);
    assert!(!w.dirs.db_file().exists());
}

#[test]
fn a_read_only_refusal_of_an_older_database_names_db_migrate() {
    let w = world();
    w.start();
    age_database(&w);
    let f = expect_code(w.run(&plain_env(), w.root(), &["config", "check"]), Code::Db, 1);
    assert!(f.stderr.contains("`moira db migrate`"), "{}", f.stderr);
}

#[test]
fn config_accept_fixes_changed_locations() {
    let mut w = world();
    w.start();
    let other = w.dir("other_temp");
    w.fake.user_temp = Some(other.clone());
    w.fake.process_temp = Some(other);
    let err = moira::startup::start(&w.fake, &w.dirs, NOW).err().expect("start must refuse");
    assert_eq!(err.code(), Code::Config);
    w.run(&plain_env(), w.root(), &["config", "accept"]).unwrap();
    moira::startup::start(&w.fake, &w.dirs, NOW).unwrap();
}

#[test]
fn clock_reset_fixes_a_clock_that_ran_ahead() {
    let w = world();
    w.start();
    w.registry().reset_clock(NOW + 100_000, 86_400).unwrap();
    expect_code(w.run(&session_env(SESSION_A), w.root(), &["mktemp"]), Code::Clock, 1);
    expect_code(granted(&w, &w.dir("work/x"), SESSION_A), Code::Clock, 1);
    w.run(&plain_env(), w.root(), &["clock", "reset"]).unwrap();
    w.run(&session_env(SESSION_A), w.root(), &["mktemp"]).unwrap();
}

// ----------------------------------------------------- operator recognition

#[test]
fn grant_is_refused_unless_the_chain_reaches_an_operator_host() {
    let w = world();
    let target = w.dir("work/x");
    let args = ["grant", target.to_str().unwrap(), "--session", SESSION_A].map(String::from);
    let run_with = |names: &[&str]| {
        let chain = || chain_of(names);
        let mut ctx = w.ctx(plain_env(), w.root());
        ctx.ancestors = &chain;
        cli::run(&args, &ctx)
    };
    let service = ["moira.exe", "WmiPrvSE.exe", "svchost.exe", "services.exe"];
    let above = ["cmd.exe", "mintty.exe", "bash.exe", "claude.exe", "explorer.exe"];
    for names in [
        &[][..],
        &["cmd.exe"],
        &service[..],
        &["bash.exe", "claude.exe", "explorer.exe"],
        &["cmd.exe", "impostor-mintty.exe"],
        &above[..],
    ] {
        let f = run_with(names).unwrap_err();
        assert!(f.stderr.contains("MOIRA-E-TOOL-CALL"), "{names:?}: {}", f.stderr);
        assert!(f.stderr.contains("WindowsTerminal.exe") && f.stderr.contains("mintty.exe"), "{}", f.stderr);
    }
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists(), "a refused grant created state");
    for host in ["explorer.exe", "WindowsTerminal.exe", "mintty.exe", "Code.exe"] {
        run_with(&["bash.exe", host]).unwrap();
    }
    run_with(&["bash.exe", "mintty.exe"]).unwrap();
}

#[test]
fn a_cwd_inside_the_git_directory_takes_the_scope_of_that_repository() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let hooks = a.join(".git").join("hooks");
    assert!(hooks.is_dir());
    let reg = w.registry();
    assert_eq!(scope::resolve(&reg, &hooks, &plain_env()).unwrap().key, repo_key(&a));
    assert_eq!(scope::resolve(&reg, &a.join(".git"), &plain_env()).unwrap().key, repo_key(&a));
}

#[test]
fn a_forged_dot_git_file_is_still_refused_from_inside_the_forged_folder() {
    let w = world();
    w.start();
    let b = repo(&w.root().join("repo_b"));
    let forged = w.dir("forged/sub");
    let named = b.join(".git").display().to_string().replace('\\', "/");
    std::fs::write(w.root().join("forged").join(".git"), format!("gitdir: {named}\n")).unwrap();
    let reg = w.registry();
    assert_eq!(scope::resolve(&reg, &forged, &plain_env()).unwrap_err().code(), Code::Scope);
}

#[test]
fn ls_speaks_of_a_session_held_outside_a_repository_only_once_a_call_fixed_it() {
    let w = world();
    w.start();
    let outside = w.dir("plain");
    granted(&w, &w.dir("work/x"), SESSION_A).unwrap();
    let before = w.run(&session_env(SESSION_A), &outside, &["ls"]).unwrap();
    assert!(!before.contains("note:"), "{before}");
    w.run(&session_env(SESSION_A), &outside, &["mktemp"]).unwrap();
    let after = w.run(&session_env(SESSION_A), &outside, &["ls"]).unwrap();
    assert!(after.contains("keeps this scope"), "{after}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_folder_found_stale_by_mktemp_exits_1_with_changed_and_leaves_nothing() {
    let w = world();
    let f = w.run_fault("mktemp_stale", &session_env(SESSION_A), &["mktemp"]).unwrap_err();
    assert_eq!(f.code, 1, "{}", f.stderr);
    assert!(f.stderr.contains("MOIRA-E-CHANGED"), "{}", f.stderr);
    assert!(leftovers(&w.temp()).is_empty());
    assert!(w.registry().rights().unwrap().is_empty());
}

// ------------------------------------------------------------ confirmation

fn with_confirmer(w: &World, confirmer: &dyn Confirmer, env: &Env, args: &[&str]) -> Result<String, Failure> {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut ctx = w.ctx(env.clone(), w.root());
    ctx.confirmer = confirmer;
    cli::run(&args, &ctx)
}

#[test]
fn every_operator_command_asks_for_a_confirmation_that_names_it() {
    let w = world();
    w.start();
    let target = w.dir("work/x");
    let asked = Asked {
        seen: Default::default(),
        refuse: false,
    };
    let t = target.to_str().unwrap();
    for args in [&["grant", t, "--session", SESSION_A][..], &["config", "accept"], &["clock", "reset"]] {
        with_confirmer(&w, &asked, &plain_env(), args).unwrap();
    }
    std::fs::remove_file(w.dirs.db_dir.join("moira.db")).unwrap();
    std::fs::remove_file(w.dirs.db_dir.join("moira.db-wal")).ok();
    std::fs::remove_file(w.dirs.db_dir.join("moira.db-shm")).ok();
    with_confirmer(&w, &asked, &plain_env(), &["db", "init"]).unwrap();

    let seen = asked.seen.borrow();
    let commands: Vec<&str> = seen.iter().map(|a| a.command.as_str()).collect();
    assert_eq!(commands, ["grant", "config accept", "clock reset", "db init"]);
    assert_eq!(seen[0].target.as_deref(), Some(r(&target).final_path.as_str()));
    assert_eq!(seen[0].scope.as_deref(), Some(format!("session:{SESSION_A}").as_str()));
    assert!(seen.iter().all(|a| !a.effect.is_empty()));
}

#[test]
fn a_refused_confirmation_changes_nothing_and_exits_1_with_its_code() {
    let w = world();
    let target = w.dir("work/x");
    let refuse = Asked {
        seen: Default::default(),
        refuse: true,
    };
    for cmd in [&["db", "init"][..], &["clock", "reset"]] {
        expect_code(with_confirmer(&w, &refuse, &plain_env(), cmd), Code::NotConfirmed, 1);
    }
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists(), "a refused confirmation created state");
    // `config accept` shows the configuration it would record, so it needs the database first.
    w.start();
    let before = dump(&w.dirs.db_dir);
    expect_code(with_confirmer(&w, &refuse, &plain_env(), &["config", "accept"]), Code::NotConfirmed, 1);
    assert_eq!(dump(&w.dirs.db_dir), before);
    // A grant checks everything that can refuse before it asks, so the
    // database exists by then; what the refusal must leave out is the right.
    let f = expect_code(
        with_confirmer(&w, &refuse, &plain_env(), &["grant", target.to_str().unwrap(), "--session", SESSION_A]),
        Code::NotConfirmed,
        1,
    );
    assert!(f.stderr.starts_with("moira: refused "), "{}", f.stderr);
    assert!(w.registry().rights().unwrap().is_empty());
}

#[test]
fn the_tool_call_check_comes_before_the_confirmation() {
    let w = world();
    let target = w.dir("work/x");
    let asked = Asked {
        seen: Default::default(),
        refuse: false,
    };
    let env = env_with(&[("CLAUDECODE", "1")]);
    expect_code(with_confirmer(&w, &asked, &env, &["grant", target.to_str().unwrap(), "--session", SESSION_A]), Code::ToolCall, 1);
    assert!(asked.seen.borrow().is_empty(), "the operator was shown a prompt for a tool call");
}

#[test]
fn commands_open_to_a_tool_call_ask_for_no_confirmation() {
    let w = world();
    let asked = Asked {
        seen: Default::default(),
        refuse: true,
    };
    let env = session_env(SESSION_A);
    with_confirmer(&w, &asked, &env, &["mktemp"]).unwrap();
    with_confirmer(&w, &asked, &env, &["ls"]).unwrap();
    with_confirmer(&w, &asked, &env, &["config", "check"]).unwrap();
    assert!(asked.seen.borrow().is_empty());
}

#[test]
fn two_operator_commands_in_a_row_are_confirmed_one_by_one() {
    let w = world();
    let asked = Asked {
        seen: Default::default(),
        refuse: false,
    };
    let (a, b) = (w.dir("work/a"), w.dir("work/b"));
    for d in [&a, &b] {
        with_confirmer(&w, &asked, &plain_env(), &["grant", d.to_str().unwrap(), "--session", SESSION_A]).unwrap();
    }
    assert_eq!(asked.seen.borrow().len(), 2);
}

// ------------------------------------------------------------------ rework

#[test]
fn a_first_mktemp_call_in_a_repository_already_protects_its_git_directory() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    let git_dir = a.join(".git");
    expect_code(w.run(&plain_env(), &a, &["mktemp", "--in", git_dir.to_str().unwrap()]), Code::Protected, 1);
    assert!(!leftovers(&git_dir).iter().any(|n| n.starts_with("moira-")));
}

#[test]
fn a_first_grant_call_in_a_repository_already_protects_its_root() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    expect_code(w.run(&plain_env(), &a, &["grant", a.to_str().unwrap()]), Code::Protected, 1);
    expect_code(w.run(&plain_env(), &a, &["grant", a.join(".git").to_str().unwrap()]), Code::Protected, 1);
    assert!(w.registry().rights().unwrap().is_empty());
}

/// Length and SHA-256 of the database and of its `-wal` and `-shm` files.
fn db_bytes(db_dir: &Path) -> Vec<String> {
    ["moira.db", "moira.db-wal", "moira.db-shm"]
        .iter()
        .map(|f| match std::fs::read(db_dir.join(f)) {
            Ok(b) => {
                let d: String = moira::render::sha256(&b).iter().map(|x| format!("{x:02x}")).collect();
                format!("{f}: {} bytes sha256 {d}", b.len())
            }
            Err(_) => format!("{f}: absent"),
        })
        .collect()
}

#[test]
fn ls_and_config_check_leave_the_database_files_byte_identical() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    w.run(&plain_env(), &a, &["mktemp"]).unwrap();
    w.run(&plain_env(), &a, &["grant", w.dir("work/x").to_str().unwrap()]).unwrap();
    let _other_process_holding_the_database = w.registry();
    let before = db_bytes(&w.dirs.db_dir);
    for args in [&["ls"][..], &["ls", "--all", "--json"], &["config", "check"]] {
        w.run_at(NOW + 5_000, &plain_env(), &a, args).unwrap();
    }
    assert_eq!(db_bytes(&w.dirs.db_dir), before);
}

#[test]
fn ls_and_config_check_leave_the_database_file_identical_when_no_one_else_holds_it() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    w.run(&plain_env(), &a, &["mktemp"]).unwrap();
    let before = db_bytes(&w.dirs.db_dir)[0].clone();
    for args in [&["ls"][..], &["config", "check"]] {
        w.run_at(NOW + 5_000, &plain_env(), &a, args).unwrap();
    }
    assert_eq!(db_bytes(&w.dirs.db_dir)[0], before);
}

#[test]
fn opening_an_up_to_date_database_writes_nothing() {
    let w = world();
    w.start();
    let before = db_bytes(&w.dirs.db_dir);
    drop(w.registry());
    assert_eq!(db_bytes(&w.dirs.db_dir), before);
}

#[test]
fn read_only_commands_refuse_a_database_that_would_need_a_migration() {
    let w = world();
    std::fs::create_dir_all(&w.dirs.db_dir).unwrap();
    let file = w.dirs.db_dir.join("moira.db");
    std::fs::write(&file, b"").unwrap();
    expect_code(w.run(&plain_env(), w.root(), &["ls", "--all"]), Code::Db, 1);
    expect_code(w.run(&plain_env(), w.root(), &["config", "check"]), Code::Db, 1);
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 0, "a read-only command migrated the database");
}

#[test]
fn ls_shows_other_sessions_masked_and_the_callers_own_in_full() {
    let w = world();
    w.start();
    let (a, b) = (w.dir("work/a"), w.dir("work/b"));
    granted(&w, &a, SESSION_A).unwrap();
    granted(&w, &b, SESSION_B).unwrap();
    w.registry().put_revocation(&revocation(stranger(), "C:\\gone", &format!("session:{SESSION_B}"))).unwrap();
    let digest = moira::render::sha256(SESSION_B.as_bytes());
    let masked = format!("session:#{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3]);

    let as_a = session_env(SESSION_A);
    for args in [&["ls", "--all"][..], &["ls", "--all", "--json"]] {
        let out = w.run(&as_a, w.root(), args).unwrap();
        assert!(out.contains(SESSION_A), "{out}");
        assert!(!out.contains(SESSION_B), "{out}");
        assert!(out.contains(&masked), "{out}");
    }
    let nobody = w.run(&plain_env(), w.root(), &["ls", "--all"]).unwrap();
    assert!(!nobody.contains(SESSION_A) && !nobody.contains(SESSION_B), "{nobody}");
}

#[test]
fn ls_shows_only_the_revocations_of_the_callers_scope() {
    let w = world();
    w.start();
    let mut reg = w.registry();
    reg.put_revocation(&revocation(stranger(), "C:\\mine", &format!("session:{SESSION_A}"))).unwrap();
    reg.put_revocation(&revocation(Identity::new(7, [7; 16]), "C:\\theirs", &format!("session:{SESSION_B}"))).unwrap();
    drop(reg);
    let out = w.run(&session_env(SESSION_A), w.root(), &["ls"]).unwrap();
    assert!(out.contains("C:\\mine") && !out.contains("C:\\theirs"), "{out}");
}

#[test]
fn a_forged_dot_git_file_naming_another_repository_is_a_scope_refusal() {
    let w = world();
    w.start();
    let b = repo(&w.root().join("repo_b"));
    let forged = w.dir("forged");
    let named = b.join(".git").display().to_string().replace('\\', "/");
    std::fs::write(forged.join(".git"), format!("gitdir: {named}\n")).unwrap();
    let reg = w.registry();
    let err = scope::resolve(&reg, &forged, &plain_env()).unwrap_err();
    assert_eq!(err.code(), Code::Scope);
    assert!(err.message().contains("not among the worktrees"), "{}", err.message());
}

#[test]
fn a_subfolder_of_a_genuine_worktree_still_resolves() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let wt = w.root().join("wt");
    git(&a, &["worktree", "add", "-q", wt.to_str().unwrap()]);
    let sub = w.dir("wt/sub/deeper");
    let reg = w.registry();
    assert_eq!(scope::resolve(&reg, &sub, &plain_env()).unwrap().key, repo_key(&a));
}

#[test]
fn a_tool_call_without_a_session_id_gets_no_scope_from_mktemp() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    expect_code(w.run(&env_with(&[("CLAUDECODE", "1")]), &a, &["mktemp"]), Code::Scope, 1);
    expect_code(w.run(&env_with(&[("CLAUDE_CODE_SESSION_ID", "")]), &a, &["mktemp"]), Code::Scope, 1);
    let chain = || chain_of(&["bash.exe", "claude.exe"]);
    let mut ctx = w.ctx(plain_env(), &a);
    ctx.ancestors = &chain;
    let f = cli::run(&["mktemp".to_string()], &ctx).unwrap_err();
    assert!(f.stderr.contains("MOIRA-E-SCOPE"), "{}", f.stderr);
    assert!(leftovers(&w.temp()).is_empty());
    assert!(w.registry().rights().unwrap().is_empty());
}

#[test]
fn mktemp_by_the_operator_without_a_session_id_still_uses_the_repository() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    w.run(&plain_env(), &a, &["mktemp"]).unwrap();
}

#[test]
fn a_folder_that_predates_the_call_is_changed_removed_and_never_recorded() {
    let w = world();
    let parent = r(&w.temp());
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3_600);
    let err = mktemp::create_dir_named_since(&parent, &mut queue(&["moira-aaaaaaaaaaaa"]), later).unwrap_err();
    assert_eq!(err.code(), Code::Changed);
    assert!(leftovers(&w.temp()).is_empty());
}

#[test]
fn verify_created_refuses_a_non_empty_folder_and_a_parent_that_changed() {
    let w = world();
    let parent = r(&w.temp());
    let child_path = w.dir("temp/moira-bbbbbbbbbbbb");
    let child = r(&child_path);
    let began = std::time::SystemTime::now() - std::time::Duration::from_secs(1);
    mktemp::verify_created(&child, &parent, began).unwrap();

    let mut other_parent = parent.clone();
    other_parent.identity = stranger();
    assert_eq!(mktemp::verify_created(&child, &other_parent, began).unwrap_err().code(), Code::Changed);

    std::fs::write(child_path.join("planted"), "x").unwrap();
    assert_eq!(mktemp::verify_created(&child, &parent, began).unwrap_err().code(), Code::Changed);
}

#[test]
fn git_output_that_is_not_utf8_is_a_scope_refusal() {
    let w = world();
    w.start();
    let a = repo(&w.root().join("repo_a"));
    let reg = w.registry();
    let marker = w.root().join("git-called.txt");
    let env = env_with_fake_git(&[("FAKE_GIT_OUT", "invalid-utf8")], &marker);
    let err = resolve_fake(&reg, &a, &env).unwrap_err();
    assert_eq!(err.code(), Code::Scope);
    assert!(err.message().contains("UTF-8"), "{}", err.message());
}

#[test]
fn the_prompt_shows_the_resolved_folder_and_scope_not_the_text_typed() {
    let w = world();
    let real = w.dir("work/Deep");
    let a = repo(&w.root().join("repo_a"));
    let asked = Asked {
        seen: Default::default(),
        refuse: false,
    };
    let mut ctx = w.ctx(plain_env(), &a);
    ctx.confirmer = &asked;
    let typed = real.display().to_string().to_lowercase().replace('\\', "/");
    let args = ["grant", typed.as_str()].map(String::from);
    cli::run(&args, &ctx).unwrap();
    let seen = asked.seen.borrow();
    assert_eq!(seen.len(), 1);
    let shown = seen[0].target.as_deref().unwrap();
    assert_eq!(shown, r(&real).final_path.as_str());
    assert_ne!(shown, typed);
    assert_eq!(seen[0].scope.as_deref(), Some(repo_key(&a).as_str()));
}

#[test]
fn a_grant_that_will_be_refused_never_asks_for_a_code() {
    let w = world();
    let asked = Asked {
        seen: Default::default(),
        refuse: false,
    };
    let file = w.root().join("a_file");
    std::fs::write(&file, "x").unwrap();
    let revoked = w.dir("work/revoked");
    w.start();
    w.registry().put_revocation(&revocation(r(&revoked).identity, r(&revoked).final_path.as_str(), &format!("session:{SESSION_B}"))).unwrap();
    for target in [w.temp(), w.root().to_path_buf(), file, revoked, w.root().join("no_such_folder")] {
        let t = target.to_str().unwrap();
        let f = with_confirmer(&w, &asked, &plain_env(), &["grant", t, "--session", SESSION_A]).unwrap_err();
        assert_eq!(f.code, 1, "{t}: {}", f.stderr);
        assert!(!f.stderr.contains("NOT-CONFIRMED"), "{t}: {}", f.stderr);
    }
    let empty = with_confirmer(&w, &asked, &plain_env(), &["grant", "", "--session", SESSION_A]).unwrap_err();
    assert!(empty.stderr.contains("MOIRA-E-PATH") && empty.stderr.starts_with("moira: refused (empty argument): "), "{}", empty.stderr);
    assert!(asked.seen.borrow().is_empty(), "a code was asked for a grant that was refused anyway");
}

#[test]
fn a_grant_with_an_invalid_argument_creates_no_state() {
    let w = world();
    expect_code(with_confirmer(&w, &Accept, &plain_env(), &["grant", "", "--session", SESSION_A]), Code::Path, 1);
    assert!(!w.dirs.config_dir.exists() && !w.dirs.db_dir.exists());
}

#[test]
fn the_first_read_only_command_on_a_new_machine_does_not_claim_a_database_disappeared() {
    let w = world();
    for args in [&["ls", "--all"][..], &["config", "check"]] {
        let f = expect_code(w.run(&plain_env(), w.root(), args), Code::Db, 1);
        assert!(f.stderr.contains("no moira database yet"), "{}", f.stderr);
        assert!(!f.stderr.contains("disappeared"), "{}", f.stderr);
    }
    w.start();
    for f in leftovers(&w.dirs.db_dir) {
        std::fs::remove_file(w.dirs.db_dir.join(f)).unwrap();
    }
    let f = expect_code(w.run(&plain_env(), w.root(), &["ls", "--all"]), Code::Db, 1);
    assert!(f.stderr.contains("disappeared"), "{}", f.stderr);
}

#[test]
fn a_temp_that_is_a_junction_is_resolved_to_the_folder_it_designates() {
    let mut w = world();
    let link = w.root().join("temp_link");
    junction(&link, &w.temp());
    w.fake.process_temp = Some(link.clone());
    let out = w.run(&session_env(SESSION_A), w.root(), &["mktemp"]).unwrap();
    let made = PathBuf::from(out.trim_end());
    assert!(made.is_dir());
    let shown = out.to_lowercase();
    assert!(!shown.contains("temp_link"), "{out}");
    assert!(shown.contains(&r(&w.temp()).final_path.as_str().replace('\\', "/").to_lowercase()), "{out}");
}

#[test]
fn lifting_a_revocation_leaves_those_of_other_scopes_on_the_same_object() {
    let w = world();
    w.start();
    let d = w.dir("work/x");
    let id = r(&d).identity;
    let path = r(&d).final_path.as_str().to_string();
    let mut reg = w.registry();
    reg.put_revocation(&revocation(id, &path, "session:a")).unwrap();
    reg.put_revocation(&revocation(id, &path, "session:b")).unwrap();
    let journal = moira::registry::Journal { session: None, origin: Origin::Grant, file: &path, now: NOW };
    let lifted = reg.put_right_lifting(&right(id, &d, "session:a", Origin::Grant, NOW, NOW + 10), &journal).unwrap();
    assert_eq!(lifted.len(), 1);
    assert_eq!(lifted[0].scope, "session:a");
    let left: Vec<String> = reg.revocations().unwrap().into_iter().map(|v| v.scope).collect();
    assert_eq!(left, ["session:b"]);
}

#[test]
fn the_refusal_says_to_grant_the_ancestor_first_only_when_this_scope_can_lift_it() {
    let w = world();
    w.start();
    let ancestor = w.dir("work/up");
    let child = w.dir("work/up/child");
    let up = r(&ancestor);
    let mut reg = w.registry();
    reg.put_revocation(&revocation(up.identity, up.final_path.as_str(), &format!("session:{SESSION_B}"))).unwrap();
    drop(reg);
    let other = expect_code(granted(&w, &child, SESSION_A), Code::Revoked, 1);
    assert!(other.stderr.contains("only a grant made in that scope lifts it"), "{}", other.stderr);
    assert!(!other.stderr.contains("first to lift"), "{}", other.stderr);

    let own = expect_code(granted(&w, &child, SESSION_B), Code::Revoked, 1);
    assert!(own.stderr.contains("grant ") && own.stderr.contains("first to lift the revocation"), "{}", own.stderr);
    assert!(!own.stderr.contains("only a grant made"), "{}", own.stderr);
}

#[test]
fn mktemp_and_grant_record_the_scope_the_session_and_the_clock() {
    let w = world();
    let a = repo(&w.root().join("repo_a"));
    w.run(&session_env(SESSION_A), &a, &["mktemp"]).unwrap();
    {
        let reg = w.registry();
        assert!(reg.scopes().unwrap().iter().any(|s| s.scope == repo_key(&a) && s.main_root.is_some()));
        assert_eq!(reg.session(SESSION_A).unwrap().unwrap().scope, repo_key(&a));
        assert_eq!(reg.max_now().unwrap(), NOW);
    }

    let w2 = world();
    let b = repo(&w2.root().join("repo_b"));
    w2.run(&plain_env(), &b, &["grant", w2.dir("work/x").to_str().unwrap()]).unwrap();
    let reg = w2.registry();
    assert!(reg.scopes().unwrap().iter().any(|s| s.scope == repo_key(&b)));
    assert_eq!(reg.max_now().unwrap(), NOW);
}

// ------------------------------------------------------------- the binary

const TOOL_VARS: [&str; 4] = ["CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID"];

#[test]
fn the_real_binary_run_from_a_tool_call_refuses_grant() {
    let inherited = TOOL_VARS.iter().any(|v| std::env::var_os(v).is_some());
    if !inherited {
        eprintln!("skipped: this test run is not inside a Claude Code tool call");
        return;
    }
    let sb = sandbox();
    let dir = sb.root.join("work");
    std::fs::create_dir_all(&dir).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_moira"));
    cmd.arg("grant").arg(&dir);
    if cfg!(feature = "test-hooks") {
        cmd.env("MOIRA_TEST", "1").env("MOIRA_HOME", sb.root.join("home"));
    }
    let out = cmd.output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.starts_with("moira: refused "), "{err}");
    assert!(err.contains("MOIRA-E-TOOL-CALL"), "{err}");
}

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;

    /// The file standing for the operator's console, next to `home`: it holds
    /// the line the operator types.
    fn confirm_file(home: &Path) -> PathBuf {
        home.with_file_name("confirm.txt")
    }

    fn type_line(home: &Path, line: &str) {
        let f = confirm_file(home);
        let _ = std::fs::remove_file(PathBuf::from(format!("{}.prompt", f.display())));
        std::fs::write(f, format!("{line}\n")).unwrap();
    }

    /// The binary with an operator's chain and a console that types the code back.
    fn bin(home: &Path, extra: &[(&str, &str)]) -> Command {
        std::fs::create_dir_all(home.parent().unwrap()).unwrap();
        if !confirm_file(home).exists() {
            type_line(home, "{code}");
        }
        let mut c = bin_without_console(home, extra);
        c.env("MOIRA_FAKE_CONFIRM", confirm_file(home));
        c
    }

    fn bin_without_console(home: &Path, extra: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        let explorer = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        c.env("MOIRA_TEST", "1").env("MOIRA_HOME", home).env("MOIRA_FAKE_CHAIN", explorer);
        for (k, v) in extra {
            c.env(k, v);
        }
        c
    }

    #[test]
    fn the_binary_grants_for_an_operator_environment_and_refuses_each_tool_variable() {
        let sb = sandbox();
        let home = sb.root.join("home");
        let dir = sb.root.join("work");
        std::fs::create_dir_all(&dir).unwrap();

        let ok = bin(&home, &[]).args(["grant"]).arg(&dir).args(["--session", SESSION_A]).output().unwrap();
        assert_eq!(ok.status.code(), Some(0), "{}", String::from_utf8_lossy(&ok.stderr));
        assert!(String::from_utf8_lossy(&ok.stdout).starts_with("granted "));

        for var in TOOL_VARS {
            let out = bin(&home, &[(var, "1")]).args(["grant"]).arg(&dir).args(["--session", SESSION_A]).output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{var}: {err}");
            assert!(err.contains("MOIRA-E-TOOL-CALL"), "{var}: {err}");
        }
    }

    #[test]
    fn the_binary_makes_a_folder_for_a_tool_call_and_lists_it() {
        let sb = sandbox();
        let home = sb.root.join("home");
        let parent = sb.root.join("work");
        std::fs::create_dir_all(&parent).unwrap();
        let env = [("CLAUDE_CODE_SESSION_ID", SESSION_B)];

        let made = bin(&home, &env).args(["mktemp", "--in"]).arg(&parent).output().unwrap();
        let err = String::from_utf8_lossy(&made.stderr).to_string();
        assert_eq!(made.status.code(), Some(0), "{err}");
        let stdout = String::from_utf8_lossy(&made.stdout).to_string();
        assert_eq!(stdout.matches('\n').count(), 1, "{stdout:?}");
        let child = PathBuf::from(stdout.trim_end());
        assert!(child.is_dir());

        let ls = bin(&home, &env).args(["ls", "--json"]).output().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&ls.stdout).unwrap();
        assert_eq!(v["rights"].as_array().unwrap().len(), 1, "{}", String::from_utf8_lossy(&ls.stdout));
    }

    fn grant_with(home: &Path, dir: &Path) -> std::process::Output {
        bin(home, &[]).arg("grant").arg(dir).args(["--session", SESSION_A]).output().unwrap()
    }

    fn shown_code(home: &Path) -> String {
        let prompt = std::fs::read_to_string(format!("{}.prompt", confirm_file(home).display())).unwrap();
        prompt.lines().last().unwrap().strip_prefix("code: ").unwrap().to_string()
    }

    #[test]
    fn a_confirmation_that_types_the_code_lets_grant_through_and_shows_the_action() {
        let sb = sandbox();
        let (home, dir) = (sb.root.join("home"), sb.root.join("work"));
        std::fs::create_dir_all(&dir).unwrap();
        let out = grant_with(&home, &dir);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        let prompt = std::fs::read_to_string(format!("{}.prompt", confirm_file(&home).display())).unwrap();
        assert!(prompt.contains("grant") && prompt.contains(dir.to_str().unwrap()) && prompt.contains(SESSION_A), "{prompt}");
    }

    #[test]
    fn a_wrong_empty_missing_or_timed_out_answer_refuses_and_changes_nothing() {
        let sb = sandbox();
        let (home, dir) = (sb.root.join("home"), sb.root.join("work"));
        std::fs::create_dir_all(&dir).unwrap();
        for typed in ["wrong-99", "", "   ", "{eof}", "{timeout}"] {
            type_line(&home, typed);
            let out = grant_with(&home, &dir);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{typed:?}: {err}");
            assert!(err.contains("MOIRA-E-NOT-CONFIRMED"), "{typed:?}: {err}");
            assert!(no_right_in(&home), "{typed:?}: a refused confirmation granted a right");
        }
        let absent = sb.root.join("no_such_answer.txt");
        let out = bin_without_console(&home, &[("MOIRA_FAKE_CONFIRM", absent.to_str().unwrap())])
            .arg("grant")
            .arg(&dir)
            .args(["--session", SESSION_A])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-NOT-CONFIRMED"), "{err}");
    }

    #[test]
    fn each_operator_command_asks_again_with_a_fresh_code() {
        let sb = sandbox();
        let (home, dir) = (sb.root.join("home"), sb.root.join("work"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut codes = Vec::new();
        for _ in 0..4 {
            type_line(&home, "{code}");
            assert_eq!(grant_with(&home, &dir).status.code(), Some(0));
            codes.push(shown_code(&home));
        }
        codes.sort();
        codes.dedup();
        assert!(codes.len() > 1, "{codes:?}");
    }

    #[test]
    fn the_code_and_the_prompt_never_reach_stdout_or_stderr() {
        let sb = sandbox();
        let (home, dir) = (sb.root.join("home"), sb.root.join("work"));
        std::fs::create_dir_all(&dir).unwrap();
        for typed in ["{code}", "wrong-99"] {
            type_line(&home, typed);
            let out = grant_with(&home, &dir);
            let code = shown_code(&home);
            let streams = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(!streams.contains(&code), "{typed}: the code leaked: {streams}");
            assert!(!streams.contains("asks the operator"), "{typed}: the prompt leaked: {streams}");
        }
    }

    #[test]
    fn without_a_console_every_operator_command_is_refused_as_a_tool_call_and_changes_nothing() {
        use std::os::windows::process::CommandExt;
        use std::io::Write;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        let sb = sandbox();
        let (home, dir) = (sb.root.join("home"), sb.root.join("work"));
        std::fs::create_dir_all(&dir).unwrap();
        let grant = ["grant", dir.to_str().unwrap(), "--session", SESSION_A];
        // `config accept` reads the configuration to show it, so it needs a database before the console check.
        let accept_home = sb.root.join("home-accept");
        moira::registry::Registry::create(&accept_home).unwrap();
        let bytes_before = std::fs::read(accept_home.join("moira.db")).unwrap();
        for (args, home) in [
            (&["config", "accept"][..], &accept_home),
            (&["db", "init"][..], &home),
            (&["clock", "reset"][..], &home),
            (&grant[..], &home),
        ] {
            let mut child = bin_without_console(home, &[])
                .args(args)
                .creation_flags(DETACHED_PROCESS)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // Whatever arrives on stdin is never the answer.
            let _ = child.stdin.take().unwrap().write_all(b"bake-47\nwrong\n");
            let out = child.wait_with_output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
            assert!(err.contains("MOIRA-E-TOOL-CALL") && err.contains("interactive terminal"), "{args:?}: {err}");
            assert!(err.contains("winpty") && err.contains("Windows Terminal"), "{args:?}: {err}");
            if args[0] == "grant" {
                assert!(no_right_in(home), "{args:?}: a grant without a console left a right");
            } else if args[0] == "config" {
                assert_eq!(std::fs::read(accept_home.join("moira.db")).unwrap(), bytes_before, "{args:?}");
            } else {
                assert!(!home.exists(), "{args:?}: a command without a console changed something");
            }
        }
    }

    /// True when `home` holds no database, or one without any right.
    fn no_right_in(home: &Path) -> bool {
        !home.join("moira.db").exists() || moira::registry::Registry::open_read_only(home).unwrap().rights().unwrap().is_empty()
    }

    #[test]
    fn a_test_binary_refuses_to_start_with_a_redirection_but_no_home_under_temp() {
        let sb = sandbox();
        let outside = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("home-outside-temp");
        let explorer = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        let attempt = |home: Option<&Path>| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
            c.env_clear();
            for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
                if let Some(v) = std::env::var_os(k) {
                    c.env(k, v);
                }
            }
            c.env("MOIRA_TEST", "1")
                .env("MOIRA_FAKE_CHAIN", &explorer)
                .env("MOIRA_FAKE_CONFIRM", sb.root.join("answer.txt"));
            if let Some(h) = home {
                c.env("MOIRA_HOME", h);
            }
            c.args(["clock", "reset"]).output().unwrap()
        };
        let without = attempt(None);
        assert_eq!(without.status.code(), Some(2), "{}", String::from_utf8_lossy(&without.stderr));
        assert!(String::from_utf8_lossy(&without.stderr).contains("MOIRA_HOME"));
        let elsewhere = attempt(Some(&outside));
        assert_eq!(elsewhere.status.code(), Some(2), "{}", String::from_utf8_lossy(&elsewhere.stderr));
        assert!(String::from_utf8_lossy(&elsewhere.stderr).contains("TEMP"));
        assert!(!outside.exists());
        let inside = attempt(Some(&sb.root.join("home")));
        assert_ne!(inside.status.code(), Some(2), "{}", String::from_utf8_lossy(&inside.stderr));
    }

    #[test]
    fn on_a_real_console_the_timeout_ends_the_process_with_a_refusal() {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let sb = sandbox();
        let home = sb.root.join("home");
        let mut child = bin_without_console(&home, &[("MOIRA_CONFIRM_TIMEOUT_MS", "1000")])
            .args(["clock", "reset"])
            .creation_flags(CREATE_NEW_CONSOLE)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let began = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if began.elapsed() > std::time::Duration::from_secs(10) {
                let _ = child.kill();
                panic!("the process was still running after 10 s: the timeout never ended it");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-NOT-CONFIRMED"), "{err}");
        assert!(!home.exists());
    }

    fn inside_claude() -> bool {
        TOOL_VARS.iter().any(|v| std::env::var_os(v).is_some())
    }

    #[test]
    fn the_real_binary_with_every_variable_stripped_still_finds_claude_in_its_process_chain() {
        if !inside_claude() {
            eprintln!("skipped: this test run is not inside a Claude Code tool call");
            return;
        }
        let sb = sandbox();
        let home = sb.root.join("home");
        let dir = sb.root.join("work");
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = bin(&home, &[]);
        c.env_remove("MOIRA_FAKE_CHAIN");
        let out = c.arg("grant").arg(&dir).args(["--session", SESSION_A]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-TOOL-CALL"), "{err}");
        assert!(!home.exists(), "a refused grant created state");
    }

    #[test]
    fn a_grant_launched_detached_from_a_cmd_script_is_refused_because_its_parent_is_gone() {
        let sb = sandbox();
        let home = sb.root.join("home");
        let dir = sb.root.join("work");
        std::fs::create_dir_all(&dir).unwrap();
        let out_file = sb.root.join("out.txt");
        let inner = sb.root.join("inner.cmd");
        let outer = sb.root.join("outer.cmd");
        std::fs::write(
            &inner,
            format!(
                "@echo off\r\nping -n 3 127.0.0.1 >nul\r\n\"{}\" grant \"{}\" --session {SESSION_A} > \"{}\" 2>&1\r\n",
                env!("CARGO_BIN_EXE_moira"),
                dir.display(),
                out_file.display()
            ),
        )
        .unwrap();
        std::fs::write(&outer, format!("@echo off\r\nstart /b \"\" cmd /c \"{}\"\r\n", inner.display())).unwrap();

        let mut c = Command::new("cmd");
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("MOIRA_TEST", "1").env("MOIRA_HOME", &home);
        let status = c.arg("/C").arg(&outer).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().unwrap();
        assert!(status.success());

        let mut text = String::new();
        for _ in 0..200 {
            text = std::fs::read_to_string(&out_file).unwrap_or_default();
            if text.contains("MOIRA-E") || text.starts_with("granted") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(text.contains("MOIRA-E-TOOL-CALL"), "{text:?}");
        assert!(!home.exists(), "a refused grant created state");

        // The detached script still holds its files for an instant; the sandbox
        // is removed only once they can go.
        for _ in 0..100 {
            if std::fs::remove_file(&out_file).is_ok() && std::fs::remove_file(&inner).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[test]
    fn a_closed_stdout_pipe_neither_panics_nor_changes_the_exit_code() {
        let sb = sandbox();
        let home = sb.root.join("home");
        let parent = sb.root.join("work");
        std::fs::create_dir_all(&parent).unwrap();
        let env = [("CLAUDE_CODE_SESSION_ID", SESSION_B)];
        let made = bin(&home, &env).args(["mktemp", "--in"]).arg(&parent).output().unwrap();
        assert_eq!(made.status.code(), Some(0));

        let mut child = bin(&home, &env)
            .args(["ls", "--all"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{err}");
        assert!(!err.contains("panicked"), "{err}");
    }

    #[test]
    fn the_binary_exits_2_on_a_usage_error() {
        let sb = sandbox();
        let out = bin(&sb.root.join("home"), &[]).args(["grant", "x", "--session", "nope"]).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
    }
}
