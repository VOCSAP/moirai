//! The trash: its creation and protection, `rm` in trash mode, the recovery of
//! rows an `rm` left behind, `moira trash ls` and `moira trash restore`. Most
//! tests drive `cli::run` in process with a trash root under the test folder;
//! the crash tests launch the binary built with the `test-hooks` feature. Every
//! folder, link and move lives under a temporary folder owned by the test, and
//! no test may reach a volume-root trash.

use std::cell::RefCell;
use std::os::windows::fs::MetadataExt;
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
use moira::registry::{Origin, Registry, Right, ScopeRow, TrashRow, TrashState};

const SESSION_A: &str = "11111111-1111-4111-8111-111111111111";
const DEAD_PID: i64 = 4_000_000_000;
const HIDDEN: u32 = 0x2;

fn real_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn r(p: &Path) -> identity::Resolved {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

fn listing(p: &Path) -> Option<Vec<String>> {
    std::fs::read_dir(p).ok().map(|d| {
        let mut names: Vec<String> = d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    })
}

/// The trash a test must never reach: the one at the root of its volume.
struct RealTrash {
    path: PathBuf,
    before: Option<Vec<String>>,
}

impl RealTrash {
    fn watch(any_path_on_the_volume: &Path) -> RealTrash {
        let letter = any_path_on_the_volume.to_str().unwrap().chars().next().unwrap();
        let path = PathBuf::from(format!("{letter}:\\.moira-trash"));
        RealTrash {
            before: listing(&path),
            path,
        }
    }
}

impl Drop for RealTrash {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert_eq!(listing(&self.path), self.before, "a test touched the trash at the root of the volume");
        }
    }
}

struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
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

/// Accepts or refuses every confirmation, and keeps what it was shown.
struct Record {
    accept: bool,
    shown: RefCell<Vec<Action>>,
}

impl Record {
    fn new(accept: bool) -> Record {
        Record {
            accept,
            shown: RefCell::new(Vec::new()),
        }
    }
    fn last_effect(&self) -> String {
        self.shown.borrow().last().expect("an action was shown").effect.clone()
    }
}

impl Confirmer for Record {
    fn confirm(&self, action: &Action) -> Result<(), MoiraError> {
        self.shown.borrow_mut().push(action.clone());
        if self.accept {
            Ok(())
        } else {
            Err(MoiraError::new(Code::NotConfirmed, "the typed text is not the code; nothing was done"))
        }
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
    trash_root: Option<PathBuf>,
    _real: RealTrash,
}

impl World {
    fn root(&self) -> &Path {
        &self.sb.root
    }
    fn temp(&self) -> PathBuf {
        self.sb.root.join("temp")
    }
    fn trash(&self) -> PathBuf {
        self.sb.root.join("trash-root")
    }
    fn call(&self, confirmer: &dyn Confirmer, now: i64, fault: Option<&str>, env: &Env, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let ctx = Context {
            env: env.clone(),
            cwd: self.root().to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now,
            ancestors: &operator_chain,
            hosts: &fake_hosts,
            confirmer,
            fault: fault.map(str::to_string),
            trash_root: self.trash_root.clone(),
        };
        cli::run(&args, &ctx)
    }
    fn run(&self, env: &Env, args: &[&str]) -> Result<String, Failure> {
        self.call(&Record::new(true), self.now, None, env, args)
    }
    fn rm(&self, operands: &[&Path]) -> Result<String, Failure> {
        self.rm_with(None, operands)
    }
    fn rm_with(&self, fault: Option<&str>, operands: &[&Path]) -> Result<String, Failure> {
        let mut args = vec!["rm"];
        let texts: Vec<String> = operands.iter().map(|p| p.display().to_string()).collect();
        args.extend(texts.iter().map(String::as_str));
        self.call(&Record::new(true), self.now, fault, &session_env(), &args)
    }
    /// `moira trash restore <id>` typed by the operator, with `confirmer`.
    fn restore_with(&self, confirmer: &dyn Confirmer, id: &str) -> Result<String, Failure> {
        self.call(confirmer, self.now, None, &plain_env(), &["trash", "restore", id])
    }
    fn restore(&self, id: &str) -> Result<String, Failure> {
        self.restore_with(&Record::new(true), id)
    }
    fn trash_ls(&self, extra: &[&str]) -> String {
        let mut args = vec!["trash", "ls"];
        args.extend(extra);
        let out = self.run(&session_env(), &args).unwrap();
        out.strip_prefix(moira::hooks::banner()).unwrap_or(&out).to_string()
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
    fn mktemp(&self) -> PathBuf {
        PathBuf::from(self.run(&session_env(), &["mktemp"]).unwrap().trim())
    }
    fn grant(&self, dir: &Path) {
        self.registry()
            .put_right(&Right {
                identity: r(dir).identity,
                path: dir.display().to_string(),
                scope: format!("session:{SESSION_A}"),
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
    fn rows(&self) -> Vec<TrashRow> {
        self.registry().trash_rows().unwrap()
    }
    fn row(&self, id: &str) -> TrashRow {
        self.rows().into_iter().find(|t| t.id == id).expect("the row exists")
    }
    fn note_of(&self, id: &str) -> Option<String> {
        self.registry().trash_notes().unwrap().get(id).cloned()
    }
    /// A granted, filled folder under the sandbox root, whose place keeps a trash.
    fn kept(&self, rel: &str) -> PathBuf {
        let d = self.dir(rel);
        filled(&d);
        self.grant(&d);
        d
    }
    /// Trashes `dir` and returns the id of its entry.
    fn trash_it(&self, dir: &Path) -> String {
        self.trash_it_with(None, dir)
    }
    fn trash_it_with(&self, fault: Option<&str>, dir: &Path) -> String {
        let out = self.rm_with(fault, &[dir]).unwrap();
        assert!(out.starts_with("trashed "), "{out}");
        out.trim().rsplit(" as ").next().unwrap().to_string()
    }
    fn db(&self) -> rusqlite::Connection {
        let c = rusqlite::Connection::open(self.dirs.db_dir.join("moira.db")).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
        c
    }
    /// What a killed `rm` leaves: the row in `state`, owned by a process that is gone.
    fn orphan(&self, id: &str, state: &str) {
        self.db()
            .execute(
                "UPDATE trash SET state = ?2, owner_pid = ?3, owner_start = 1 WHERE id = ?1",
                rusqlite::params![id, state, DEAD_PID],
            )
            .unwrap();
    }
    /// A trash made by hand and registered, for fixtures.
    fn fixture_trash(&self) -> Identity {
        std::fs::create_dir_all(self.trash()).unwrap();
        let id = r(&self.trash()).identity;
        self.registry().register_trash(&id, None).unwrap();
        id
    }
    fn dump(&self) -> Vec<String> {
        self.dump_tables(false)
    }
    /// For comparisons that include a refused `moira rm`, which writes a refusal row.
    fn dump_without_refusals(&self) -> Vec<String> {
        self.dump_tables(true)
    }
    fn dump_tables(&self, skip_refusals: bool) -> Vec<String> {
        let conn = rusqlite::Connection::open_with_flags(
            self.dirs.db_dir.join("moira.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .filter(|t| !(skip_refusals && t == "rm_refusals"))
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
        trash_root: Some(root.join("trash-root")),
        _real: RealTrash::watch(&root),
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

fn filled(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub/deeper")).unwrap();
    std::fs::write(dir.join("a.txt"), "a").unwrap();
    std::fs::write(dir.join("sub/b.txt"), "b").unwrap();
    std::fs::write(dir.join("sub/deeper/c.txt"), "c").unwrap();
}

fn detached_names(dir: &Path) -> Vec<String> {
    listing(dir).unwrap().into_iter().filter(|n| n.starts_with(".moira-del-")).collect()
}

fn warning_lines(f: &Failure) -> Vec<&str> {
    f.stderr.lines().filter(|l| l.starts_with("moira: warning:")).collect()
}

/// A folder that can be refused: nothing grants it.
fn ungranted(w: &World) -> PathBuf {
    w.dir("ungranted")
}

fn dacl_sddl(p: &Path) -> String {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut sd = std::ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    assert_eq!(rc, 0, "GetNamedSecurityInfoW");
    let mut text: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, DACL_SECURITY_INFORMATION, &mut text, std::ptr::null_mut()) };
    assert!(ok != 0);
    let len = (0..).take_while(|i| unsafe { *text.add(*i) } != 0).count();
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe {
        LocalFree(text as *mut _);
        LocalFree(sd);
    }
    s
}

// ------------------------------------------------------------ the trash itself

#[test]
fn a_trash_mode_target_on_another_volume_than_the_trash_root_is_refused_and_nothing_changes() {
    let mut w = world();
    let d = w.kept("kept");
    let own = w.root().to_str().unwrap().chars().next().unwrap().to_ascii_uppercase();
    let other = ('D'..='Z').find(|c| *c != own).unwrap();
    w.trash_root = Some(PathBuf::from(format!("{other}:\\moira-test-trash")));
    let before = (w.rights(), w.rows());
    expect_code(w.rm(&[&d]), Code::NoTrash, 1);
    assert_eq!((w.rights(), w.rows()), before);
    assert!(d.join("sub/deeper/c.txt").exists());
    assert!(!w.trash().exists());
}

#[test]
fn the_first_trash_mode_rm_creates_a_hidden_trash_with_a_protected_dacl_and_registers_it() {
    let w = world();
    let d = w.kept("kept");
    assert!(!w.trash().exists());
    w.trash_it(&d);

    let trash = r(&w.trash());
    assert!(std::fs::metadata(w.trash()).unwrap().file_attributes() & HIDDEN != 0, "hidden attribute");
    let registered = w.registry().registered_trashes().unwrap();
    assert_eq!(registered, vec![(trash.identity.volume_serial(), trash.identity)]);

    let sddl = dacl_sddl(&w.trash());
    assert!(sddl.starts_with("D:P"), "the DACL is protected: {sddl}");
    assert_eq!(sddl.matches("(A;OICI;FA;;;").count(), 2, "two allow-full-control entries, inheriting down: {sddl}");
    assert_eq!(sddl.matches('(').count(), 2, "no other entry: {sddl}");
    assert!(sddl.contains(";SY)"), "LocalSystem: {sddl}");
    assert!(!sddl.contains("ID;") && !sddl.contains("IDFA"), "no inherited entry: {sddl}");
}

#[test]
fn an_emptied_trash_stays_protected_for_rm_grant_and_mktemp() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.restore(&id).unwrap();
    assert!(w.rows().is_empty());
    assert!(listing(&w.trash()).unwrap().is_empty());

    let inside = w.trash().join("inner");
    std::fs::create_dir_all(&inside).unwrap();
    w.grant(&inside);
    expect_code(w.rm(&[&inside]), Code::Protected, 1);
    let args = ["grant", inside.to_str().unwrap(), "--session", SESSION_A];
    expect_code(w.run(&plain_env(), &args), Code::Protected, 1);
    expect_code(w.run(&session_env(), &["mktemp", "--in", inside.to_str().unwrap()]), Code::Protected, 1);
    expect_code(w.run(&session_env(), &["mktemp", "--in", w.trash().to_str().unwrap()]), Code::Protected, 1);
    assert!(inside.exists());
}

#[test]
fn the_trash_an_ancestor_of_it_and_an_entry_in_it_are_never_removed() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    let entry = w.trash().join(&id);
    for target in [w.trash(), entry.clone()] {
        w.grant(&target);
        expect_code(w.rm(&[&target]), Code::Protected, 1);
    }
    w.grant(w.root());
    expect_code(w.rm(&[w.root()]), Code::Protected, 1);
    assert!(entry.join("sub/deeper/c.txt").exists());
    assert_eq!(w.row(&id).state, TrashState::Moved);
}

#[test]
fn a_name_like_a_trash_is_refused_by_rm_grant_and_mktemp_whether_or_not_a_trash_exists() {
    let w = world();
    assert!(w.registry().registered_trashes().unwrap().is_empty());
    for name in [".moira-trash", ".MOIRA-Trash"] {
        let t = w.dir(&format!("named/{name}"));
        let child = w.dir(&format!("named/{name}/child"));
        for target in [&t, &child] {
            w.grant(target);
            expect_code(w.rm(&[target]), Code::Protected, 1);
            let args = ["grant", target.to_str().unwrap(), "--session", SESSION_A];
            expect_code(w.run(&plain_env(), &args), Code::Protected, 1);
            expect_code(w.run(&session_env(), &["mktemp", "--in", target.to_str().unwrap()]), Code::Protected, 1);
        }
        assert!(child.exists());
    }
}

#[test]
fn a_walked_entry_named_like_a_trash_stops_the_removal() {
    let w = world();
    let d = w.kept("kept");
    std::fs::create_dir_all(d.join("sub/.Moira-Trash")).unwrap();
    let before = (w.rights(), w.rows());
    expect_code(w.rm(&[&d]), Code::Protected, 1);
    assert_eq!((w.rights(), w.rows()), before);
    assert!(d.join("sub/.Moira-Trash").exists() && d.join("a.txt").exists());
    assert!(!w.trash().exists(), "nothing was created for a refused call");
}

/// The refusal, with the whole database (meta and entry records included) as it was.
fn assert_no_trash_and_untouched(w: &World, d: &Path) -> Failure {
    // A first refused call records the scope and the session; the comparison starts after it.
    expect_code(w.rm(&[&ungranted(w)]), Code::NotGranted, 1);
    let before = w.dump_without_refusals();
    let f = expect_code(w.rm(&[d]), Code::NoTrash, 1);
    assert_eq!(w.dump_without_refusals(), before);
    assert!(d.join("sub/deeper/c.txt").exists());
    assert!(detached_names(w.root()).is_empty());
    f
}

#[test]
fn a_trash_that_is_a_file_refuses_a_trash_mode_rm() {
    let w = world();
    let d = w.kept("kept");
    std::fs::write(w.trash(), "not a folder").unwrap();
    let _ = assert_no_trash_and_untouched(&w, &d);
    assert_eq!(std::fs::read_to_string(w.trash()).unwrap(), "not a folder");
}

#[test]
fn a_trash_that_is_a_junction_refuses_a_trash_mode_rm() {
    let w = world();
    let d = w.kept("kept");
    let elsewhere = w.dir("elsewhere");
    std::fs::write(elsewhere.join("witness.txt"), "kept").unwrap();
    junction(w.root(), &w.trash(), &elsewhere);
    let _ = assert_no_trash_and_untouched(&w, &d);
    assert_eq!(listing(&elsewhere).unwrap(), vec!["witness.txt".to_string()]);
    std::fs::remove_dir(w.trash()).unwrap();
}

#[test]
fn an_unregistered_existing_trash_folder_refuses_a_trash_mode_rm_and_names_adopt() {
    let w = world();
    let d = w.kept("kept");
    std::fs::create_dir_all(w.trash()).unwrap();
    let f = assert_no_trash_and_untouched(&w, &d);
    assert!(f.stderr.contains("moira trash adopt"), "{}", f.stderr);
    assert!(listing(&w.trash()).unwrap().is_empty());
}

#[test]
fn a_trash_folder_with_another_identity_than_the_registered_one_refuses_a_trash_mode_rm() {
    let w = world();
    let d = w.kept("kept");
    let other = w.dir("other");
    w.registry().register_trash(&r(&other).identity, None).unwrap();
    std::fs::create_dir_all(w.trash()).unwrap();
    let _ = assert_no_trash_and_untouched(&w, &d);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_creator_that_wins_the_race_without_registering_leaves_the_call_refused_and_its_folder_alone() {
    let w = world();
    let d = w.kept("kept");
    let f = expect_code(w.rm_with(Some("trash_raced:dir"), &[&d]), Code::NoTrash, 1);
    assert!(f.stderr.contains("not registered yet"), "{}", f.stderr);
    assert!(listing(&w.trash()).unwrap().is_empty());
    assert!(w.registry().registered_trashes().unwrap().is_empty());
    assert!(d.join("sub/deeper/c.txt").exists() && w.rows().is_empty());
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_creator_that_wins_the_race_and_registers_gives_a_trash_the_call_uses() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it_with(Some("trash_raced:registered"), &d);
    assert_eq!(w.registry().registered_trashes().unwrap()[0].1, r(&w.trash()).identity);
    assert!(w.trash().join(id).exists());
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_file_that_wins_the_race_for_the_trash_name_is_not_a_trash() {
    let w = world();
    let d = w.kept("kept");
    expect_code(w.rm_with(Some("trash_raced:file"), &[&d]), Code::NoTrash, 1);
    assert_eq!(std::fs::read_to_string(w.trash()).unwrap(), "raced");
    assert!(w.registry().registered_trashes().unwrap().is_empty());
    assert!(d.join("a.txt").exists() && w.rows().is_empty());
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_trash_that_cannot_be_registered_is_removed_again_and_the_refusal_says_so() {
    let w = world();
    let d = w.kept("kept");
    let f = expect_code(w.rm_with(Some("trash_register_fails"), &[&d]), Code::NoTrash, 1);
    assert!(f.stderr.contains("removed again"), "{}", f.stderr);
    assert!(!f.stderr.contains("nothing was changed"), "{}", f.stderr);
    assert!(!w.trash().exists());
    assert!(w.registry().registered_trashes().unwrap().is_empty());
    assert!(d.join("sub/deeper/c.txt").exists() && w.rows().is_empty());
    w.trash_it(&d);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_fixed_id_that_is_not_sixteen_symbols_of_the_alphabet_is_ignored() {
    let w = world();
    let d = w.kept("kept");
    let out = w.rm_with(Some("rm_fixed_id:../../escape"), &[&d]).unwrap();
    let id = out.trim().rsplit(" as ").next().unwrap();
    assert_eq!(id.len(), 16);
    assert_ne!(id, "../../escape");
    assert!(w.trash().join(id).exists());
}

#[test]
fn a_trash_created_by_a_racing_process_is_usable_once_its_registration_is_visible() {
    let w = world();
    let d = w.kept("kept");
    std::fs::create_dir_all(w.trash()).unwrap();
    expect_code(w.rm(&[&d]), Code::NoTrash, 1);
    w.registry().register_trash(&r(&w.trash()).identity, None).unwrap();
    let id = w.trash_it(&d);
    assert!(w.trash().join(id).exists());
}

#[test]
fn a_registered_trash_removed_from_the_disk_is_replaced_and_its_old_rows_stay_listed() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.restore(&id).unwrap();
    let old = w.registry().registered_trashes().unwrap()[0].1;
    // A row of the old trash whose entry is gone.
    w.registry()
        .insert_trash(&TrashRow {
            id: "orphanorphanorph".into(),
            trash_dir: old,
            object: r(&d).identity,
            original_path: d.display().to_string(),
            parent: r(w.root()).identity,
            scope: format!("session:{SESSION_A}"),
            state: TrashState::Moved,
            created_at: w.now,
            purge_after: w.now + 10,
            owner_pid: None,
            owner_start: None,
            entry_count: Some(0),
        })
        .unwrap();
    std::fs::remove_dir(w.trash()).unwrap();

    let e = w.kept("second");
    let second = w.trash_it(&e);
    let now_registered = w.registry().registered_trashes().unwrap();
    assert_eq!(now_registered.len(), 1);
    assert_eq!(now_registered[0].1, r(&w.trash()).identity);
    assert!(w.trash().join(&second).exists());
    assert!(w.trash_ls(&["--all"]).contains("orphanorphanorph"));
    assert_eq!(w.rows().len(), 2);
}

// ------------------------------------------------------------- rm in trash mode

#[test]
fn a_folder_made_by_mktemp_under_a_trash_location_is_trashed_listed_and_its_rights_are_gone() {
    let w = world();
    std::fs::write(
        w.dirs.config_file(),
        "schema = 1\n[[location]]\npath = \"%TEMP%\"\nmode = \"created\"\ntrash = \"72h\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
    )
    .unwrap();
    w.accept();
    let m = w.mktemp();
    filled(&m);
    let before = r(&m);
    let out = w.rm(&[&m]).unwrap();
    let id = out.trim().rsplit(" as ").next().unwrap().to_string();
    assert_eq!(out, format!("trashed {} as {}\n", before.final_path, id));
    assert!(!m.exists());

    let entry = w.trash().join(&id);
    assert_eq!(r(&entry).identity, before.identity);
    assert_eq!(std::fs::read_to_string(entry.join("sub/b.txt")).unwrap(), "b");
    let row = w.row(&id);
    assert_eq!(row.state, TrashState::Moved);
    assert_eq!(row.purge_after, w.now + 259_200);
    assert_eq!((row.owner_pid, row.owner_start), (None, None));
    assert_eq!(row.trash_dir, r(&w.trash()).identity);
    assert!(w.registry().trash_entries(&id).unwrap().contains(&before.identity), "the tree is recorded");
    assert!(w.rights().is_empty());
    let listing = w.run(&session_env(), &["ls"]).unwrap();
    assert!(!listing.contains(&m.display().to_string()), "{listing}");

    let text = w.trash_ls(&[]);
    let cols: Vec<&str> = text.trim_end().split('\t').collect();
    assert_eq!(cols[0], "moved");
    assert_eq!(cols[1], id);
    assert_eq!(cols[5], before.final_path.as_str());
    let json: serde_json::Value = serde_json::from_str(&w.trash_ls(&["--json"])).unwrap();
    let e = &json["entries"][0];
    assert_eq!(e["id"], id.as_str());
    assert_eq!(e["state"], "moved");
    assert_eq!(e["stuck"], false);
    assert_eq!(e["original_path"], before.final_path.as_str());
    assert_eq!(e["purge_after"], w.now + 259_200);
    assert!(e["note"].is_null());
}

#[test]
fn a_file_under_a_granted_folder_is_trashed_and_restored_as_a_file() {
    let w = world();
    let d = w.kept("kept");
    let file = d.join("sub/b.txt");
    let file_id = r(&file).identity;
    let id = w.trash_it(&file);
    assert!(!file.exists() && d.join("a.txt").exists());
    assert!(w.trash().join(&id).is_file());
    assert_eq!(w.rights().len(), 1);
    w.restore(&id).unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "b");
    assert_eq!(r(&file).identity, file_id);
}

#[test]
fn rm_a_b_with_b_busy_puts_a_back_out_of_the_trash_and_changes_nothing() {
    use std::os::windows::fs::OpenOptionsExt;
    let w = world();
    let (a, b) = (w.kept("a"), w.kept("b"));
    let a_id = r(&a).identity;
    let before = w.rights();
    let held = std::fs::OpenOptions::new().read(true).share_mode(3).open(b.join("sub/b.txt")).unwrap();
    expect_code(w.rm(&[&a, &b]), Code::Busy, 1);
    drop(held);
    assert_eq!(r(&a).identity, a_id);
    assert!(a.join("sub/deeper/c.txt").exists() && b.join("a.txt").exists());
    assert!(w.rows().is_empty());
    assert_eq!(w.rights(), before);
    assert!(listing(&w.trash()).unwrap().is_empty());
}

#[test]
fn a_trash_mode_and_a_deletion_mode_operand_give_a_trashed_and_a_removed_line() {
    let w = world();
    let kept = w.kept("kept");
    let gone = w.mktemp();
    filled(&gone);
    let (kept_path, gone_path) = (r(&kept).final_path, r(&gone).final_path);
    let out = w.rm(&[&kept, &gone]).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(lines[0].starts_with(&format!("trashed {kept_path} as ")), "{out}");
    assert_eq!(lines[1], format!("removed {gone_path}"));
    assert!(!kept.exists() && !gone.exists());
    let rows = w.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, TrashState::Moved);
    assert!(w.rights().is_empty());
    assert!(detached_names(&w.temp()).is_empty());
}

#[cfg(feature = "test-hooks")]
#[test]
fn an_id_that_already_exists_in_the_trash_puts_every_operand_back_and_refuses() {
    let w = world();
    let first = w.kept("first");
    let id = w.trash_it(&first);
    let (a, b) = (w.kept("a"), w.kept("b"));
    let rights = w.rights();
    let rows = w.rows();

    // The id is taken by a directory of the trash: the rename fails.
    let taken = w.trash().join("cccccccccccccccc");
    std::fs::create_dir_all(&taken).unwrap();
    expect_code(w.rm_with(Some("rm_fixed_id:cccccccccccccccc"), &[&a]), Code::Io, 1);
    assert_eq!((w.rights(), w.rows()), (rights.clone(), rows.clone()));
    assert!(a.join("a.txt").exists());
    std::fs::remove_dir(&taken).unwrap();

    // The id is taken by a row: the second operand cannot be recorded, the first goes back.
    let fresh = "rm_fixed_id:aaaaaaaaaaaaaaaa";
    expect_code(w.rm_with(Some(fresh), &[&a, &b]), Code::Db, 1);
    assert!(a.join("a.txt").exists() && b.join("a.txt").exists());
    assert_eq!((w.rights(), w.rows()), (rights, rows));
    assert_eq!(listing(&w.trash()).unwrap(), vec![id]);
}

// ----------------------------------------------------------------- trash restore

#[test]
fn restore_puts_the_object_back_with_its_identity_and_no_right() {
    let w = world();
    let d = w.kept("kept");
    let before = r(&d);
    let id = w.trash_it(&d);
    let line = w.restore(&id).unwrap();
    assert_eq!(line, format!("restored {} from {}\n", before.final_path, id));
    assert_eq!(r(&d).identity, before.identity);
    assert_eq!(std::fs::read_to_string(d.join("sub/deeper/c.txt")).unwrap(), "c");
    assert!(w.rows().is_empty());
    assert!(!w.trash().join(&id).exists());
    assert!(w.rights().is_empty());
    expect_code(w.rm(&[&d]), Code::NotGranted, 1);
}

#[test]
fn restore_refuses_and_leaves_the_entry_in_the_trash() {
    let w = world();
    let parent = w.dir("pp");
    let d = parent.join("kept");
    std::fs::create_dir_all(&d).unwrap();
    filled(&d);
    w.grant(&d);
    let id = w.trash_it(&d);
    let still_there = |w: &World| {
        assert!(w.trash().join(&id).join("sub/deeper/c.txt").exists());
        assert_eq!(w.row(&id).state, TrashState::Moved);
    };

    expect_code(w.restore("aaaaaaaaaaaaaaaa"), Code::NoEntry, 1);
    expect_code(w.run(&session_env(), &["trash", "restore", &id]), Code::ToolCall, 1);
    expect_code(w.restore_with(&Record::new(false), &id), Code::NotConfirmed, 1);
    still_there(&w);

    std::fs::create_dir_all(&d).unwrap();
    expect_code(w.restore(&id), Code::Occupied, 1);
    still_there(&w);
    std::fs::remove_dir(&d).unwrap();
    let differing_case = parent.join("KEPT");
    std::fs::create_dir_all(&differing_case).unwrap();
    expect_code(w.restore(&id), Code::Occupied, 1);
    still_there(&w);
    std::fs::remove_dir(&differing_case).unwrap();

    std::fs::rename(&parent, w.root().join("pp.aside")).unwrap();
    expect_code(w.restore(&id), Code::Changed, 1);
    still_there(&w);
}

#[test]
fn restore_refuses_a_parent_chain_that_goes_through_a_reparse_point() {
    let w = world();
    let real = w.dir("jp/sub");
    let d = real.join("kept");
    std::fs::create_dir_all(&d).unwrap();
    filled(&d);
    w.grant(&d);
    let id = w.trash_it(&d);
    std::fs::rename(w.root().join("jp"), w.root().join("jp.aside")).unwrap();
    w.dir("elsewhere/sub");
    junction(w.root(), &w.root().join("jp"), &w.root().join("elsewhere"));
    let before = w.dump();
    let confirmer = Record::new(true);
    expect_code(w.restore_with(&confirmer, &id), Code::Reparse, 1);
    assert!(confirmer.shown.borrow().is_empty(), "refused before the operator is asked");
    assert!(w.trash().join(&id).join("a.txt").exists());
    assert!(!w.root().join("elsewhere/sub/kept").exists());
    assert_eq!(w.dump(), before);
    std::fs::remove_dir(w.root().join("jp")).unwrap();
}

#[test]
fn a_reparse_point_wins_over_occupied_when_the_original_path_exists_behind_a_junction() {
    let w = world();
    let d = w.dir("jp/kept");
    filled(&d);
    w.grant(&d);
    let id = w.trash_it(&d);
    std::fs::rename(w.root().join("jp"), w.root().join("jp.aside")).unwrap();
    w.dir("elsewhere/kept");
    junction(w.root(), &w.root().join("jp"), &w.root().join("elsewhere"));
    assert!(d.exists(), "the original path exists behind the junction");
    let before = w.dump();
    expect_code(w.restore(&id), Code::Reparse, 1);
    assert_eq!(w.dump(), before);
    assert!(w.trash().join(&id).join("a.txt").exists());
    std::fs::remove_dir(w.root().join("jp")).unwrap();
}

#[test]
fn a_reparse_point_wins_over_changed_when_the_missing_parent_sits_behind_a_junction() {
    let w = world();
    let d = w.dir("jp/sub/kept");
    filled(&d);
    w.grant(&d);
    let id = w.trash_it(&d);
    std::fs::rename(w.root().join("jp"), w.root().join("jp.aside")).unwrap();
    w.dir("elsewhere");
    junction(w.root(), &w.root().join("jp"), &w.root().join("elsewhere"));
    assert!(!w.root().join("jp/sub").exists(), "the parent is missing behind the junction");
    let before = w.dump();
    expect_code(w.restore(&id), Code::Reparse, 1);
    assert_eq!(w.dump(), before);
    assert!(w.trash().join(&id).join("a.txt").exists());
    std::fs::remove_dir(w.root().join("jp")).unwrap();
}

#[test]
fn a_junction_inside_a_tree_refuses_a_trash_mode_rm_and_leaves_everything_as_it_was() {
    let w = world();
    let d = w.kept("kept");
    let witness = w.dir("witness");
    std::fs::write(witness.join("keep.txt"), "kept").unwrap();
    junction(w.root(), &d.join("sub/link"), &witness);
    expect_code(w.rm(&[&ungranted(&w)]), Code::NotGranted, 1);
    let before = w.dump_without_refusals();
    let f = expect_code(w.rm(&[&d]), Code::Reparse, 1);
    assert!(f.stdout.is_empty());
    assert_eq!(w.dump_without_refusals(), before);
    assert_eq!(std::fs::read_to_string(witness.join("keep.txt")).unwrap(), "kept");
    assert_eq!(std::fs::read_to_string(d.join("sub/b.txt")).unwrap(), "b");
    assert!(d.join("sub/deeper/c.txt").exists() && d.join("a.txt").exists());
    assert!(w.rows().is_empty() && !w.trash().exists());
    std::fs::remove_dir(d.join("sub/link")).unwrap();
}

#[test]
fn a_file_symlink_inside_a_tree_refuses_a_deletion_mode_rm_and_leaves_everything_as_it_was() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let witness = w.dir("witness");
    let target = witness.join("keep.txt");
    std::fs::write(&target, "kept").unwrap();
    let link = m.join("sub/file-link");
    if let Err(e) = std::os::windows::fs::symlink_file(&target, &link) {
        eprintln!("skipped: a file symlink cannot be created here ({e}); developer mode or the symlink privilege is missing");
        return;
    }
    expect_code(w.rm(&[&ungranted(&w)]), Code::NotGranted, 1);
    let before = w.dump_without_refusals();
    let f = expect_code(w.rm(&[&m]), Code::Reparse, 1);
    assert!(f.stdout.is_empty());
    assert_eq!(w.dump_without_refusals(), before);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
    assert_eq!(std::fs::read_to_string(m.join("sub/b.txt")).unwrap(), "b");
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert!(m.join("sub/deeper/c.txt").exists() && detached_names(&w.temp()).is_empty());
}

#[test]
fn restore_refuses_a_destination_under_a_protected_tree() {
    let w = world();
    let d = w.kept("guarded/kept");
    let id = w.trash_it(&d);
    std::fs::write(
        w.dirs.config_file(),
        format!(
            "schema = 1\n[[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"tree\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
            w.root().join("guarded").display()
        ),
    )
    .unwrap();
    w.accept();
    expect_code(w.restore(&id), Code::Protected, 1);
    assert!(w.trash().join(&id).join("a.txt").exists());
    assert_eq!(w.row(&id).state, TrashState::Moved);
}

/// Accepts, then runs `act` once: the disk moves while the operator answers.
struct Midway<'a> {
    inner: Record,
    act: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
}

impl<'a> Midway<'a> {
    fn new(act: impl FnOnce() + 'a) -> Midway<'a> {
        Midway {
            inner: Record::new(true),
            act: RefCell::new(Some(Box::new(act))),
        }
    }
    fn ran(&self) -> bool {
        self.act.borrow().is_none() && self.inner.shown.borrow().len() == 1
    }
}

impl Confirmer for Midway<'_> {
    fn confirm(&self, action: &Action) -> Result<(), MoiraError> {
        let answer = self.inner.confirm(action);
        if let Some(act) = self.act.borrow_mut().take() {
            act();
        }
        answer
    }
}

fn trashed_under_a_parent(w: &World) -> (String, PathBuf, PathBuf) {
    let parent = w.dir("pp/sub");
    let d = parent.join("kept");
    std::fs::create_dir_all(&d).unwrap();
    filled(&d);
    w.grant(&d);
    (w.trash_it(&d), parent, d)
}

fn assert_claim_released(w: &World, id: &str, before: &[String], original: &Path) {
    let row = w.row(id);
    assert_eq!(
        (row.state, row.owner_pid, row.owner_start),
        (TrashState::Moved, None, None),
        "the row is back to its state before the claim"
    );
    assert_eq!(w.dump(), before, "the database is as it was before the call");
    assert_eq!(std::fs::read_to_string(w.trash().join(id).join("sub/deeper/c.txt")).unwrap(), "c");
    assert!(!original.exists(), "nothing was put back");
}

#[test]
fn restore_refuses_when_the_parent_moves_under_a_protected_tree_while_the_operator_confirms() {
    let w = world();
    let (id, parent, d) = trashed_under_a_parent(&w);
    let repo = w.dir("repo");
    let git = w.dir("repo/.git");
    w.dir("repo/.git/sub");
    w.registry()
        .put_scope(&ScopeRow {
            scope: "repo:test".into(),
            main_root: Some((r(&repo).identity, repo.display().to_string())),
            common_dir: Some((r(&git).identity, git.display().to_string())),
            last_seen_at: 1,
        })
        .unwrap();
    let before = w.dump();

    let outer = w.root().join("pp");
    let confirmer = Midway::new(|| {
        std::fs::rename(&outer, w.root().join("pp.aside")).unwrap();
        std::fs::rename(&git, &outer).unwrap();
    });
    expect_code(w.restore_with(&confirmer, &id), Code::Protected, 1);
    assert!(confirmer.ran(), "the disk changed after the confirmation was shown");
    assert!(parent.exists(), "the original path now leads into the protected tree");
    assert_claim_released(&w, &id, &before, &d);
    assert_eq!(listing(&parent).unwrap(), Vec::<String>::new(), "nothing was placed under the protected tree");
}

#[test]
fn restore_refuses_when_an_ancestor_of_the_parent_becomes_a_junction_while_the_operator_confirms() {
    let w = world();
    let (id, parent, d) = trashed_under_a_parent(&w);
    let elsewhere = w.dir("elsewhere/sub");
    let before = w.dump();

    let outer = w.root().join("pp");
    let confirmer = Midway::new(|| {
        std::fs::rename(&outer, w.root().join("pp.aside")).unwrap();
        junction(w.root(), &outer, &w.root().join("elsewhere"));
    });
    expect_code(w.restore_with(&confirmer, &id), Code::Reparse, 1);
    assert!(confirmer.ran(), "the disk changed after the confirmation was shown");
    assert_claim_released(&w, &id, &before, &d);
    assert_eq!(listing(&elsewhere).unwrap(), Vec::<String>::new(), "nothing went through the junction");
    assert_eq!(listing(&w.root().join("pp.aside/sub")).unwrap(), Vec::<String>::new());
    assert!(parent.exists());
    std::fs::remove_dir(&outer).unwrap();
}

#[test]
fn restore_refuses_when_the_parent_is_replaced_by_another_folder_while_the_operator_confirms() {
    let w = world();
    let (id, parent, d) = trashed_under_a_parent(&w);
    let before = w.dump();

    let outer = w.root().join("pp");
    let confirmer = Midway::new(|| {
        std::fs::rename(&outer, w.root().join("pp.aside")).unwrap();
        std::fs::create_dir_all(outer.join("sub")).unwrap();
    });
    let f = expect_code(w.restore_with(&confirmer, &id), Code::Changed, 1);
    assert!(f.stderr.contains("replaced"), "{}", f.stderr);
    assert!(confirmer.ran(), "the disk changed after the confirmation was shown");
    assert_claim_released(&w, &id, &before, &d);
    assert_eq!(listing(&parent).unwrap(), Vec::<String>::new(), "the new folder received nothing");
    assert_eq!(listing(&w.root().join("pp.aside/sub")).unwrap(), Vec::<String>::new());
}

#[test]
fn restore_refuses_when_the_parent_moves_into_the_trash_while_the_operator_confirms() {
    let w = world();
    let (id, parent, d) = trashed_under_a_parent(&w);
    let before = w.dump();

    let moved = w.trash().join("moved-parent");
    let confirmer = Midway::new(|| std::fs::rename(w.root().join("pp"), &moved).unwrap());
    expect_code(w.restore_with(&confirmer, &id), Code::Changed, 1);
    assert!(confirmer.ran(), "the disk changed after the confirmation was shown");
    assert!(!parent.exists());
    assert_claim_released(&w, &id, &before, &d);
    assert_eq!(listing(&moved.join("sub")).unwrap(), Vec::<String>::new(), "nothing was put into the moved folder");
}

#[test]
fn restore_refuses_an_entry_that_became_a_junction_before_asking_the_operator() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    let witness = w.dir("witness");
    std::fs::write(witness.join("keep.txt"), "kept").unwrap();
    let entry = w.trash().join(&id);
    std::fs::rename(&entry, w.root().join("entry.aside")).unwrap();
    junction(w.root(), &entry, &witness);
    let before = w.dump();

    let confirmer = Record::new(true);
    expect_code(w.restore_with(&confirmer, &id), Code::Reparse, 1);
    assert!(confirmer.shown.borrow().is_empty(), "refused before the operator is asked");
    assert_eq!(w.dump(), before);
    assert_eq!(listing(&witness).unwrap(), vec!["keep.txt".to_string()]);
    assert_eq!(std::fs::read_to_string(witness.join("keep.txt")).unwrap(), "kept");
    assert!(std::fs::symlink_metadata(&entry).is_ok(), "the entry is still in the trash");
    assert!(w.root().join("entry.aside/sub/deeper/c.txt").exists());
    assert!(!d.exists());
    std::fs::remove_dir(&entry).unwrap();
}

#[test]
fn restore_refuses_an_entry_that_is_a_protected_object_before_asking_the_operator() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    let entry = w.trash().join(&id);
    w.registry()
        .put_scope(&ScopeRow {
            scope: "repo:test".into(),
            main_root: Some((r(&entry).identity, entry.display().to_string())),
            common_dir: None,
            last_seen_at: 1,
        })
        .unwrap();
    let before = w.dump();

    let confirmer = Record::new(true);
    let f = expect_code(w.restore_with(&confirmer, &id), Code::Protected, 1);
    assert!(f.stderr.contains("MainRepoRoot"), "{}", f.stderr);
    assert!(confirmer.shown.borrow().is_empty(), "refused before the operator is asked");
    assert_eq!(w.dump(), before);
    assert_eq!(std::fs::read_to_string(entry.join("sub/deeper/c.txt")).unwrap(), "c");
    assert_eq!(w.row(&id).state, TrashState::Moved);
    assert!(!d.exists());
}

// --------------------------------------------------------------------- recovery

fn move_into_trash(w: &World, dir: &Path, id: &str) -> PathBuf {
    let to = w.trash().join(id);
    std::fs::rename(dir, &to).unwrap();
    to
}

fn fixture_row(w: &World, dir: &Path, trash_dir: Identity, id: &str, state: TrashState, owner: (i64, i64)) {
    let now = r(dir);
    let parent = r(dir.parent().unwrap());
    w.registry()
        .insert_trash(&TrashRow {
            id: id.into(),
            trash_dir,
            object: now.identity,
            original_path: now.final_path.as_str().to_string(),
            parent: parent.identity,
            scope: format!("session:{SESSION_A}"),
            state,
            created_at: w.now,
            purge_after: w.now + 100,
            owner_pid: Some(owner.0),
            owner_start: Some(owner.1),
            entry_count: Some(0),
        })
        .unwrap();
}

#[test]
fn intent_and_staged_rows_of_a_dead_owner_are_put_back_by_the_next_rm() {
    let w = world();
    let trash = w.fixture_trash();
    let (a, b) = (w.kept("a"), w.kept("b"));
    let (a_id, b_id) = (r(&a).identity, r(&b).identity);
    fixture_row(&w, &a, trash, "aaaaaaaaaaaaaaaa", TrashState::Intent, (DEAD_PID, 1));
    move_into_trash(&w, &a, "aaaaaaaaaaaaaaaa");
    fixture_row(&w, &b, r(&b).identity, "bbbbbbbbbbbbbbbb", TrashState::Staged, (DEAD_PID, 1));
    std::fs::rename(&b, w.root().join(".moira-del-bbbbbbbbbbbbbbbb")).unwrap();
    let rights = w.rights();

    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert_eq!(r(&a).identity, a_id);
    assert_eq!(r(&b).identity, b_id);
    assert_eq!(std::fs::read_to_string(a.join("sub/b.txt")).unwrap(), "b");
    assert!(w.rows().is_empty());
    assert!(listing(&w.trash()).unwrap().is_empty());
    assert!(detached_names(w.root()).is_empty());
    assert_eq!(w.rights(), rights);
}

#[test]
fn an_intent_row_whose_owner_is_running_is_left_alone() {
    let w = world();
    let trash = w.fixture_trash();
    let a = w.kept("a");
    let me = (i64::from(std::process::id()), moira::detach::own_start().unwrap());
    fixture_row(&w, &a, trash, "aaaaaaaaaaaaaaaa", TrashState::Intent, me);
    move_into_trash(&w, &a, "aaaaaaaaaaaaaaaa");
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(w.trash().join("aaaaaaaaaaaaaaaa/a.txt").exists());
    assert!(!a.exists());
    assert_eq!(w.row("aaaaaaaaaaaaaaaa").state, TrashState::Intent);
    assert_eq!(w.note_of("aaaaaaaaaaaaaaaa"), None);
}

#[test]
fn an_intent_row_with_no_entry_and_the_object_still_in_place_is_just_dropped() {
    let w = world();
    let trash = w.fixture_trash();
    let a = w.kept("a");
    fixture_row(&w, &a, trash, "aaaaaaaaaaaaaaaa", TrashState::Intent, (DEAD_PID, 1));
    let id = r(&a).identity;
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    assert!(w.rows().is_empty());
    assert_eq!(r(&a).identity, id);
    assert!(w.rights().iter().any(|x| x.identity == id));
}

/// A trashed folder whose row looks like an `rm` killed before its commit.
fn orphaned(w: &World, rel: &str) -> (PathBuf, String) {
    let d = w.kept(rel);
    let id = w.trash_it(&d);
    w.orphan(&id, "intent");
    (d, id)
}

#[test]
fn a_dead_owner_row_whose_original_path_is_reoccupied_becomes_stuck_until_the_operator_restores_it() {
    let w = world();
    let (d, id) = orphaned(&w, "kept");
    let before = r(&w.trash().join(&id)).identity;
    std::fs::create_dir_all(&d).unwrap();
    let nope = ungranted(&w);

    let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    let warnings = warning_lines(&f);
    assert_eq!(warnings.len(), 1, "{}", f.stderr);
    assert!(warnings[0].contains(&id) && warnings[0].contains("moira trash ls") && warnings[0].contains("moira trash restore"));
    assert_eq!(w.row(&id).state, TrashState::Intent);
    assert!(w.note_of(&id).unwrap().contains("occupied"));
    assert!(w.trash().join(&id).join("a.txt").exists());

    let text = w.trash_ls(&[]);
    assert!(text.starts_with("stuck\t"), "{text}");
    assert!(text.contains("occupied"), "{text}");
    let json: serde_json::Value = serde_json::from_str(&w.trash_ls(&["--json"])).unwrap();
    assert_eq!(json["entries"][0]["stuck"], true);
    assert_eq!(json["entries"][0]["state"], "intent");

    let again = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert_eq!(warning_lines(&again).len(), 1, "one line per call: {}", again.stderr);

    expect_code(w.restore(&id), Code::Occupied, 1);
    std::fs::remove_dir(&d).unwrap();
    expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert!(w.trash().join(&id).join("a.txt").exists(), "freeing the path does not make recovery move it");
    assert!(w.note_of(&id).is_some());

    w.restore(&id).unwrap();
    assert_eq!(r(&d).identity, before);
    assert!(w.rows().is_empty());
}

#[test]
fn a_replaced_parent_makes_the_row_stuck_and_restore_goes_into_the_new_folder_after_a_warning_action() {
    let w = world();
    let parent = w.dir("pp");
    let d = parent.join("kept");
    std::fs::create_dir_all(&d).unwrap();
    filled(&d);
    w.grant(&d);
    let id = w.trash_it(&d);
    w.orphan(&id, "intent");
    std::fs::rename(&parent, w.root().join("pp.old")).unwrap();
    std::fs::create_dir_all(&parent).unwrap();
    let nope = ungranted(&w);

    let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert_eq!(warning_lines(&f).len(), 1);
    assert!(w.note_of(&id).unwrap().contains("parent"));
    assert!(w.trash().join(&id).exists());

    let refusing = Record::new(false);
    expect_code(w.restore_with(&refusing, &id), Code::NotConfirmed, 1);
    assert!(refusing.last_effect().contains("parent folder") && refusing.last_effect().contains("another identity than recorded"));
    assert!(!d.exists());

    let accepting = Record::new(true);
    w.restore_with(&accepting, &id).unwrap();
    assert!(accepting.last_effect().contains("no right is restored"));
    assert_eq!(std::fs::read_to_string(d.join("sub/b.txt")).unwrap(), "b");
    assert!(w.rows().is_empty());
}

#[test]
fn an_entry_holding_another_identity_is_never_moved_by_recovery_and_restore_says_so() {
    let w = world();
    let (d, id) = orphaned(&w, "kept");
    let found = r(&w.trash().join(&id)).identity;
    let other = r(&w.dir("somewhere-else")).identity;
    w.db()
        .execute("UPDATE trash SET object_identity = ?2 WHERE id = ?1", rusqlite::params![id, other.to_bytes().as_slice()])
        .unwrap();
    let nope = ungranted(&w);
    let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert_eq!(warning_lines(&f).len(), 1);
    assert!(w.note_of(&id).unwrap().contains("another object"));
    assert!(w.trash().join(&id).exists() && !d.exists());

    let confirm = Record::new(true);
    w.restore_with(&confirm, &id).unwrap();
    let effect = confirm.last_effect();
    assert!(effect.contains("object found in the entry") && effect.contains("another identity than recorded"), "{effect}");
    assert_eq!(r(&d).identity, found);
    assert!(w.rows().is_empty());
}

#[test]
fn a_trash_that_cannot_be_found_leaves_the_row_untouched_and_not_stuck() {
    let w = world();
    let (_, id) = orphaned(&w, "kept");
    let bogus = Identity::new(r(w.root()).identity.volume_serial(), [9; 16]);
    w.db()
        .execute("UPDATE trash SET trash_dir_identity = ?2 WHERE id = ?1", rusqlite::params![id, bogus.to_bytes().as_slice()])
        .unwrap();
    let nope = ungranted(&w);
    let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert!(f.stderr.contains("cannot be found by its identity"), "{}", f.stderr);
    assert_eq!(w.note_of(&id), None);
    assert_eq!(w.row(&id).state, TrashState::Intent);
    assert!(w.trash().join(&id).exists());
}

#[test]
fn a_rename_back_that_is_refused_as_busy_leaves_the_row_untouched_and_not_stuck() {
    use std::os::windows::fs::OpenOptionsExt;
    let w = world();
    let (d, id) = orphaned(&w, "kept");
    let held = std::fs::OpenOptions::new().read(true).share_mode(3).open(w.trash().join(&id).join("a.txt")).unwrap();
    let nope = ungranted(&w);
    let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert!(f.stderr.contains("MOIRA-E-BUSY"), "{}", f.stderr);
    assert_eq!(w.note_of(&id), None);
    assert!(w.trash().join(&id).exists() && !d.exists());
    drop(held);
    w.rm(&[&nope]).unwrap_err();
    assert!(d.join("a.txt").exists(), "retried on the next call");
    assert!(w.rows().is_empty());
}

#[test]
fn recovery_leaves_an_entry_in_the_trash_and_marks_it_stuck_when_its_original_parent_is_reached_through_a_junction() {
    let w = world();
    let d = w.dir("jp/sub/kept");
    filled(&d);
    w.grant(&d);
    let id = w.trash_it(&d);
    w.orphan(&id, "intent");
    std::fs::rename(w.root().join("jp"), w.root().join("jp.aside")).unwrap();
    let behind = w.dir("elsewhere/sub");
    junction(w.root(), &w.root().join("jp"), &w.root().join("elsewhere"));
    let nope = ungranted(&w);

    let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    let warnings = warning_lines(&f);
    assert_eq!(warnings.len(), 1, "{}", f.stderr);
    assert!(warnings[0].contains(&id), "{}", warnings[0]);
    let note = w.note_of(&id).expect("the reason is noted on the row");
    assert!(note.contains("plain path"), "{note}");
    assert_eq!(w.row(&id).state, TrashState::Intent);
    assert!(w.trash().join(&id).join("sub/deeper/c.txt").exists(), "the entry is still in the trash");
    assert_eq!(listing(&behind).unwrap(), Vec::<String>::new(), "nothing moved through the junction");
    assert_eq!(listing(&w.root().join("jp.aside/sub")).unwrap(), Vec::<String>::new());
    assert!(!d.exists());

    let again = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
    assert_eq!(warning_lines(&again).len(), 1, "one line per call: {}", again.stderr);
    assert!(w.trash().join(&id).exists());
    std::fs::remove_dir(w.root().join("jp")).unwrap();
}

#[test]
fn a_deleting_row_recovery_cannot_finish_warns_each_call_and_restore_refuses_it_as_busy() {
    let w = world();
    let lost = w.dir("temp/lost");
    filled(&lost);
    let now = r(&lost);
    let id = "dddddddddddddddd";
    w.registry()
        .insert_trash(&TrashRow {
            id: id.into(),
            trash_dir: now.identity,
            object: now.identity,
            original_path: now.final_path.as_str().to_string(),
            parent: r(&w.temp()).identity,
            scope: format!("session:{SESSION_A}"),
            state: TrashState::Deleting,
            created_at: w.now,
            purge_after: w.now,
            owner_pid: Some(DEAD_PID),
            owner_start: Some(1),
            entry_count: Some(0),
        })
        .unwrap();
    std::fs::rename(&lost, w.temp().join(format!(".moira-del-{id}"))).unwrap();
    let nope = ungranted(&w);
    for _ in 0..2 {
        let f = expect_code(w.rm(&[&nope]), Code::NotGranted, 1);
        assert!(warning_lines(&f).iter().any(|l| l.contains(id) && l.contains("left as it is")), "{}", f.stderr);
    }
    assert_eq!(w.note_of(id), None);
    let confirmer = Record::new(true);
    expect_code(w.restore_with(&confirmer, id), Code::Busy, 1);
    assert!(confirmer.shown.borrow().is_empty());
    assert_eq!(w.row(id).state, TrashState::Deleting);
    assert!(w.temp().join(format!(".moira-del-{id}")).join("sub/deeper/c.txt").exists(), "the detached folder is still on disk");
}

#[test]
fn a_detached_folder_keeps_its_own_identity_as_trash_and_stays_protected() {
    let w = world();
    let lost = w.kept("lost");
    let now = r(&lost);
    fixture_row(&w, &lost, now.identity, "aaaaaaaaaaaaaaaa", TrashState::Staged, (i64::from(std::process::id()), moira::detach::own_start().unwrap()));
    let detached = w.root().join(".moira-del-aaaaaaaaaaaaaaaa");
    std::fs::rename(&lost, &detached).unwrap();
    let row = w.row("aaaaaaaaaaaaaaaa");
    assert_eq!(row.trash_dir, row.object);
    w.grant(&detached);
    w.grant(w.root());
    expect_code(w.rm(&[&detached]), Code::Protected, 1);
    expect_code(w.rm(&[w.root()]), Code::Protected, 1);
    let args = ["grant", detached.to_str().unwrap(), "--session", SESSION_A];
    expect_code(w.run(&plain_env(), &args), Code::Protected, 1);
    assert!(detached.join("a.txt").exists());
}

// ------------------------------------------------------ read only and migrations

#[test]
fn trash_ls_from_a_tool_call_changes_nothing_in_the_database() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.orphan(&id, "intent");
    let before = w.dump();
    let text = w.run(&session_env(), &["trash", "ls", "--all"]).unwrap();
    assert!(text.contains(&id), "{text}");
    assert!(w.run(&session_env(), &["trash", "ls", "--json"]).is_ok());
    assert_eq!(w.dump(), before);
    assert!(w.trash().join(&id).exists(), "no recovery ran");
}

#[test]
fn trash_ls_shows_only_the_scope_of_the_caller_and_masks_other_sessions_with_all() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.db()
        .execute("UPDATE trash SET scope = 'session:22222222-2222-4222-8222-222222222222' WHERE id = ?1", rusqlite::params![id])
        .unwrap();
    assert_eq!(w.trash_ls(&[]), "");
    let all = w.trash_ls(&["--all"]);
    assert!(all.contains(&id) && !all.contains("22222222-2222-4222-8222-222222222222"), "{all}");
}

#[test]
fn listings_state_that_test_hooks_are_compiled_in_only_in_a_build_with_the_feature() {
    let w = world();
    let hooked = cfg!(feature = "test-hooks");
    for args in [&["ls"][..], &["trash", "ls"]] {
        let text = w.run(&session_env(), args).unwrap();
        assert_eq!(text.starts_with("moira: test hooks are compiled into this binary\n"), hooked, "{text}");
        let mut json_args = args.to_vec();
        json_args.push("--json");
        let json: serde_json::Value = serde_json::from_str(&w.run(&session_env(), &json_args).unwrap()).unwrap();
        assert_eq!(json.get("test_hooks").is_some_and(|v| *v == true), hooked, "{json}");
        assert!(json.get("scope").is_some() && json.get("now").is_some(), "{json}");
    }
}

#[test]
fn trash_arguments_are_checked() {
    let w = world();
    for bad in [
        &["trash"][..],
        &["trash", "restore"],
        &["trash", "restore", "short"],
        &["trash", "restore", "AAAAAAAAAAAAAAAA"],
        &["trash", "restore", "aaaaaaaaaaaaaaa1"],
        &["trash", "ls", "--nope"],
        &["trash", "purge"],
    ] {
        let f = w.run(&plain_env(), bad).unwrap_err();
        assert_eq!(f.code, 2, "{bad:?}: {}", f.stderr);
    }
}

// ----------------------------------------------------------------- the binary

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;
    use moira::registry::Revocation;
    use std::process::Stdio;

    struct Bin {
        sb: Sandbox,
        home: PathBuf,
        work: PathBuf,
        trash: PathBuf,
        _real: RealTrash,
    }

    fn base(b: &Bin, extra: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("MOIRA_TEST", "1").env("MOIRA_HOME", &b.home).env("MOIRA_TRASH_ROOT", &b.trash);
        for (k, v) in extra {
            c.env(k, v);
        }
        c.current_dir(&b.sb.root);
        c
    }

    fn bin_world(second_location: bool) -> Bin {
        let sb = sandbox();
        let work = sb.root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let home = sb.root.join("home");
        let trash = sb.root.join("trash-root");
        let real = RealTrash::watch(&sb.root);
        let b = Bin {
            sb,
            home,
            work,
            trash,
            _real: real,
        };
        // The first call creates the data folder; the configuration follows.
        b.mktemp();
        let mut config = format!(
            "schema = 1\n[[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"72h\"\n",
            b.work.display()
        );
        if second_location {
            std::fs::create_dir_all(b.sb.root.join("plain")).unwrap();
            config.push_str(&format!("[[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n", b.sb.root.join("plain").display()));
        }
        config.push_str("[default]\nmode = \"created\"\ntrash = \"72h\"\n");
        let dirs = Dirs {
            config_dir: b.home.clone(),
            db_dir: b.home.clone(),
        };
        std::fs::write(dirs.config_file(), config).unwrap();
        let accepted = operator(&b, &[]).args(["config", "accept"]).output().unwrap();
        assert_eq!(accepted.status.code(), Some(0), "{}", String::from_utf8_lossy(&accepted.stderr));
        b
    }

    fn session(b: &Bin, extra: &[(&str, &str)]) -> Command {
        let mut c = base(b, extra);
        c.env("CLAUDE_CODE_SESSION_ID", SESSION_A);
        c
    }

    fn operator(b: &Bin, extra: &[(&str, &str)]) -> Command {
        let explorer = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        let answer = b.sb.root.join("answer.txt");
        std::fs::write(&answer, "{code}\n").unwrap();
        let mut c = base(b, extra);
        c.env("MOIRA_FAKE_CHAIN", explorer).env("MOIRA_FAKE_CONFIRM", answer);
        c
    }

    impl Bin {
        fn mktemp_in(&self, dir: &Path) -> PathBuf {
            let out = session(self, &[]).args(["mktemp", "--in"]).arg(dir).output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
            PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
        }
        fn mktemp(&self) -> PathBuf {
            self.mktemp_in(&self.work)
        }
        fn rm(&self, fault: &[(&str, &str)], targets: &[&Path]) -> std::process::Output {
            session(self, fault).arg("rm").args(targets).output().unwrap()
        }
        fn registry(&self) -> Registry {
            Registry::open(&self.home).unwrap()
        }
        fn rows(&self) -> Vec<TrashRow> {
            self.registry().trash_rows().unwrap()
        }
    }

    #[test]
    fn an_rm_killed_after_the_move_into_the_trash_is_put_back_by_the_next_rm() {
        let b = bin_world(false);
        let (lost, other) = (b.mktemp(), b.mktemp());
        filled(&lost);
        let lost_id = r(&lost).identity;
        let rights = b.registry().rights().unwrap();

        let out = b.rm(&[("MOIRA_FAULT", "rm_after_trash_move")], &[&lost]);
        assert_eq!(out.status.code(), Some(73), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!lost.exists());
        let rows = b.rows();
        assert_eq!((rows.len(), rows[0].state), (1, TrashState::Intent));
        assert!(rows[0].owner_pid.is_some());
        assert!(b.trash.join(&rows[0].id).exists());
        assert_eq!(b.registry().rights().unwrap(), rights, "nothing was committed");

        let next = b.rm(&[], &[&other]);
        assert_eq!(next.status.code(), Some(0), "{}", String::from_utf8_lossy(&next.stderr));
        assert_eq!(r(&lost).identity, lost_id);
        assert_eq!(std::fs::read_to_string(lost.join("sub/b.txt")).unwrap(), "b");
        let after = b.registry().rights().unwrap();
        assert!(after.iter().any(|x| x.identity == lost_id), "its right is as it was before the call");
        assert_eq!(b.rows().len(), 1, "only the entry of the second rm");
        assert_eq!(b.rows()[0].state, TrashState::Moved);
    }

    #[test]
    fn a_restore_killed_after_its_claim_is_finished_by_the_next_rm() {
        let b = bin_world(false);
        let (lost, other) = (b.mktemp(), b.mktemp());
        filled(&lost);
        let lost_id = r(&lost).identity;
        assert_eq!(b.rm(&[], &[&lost]).status.code(), Some(0));
        let id = b.rows()[0].id.clone();

        let out = operator(&b, &[("MOIRA_FAULT", "restore_after_claim")]).args(["trash", "restore", &id]).output().unwrap();
        assert_eq!(out.status.code(), Some(74), "{}", String::from_utf8_lossy(&out.stderr));
        let row = &b.rows()[0];
        assert_eq!(row.state, TrashState::Staged);
        assert!(row.owner_pid.is_some() && !lost.exists());

        let next = b.rm(&[], &[&other]);
        assert_eq!(next.status.code(), Some(0), "{}", String::from_utf8_lossy(&next.stderr));
        assert_eq!(r(&lost).identity, lost_id);
        assert!(b.rows().iter().all(|t| t.id != id));
    }

    #[test]
    fn a_restore_killed_after_its_claim_becomes_stuck_when_the_path_was_taken_meanwhile() {
        let b = bin_world(false);
        let (lost, other) = (b.mktemp(), b.mktemp());
        filled(&lost);
        assert_eq!(b.rm(&[], &[&lost]).status.code(), Some(0));
        let id = b.rows()[0].id.clone();
        let out = operator(&b, &[("MOIRA_FAULT", "restore_after_claim")]).args(["trash", "restore", &id]).output().unwrap();
        assert_eq!(out.status.code(), Some(74), "{}", String::from_utf8_lossy(&out.stderr));
        std::fs::create_dir_all(&lost).unwrap();

        let next = b.rm(&[], &[&other]);
        let err = String::from_utf8_lossy(&next.stderr);
        assert_eq!(next.status.code(), Some(0), "{err}");
        assert_eq!(err.lines().filter(|l| l.starts_with("moira: warning:")).count(), 1, "{err}");
        assert!(err.contains(&id), "{err}");
        let row = b.rows().into_iter().find(|t| t.id == id).unwrap();
        assert_eq!(row.state, TrashState::Staged);
        assert!(b.registry().trash_notes().unwrap().contains_key(&id));
        assert!(b.trash.join(&id).exists());
    }

    #[test]
    fn a_revocation_written_before_the_commit_puts_a_trash_mode_and_a_deletion_mode_operand_back() {
        let b = bin_world(true);
        let plain = b.sb.root.join("plain");
        let (a, c) = (b.mktemp(), b.mktemp_in(&plain));
        filled(&a);
        filled(&c);
        let inside = r(&a.join("sub")).identity;
        let (a_id, c_id) = (r(&a).identity, r(&c).identity);
        let before = b.registry().rights().unwrap();
        let flag = b.sb.root.join("go");
        let fault = format!("rm_wait_before_deleting:{}", flag.display());
        let child = session(&b, &[("MOIRA_FAULT", fault.as_str())])
            .arg("rm")
            .arg(&a)
            .arg(&c)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..400 {
            if b.rows().len() == 2 && !a.exists() && !c.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(b.rows().len(), 2, "both operands are staged");
        assert!(!a.exists() && !c.exists());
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
        assert_eq!((r(&a).identity, r(&c).identity), (a_id, c_id));
        assert!(b.rows().is_empty());
        assert_eq!(b.registry().rights().unwrap(), before);
        assert!(listing(&b.trash).unwrap().is_empty());
        assert!(detached_names(&plain).is_empty());
    }

    #[test]
    fn a_stranded_deletion_mode_folder_keeps_its_own_identity_as_trash() {
        let b = bin_world(true);
        let plain = b.sb.root.join("plain");
        let lost = b.mktemp_in(&plain);
        filled(&lost);
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_detach")], &[&lost]);
        assert_eq!(out.status.code(), Some(70), "{}", String::from_utf8_lossy(&out.stderr));
        let rows = b.rows();
        assert_eq!((rows.len(), rows[0].state), (1, TrashState::Staged));
        assert_eq!(rows[0].trash_dir, rows[0].object);
        assert_eq!(detached_names(&plain).len(), 1);
    }
}
