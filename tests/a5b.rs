//! Purge, `trash adopt` and deletion mode detaching into an existing trash.
//! Most tests drive `cli::run` in process with a trash root under the test
//! folder; the ones that need a process to die, wait or be measured launch the
//! binary built with the `test-hooks` feature. Every folder, link and move
//! lives under a temporary folder owned by the test, and no test may reach a
//! volume-root trash.

use std::cell::RefCell;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use moira::caller::{Env, HostPaths, ProcInfo};
use moira::cli::{self, Context, Failure};
use moira::confirm::{Action, Confirmer};
use moira::error::{Code, MoiraError};
use moira::folders::FolderSource;
use moira::identity::{self, Identity};
use moira::path;
use moira::paths::Dirs;
use moira::protect::ProtectSet;
use moira::purge::{Carry, Ran};
use moira::registry::{Origin, Registry, Right, TrashRow, TrashState};

const SESSION_A: &str = "11111111-1111-4111-8111-111111111111";
const DEAD_PID: i64 = 4_000_000_000;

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

/// A tool call: Claude Code is among the parents.
fn tool_chain() -> Option<Vec<ProcInfo>> {
    Some(vec![ProcInfo {
        pid: 500,
        parent: 501,
        exe: "claude.exe".into(),
        image: Some(r"C:\tools\claude.exe".into()),
    }])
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
        self.trash_root.clone().unwrap_or_else(|| self.sb.root.join("trash-root"))
    }
    fn context<'a>(
        &'a self,
        confirmer: &'a dyn Confirmer,
        now: i64,
        fault: Option<&str>,
        env: &Env,
        ancestors: &'a dyn Fn() -> Option<Vec<ProcInfo>>,
    ) -> Context<'a> {
        Context {
            env: env.clone(),
            cwd: self.root().to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now,
            ancestors,
            hosts: &fake_hosts,
            confirmer,
            fault: fault.map(str::to_string),
            trash_root: self.trash_root.clone(),
        }
    }
    fn call(&self, confirmer: &dyn Confirmer, now: i64, fault: Option<&str>, env: &Env, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        cli::run(&args, &self.context(confirmer, now, fault, env, &operator_chain))
    }
    /// The same call, made from under a Claude Code process.
    fn call_as_tool(&self, now: i64, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let confirmer = Record::new(true);
        cli::run(&args, &self.context(&confirmer, now, None, &session_env(), &tool_chain))
    }
    /// What the binary runs after an `rm`, at `now`.
    fn incremental(&self, now: i64) {
        let confirmer = Record::new(true);
        let ctx = self.context(&confirmer, now, None, &session_env(), &operator_chain);
        moira::purge::incremental_after(&ctx, None, Some(Duration::ZERO));
    }
    /// The same, when the process has already run past its budget.
    fn incremental_past_the_budget(&self) {
        let confirmer = Record::new(true);
        let ctx = self.context(&confirmer, self.now, None, &session_env(), &operator_chain);
        moira::purge::incremental_after(&ctx, None, Some(Duration::from_secs(10)));
    }
    /// The incremental purge at `age`, from the database `dirs` names (not the
    /// world's own, so that a restart would find nothing) and what `carry` holds.
    fn incremental_carrying(&self, carry: Option<Carry>, age: Option<Duration>) -> Ran {
        let confirmer = Record::new(true);
        let mut ctx = self.context(&confirmer, self.now, None, &session_env(), &operator_chain);
        ctx.dirs = Some(Dirs {
            config_dir: self.root().join("nowhere-cfg"),
            db_dir: self.root().join("nowhere-db"),
        });
        moira::purge::incremental_after(&ctx, carry, age)
    }
    /// An `rm` as the binary runs it, with what it leaves for the purge.
    fn rm_carrying(&self, fault: Option<&str>, operands: &[&Path]) -> (Result<String, Failure>, Carry) {
        let mut args = vec!["rm".to_string()];
        args.extend(operands.iter().map(|p| p.display().to_string()));
        let confirmer = Record::new(true);
        let (result, carry) = cli::run_carrying(&args, &self.context(&confirmer, self.now, fault, &session_env(), &operator_chain));
        (result, carry.expect("an rm that got past the start hands its set over"))
    }
    /// What an `rm` that built its protected set now would hand to the purge.
    fn carry(&self, rebuild: bool) -> Carry {
        let started = moira::startup::start(&self.fake, &self.dirs, self.now).unwrap();
        let protect = ProtectSet::build(&started.config, &started.registry, &self.dirs).unwrap();
        Carry { started, dirs: self.dirs.clone(), protect, rebuild }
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
    #[cfg(feature = "test-hooks")]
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
    fn dump(&self) -> Vec<String> {
        let conn = rusqlite::Connection::open_with_flags(
            self.dirs.db_dir.join("moira.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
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

// ------------------------------------------------------------------- fixtures

impl World {
    fn make_due(&self, id: &str) {
        self.db().execute("UPDATE trash SET purge_after = 1 WHERE id = ?1", rusqlite::params![id]).unwrap();
    }
    fn entry(&self, id: &str) -> PathBuf {
        self.trash().join(id)
    }
    fn purge(&self) -> Result<String, Failure> {
        self.run(&session_env(), &["purge"])
    }
    fn trash_dump(&self) -> Vec<String> {
        self.dump().into_iter().filter(|l| l.starts_with("trash")).collect()
    }
    fn set_row(&self, id: &str, state: &str, owner: (i64, i64), note: Option<&str>) {
        self.db()
            .execute(
                "UPDATE trash SET state = ?2, owner_pid = ?3, owner_start = ?4, note = ?5, purge_after = 1 WHERE id = ?1",
                rusqlite::params![id, state, owner.0, owner.1, note],
            )
            .unwrap();
    }
    fn drive(&self) -> String {
        format!("{}:", self.root().to_str().unwrap().chars().next().unwrap().to_ascii_uppercase())
    }
    fn adopt(&self, confirmer: &dyn Confirmer) -> Result<String, Failure> {
        self.call(confirmer, self.now, None, &plain_env(), &["trash", "adopt", &self.drive()])
    }
    /// Moves the recorded clock maximum ahead of `self.now`.
    fn push_clock(&self, ahead: i64) {
        let nope = ungranted(self);
        expect_code(self.call(&Record::new(true), self.now + ahead, None, &session_env(), &["rm", nope.to_str().unwrap()]), Code::NotGranted, 1);
    }
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

// ------------------------------------------------------------ what a purge deletes

#[test]
fn a_foreign_object_in_a_due_entry_stops_it_and_every_object_stays() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.make_due(&id);
    let entry = w.entry(&id);
    std::fs::write(entry.join("sub").join("foreign.txt"), "f").unwrap();
    std::fs::create_dir_all(entry.join("foreign-dir")).unwrap();
    std::fs::write(entry.join("foreign-dir").join("inner.txt"), "i").unwrap();

    let f = expect_code(w.purge(), Code::Partial, 3);
    assert!(f.stdout.is_empty(), "{}", f.stdout);
    for p in ["a.txt", "sub/b.txt", "sub/deeper/c.txt", "sub/foreign.txt", "foreign-dir/inner.txt"] {
        assert!(entry.join(p).exists(), "{p} is still there");
    }
    let row = w.row(&id);
    assert_eq!((row.state, row.owner_pid, row.owner_start), (TrashState::Moved, None, None));
    let note = w.note_of(&id).unwrap();
    assert!(note.contains("foreign"), "{note}");
    assert!(w.trash_ls(&[]).contains(&note));
    assert!(f.stderr.contains(&id), "{}", f.stderr);

    // The entry is intact, so the operator can still put it back.
    w.restore(&id).unwrap();
    assert!(d.join("sub").join("foreign.txt").exists() && d.join("a.txt").exists());
}

#[test]
fn rows_in_other_states_stuck_rows_and_children_without_a_row_are_never_touched() {
    let w = world();
    let me = (i64::from(std::process::id()), moira::detach::own_start().unwrap());
    let ids: Vec<String> = ["a", "b", "c", "d", "e"].iter().map(|rel| w.trash_it(&w.kept(rel))).collect();
    w.set_row(&ids[0], "intent", me, None);
    w.set_row(&ids[1], "staged", me, None);
    w.set_row(&ids[2], "deleting", (DEAD_PID, 1), None);
    w.set_row(&ids[3], "staged", (DEAD_PID, 1), Some("stuck for a test"));
    w.set_row(&ids[4], "purging", me, None);
    // A foreign file keeps recovery from finishing the `deleting` row.
    std::fs::write(w.entry(&ids[2]).join("foreign.txt"), "f").unwrap();
    let loose = w.trash().join("zzzzzzzzzzzzzzzz");
    std::fs::create_dir_all(&loose).unwrap();
    std::fs::write(loose.join("keep.txt"), "k").unwrap();

    let before = w.trash_dump();
    assert_eq!(w.purge().unwrap(), "");
    assert_eq!(w.trash_dump(), before);
    w.incremental(w.now);
    assert_eq!(w.trash_dump(), before);
    let other = w.mktemp();
    w.rm(&[&other]).unwrap();
    w.incremental(w.now);
    assert_eq!(w.trash_dump(), before);
    for id in &ids {
        assert!(w.entry(id).join("sub/deeper/c.txt").exists(), "{id}");
    }
    assert_eq!(read(&loose.join("keep.txt")), "k");
}

fn a_link_in_a_due_entry_stops_its_purge(kind: &str) {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.make_due(&id);
    let entry = w.entry(&id);
    let witness = w.dir("witness");
    std::fs::write(witness.join("keep.txt"), "kept").unwrap();
    let link = entry.join("sub").join("link");
    match kind {
        "junction" => junction(w.root(), &link, &witness),
        "dir" => {
            if let Err(e) = std::os::windows::fs::symlink_dir(&witness, &link) {
                eprintln!("skipped: a directory symlink cannot be created here ({e}); developer mode or the symlink privilege is missing");
                return;
            }
        }
        _ => {
            if let Err(e) = std::os::windows::fs::symlink_file(witness.join("keep.txt"), &link) {
                eprintln!("skipped: a file symlink cannot be created here ({e}); developer mode or the symlink privilege is missing");
                return;
            }
        }
    }

    let f = expect_code(w.purge(), Code::Partial, 3);
    assert!(f.stdout.is_empty());
    assert_eq!(read(&witness.join("keep.txt")), "kept");
    for p in ["a.txt", "sub/b.txt", "sub/deeper/c.txt"] {
        assert!(entry.join(p).exists(), "{p}");
    }
    assert!(std::fs::symlink_metadata(&link).is_ok(), "the link itself is still there");
    let row = w.row(&id);
    assert_eq!((row.state, row.owner_pid), (TrashState::Moved, None));
    let note = w.note_of(&id).unwrap();
    assert!(note.contains(&link.display().to_string()), "{note}");
    if kind == "file" {
        std::fs::remove_file(&link).unwrap();
    } else {
        std::fs::remove_dir(&link).unwrap();
    }
}

#[test]
fn a_junction_in_a_due_entry_is_never_followed_and_stops_the_purge() {
    a_link_in_a_due_entry_stops_its_purge("junction");
}

#[test]
fn a_directory_symlink_in_a_due_entry_is_never_followed_and_stops_the_purge() {
    a_link_in_a_due_entry_stops_its_purge("dir");
}

#[test]
fn a_file_symlink_in_a_due_entry_is_never_followed_and_stops_the_purge() {
    a_link_in_a_due_entry_stops_its_purge("file");
}

#[test]
fn an_entry_root_replaced_by_a_junction_is_not_purged() {
    let w = world();
    let d = w.kept("kept");
    let id = w.trash_it(&d);
    w.make_due(&id);
    let entry = w.entry(&id);
    let witness = w.dir("witness");
    std::fs::write(witness.join("keep.txt"), "kept").unwrap();
    let moved = w.root().join("moved-entry");
    std::fs::rename(&entry, &moved).unwrap();
    junction(w.root(), &entry, &witness);

    expect_code(w.purge(), Code::Partial, 3);
    assert_eq!(read(&witness.join("keep.txt")), "kept");
    assert!(moved.join("a.txt").exists() && moved.join("sub/deeper/c.txt").exists());
    assert_eq!(w.row(&id).state, TrashState::Moved);
    let note = w.note_of(&id).unwrap();
    assert!(note.contains("junction") && note.contains(&entry.display().to_string()), "{note}");
    std::fs::remove_dir(&entry).unwrap();
}

#[test]
fn a_hard_link_loses_only_its_name_and_read_only_files_are_purged() {
    let w = world();
    let d = w.dir("kept");
    filled(&d);
    let outside = w.dir("outside");
    std::fs::write(outside.join("shared.txt"), "shared").unwrap();
    std::fs::hard_link(outside.join("shared.txt"), d.join("link.txt")).unwrap();
    for p in ["a.txt", "sub/b.txt"] {
        let file = d.join(p);
        let mut perm = std::fs::metadata(&file).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(&file, perm).unwrap();
    }
    w.grant(&d);
    let id = w.trash_it(&d);
    w.make_due(&id);

    let out = w.purge().unwrap();
    assert!(out.starts_with(&format!("purged {id} ")), "{out}");
    assert!(!w.entry(&id).exists() && w.rows().is_empty());
    assert_eq!(read(&outside.join("shared.txt")), "shared");
}

// --------------------------------------------------------------- which rows are due

#[test]
fn purge_removes_every_due_row_noted_ones_included_and_leaves_the_others() {
    let w = world();
    let (a, b, c) = (w.kept("a"), w.kept("b"), w.kept("c"));
    let (a_path, b_path) = (r(&a).final_path, r(&b).final_path);
    let (ia, ib, ic) = (w.trash_it(&a), w.trash_it(&b), w.trash_it(&c));
    w.make_due(&ia);
    w.make_due(&ib);
    std::fs::write(w.entry(&ib).join("foreign.txt"), "f").unwrap();

    let f = expect_code(w.purge(), Code::Partial, 3);
    assert_eq!(f.stdout, format!("purged {ia} {a_path}\n"));
    assert!(w.note_of(&ib).is_some());

    std::fs::remove_file(w.entry(&ib).join("foreign.txt")).unwrap();
    let out = w.purge().unwrap();
    assert_eq!(out, format!("purged {ib} {b_path}\n"));
    assert_eq!(w.rows().len(), 1);
    assert_eq!(w.row(&ic).state, TrashState::Moved);
    assert!(w.entry(&ic).join("a.txt").exists());
}

#[test]
fn a_clock_behind_the_recorded_maximum_makes_purge_refuse_and_the_incremental_purge_do_nothing() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    w.push_clock(1000);

    let before = w.trash_dump();
    expect_code(w.purge(), Code::Clock, 1);
    w.incremental(w.now);
    assert_eq!(w.trash_dump(), before);
    assert!(w.entry(&id).join("a.txt").exists());

    let out = w.call(&Record::new(true), w.now + 1000, None, &session_env(), &["purge"]).unwrap();
    assert!(out.starts_with(&format!("purged {id} ")), "{out}");
}

#[test]
fn a_clock_set_forward_makes_an_entry_due_early_and_purge_removes_it() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    let due_at = w.row(&id).purge_after;
    assert!(due_at > w.now);
    assert_eq!(w.purge().unwrap(), "");
    let out = w.call(&Record::new(true), due_at + 5, None, &session_env(), &["purge"]).unwrap();
    assert!(out.starts_with(&format!("purged {id} ")), "{out}");
    assert!(w.rows().is_empty() && !w.entry(&id).exists());
}

#[test]
fn a_purging_row_with_a_running_owner_is_skipped_and_restore_refuses_it_as_busy() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    let me = (i64::from(std::process::id()), moira::detach::own_start().unwrap());
    w.set_row(&id, "purging", me, None);
    let before = w.trash_dump();
    assert_eq!(w.purge().unwrap(), "");
    assert_eq!(w.trash_dump(), before);
    assert!(w.entry(&id).join("a.txt").exists());

    let confirmer = Record::new(true);
    expect_code(w.restore_with(&confirmer, &id), Code::Busy, 1);
    assert!(confirmer.shown.borrow().is_empty());
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_purging_row_whose_owner_is_gone_is_finished_by_purge_and_by_the_incremental_purge_when_it_has_no_note() {
    let w = world();
    let (a, b) = (w.trash_it(&w.kept("a")), w.trash_it(&w.kept("b")));
    w.set_row(&a, "purging", (DEAD_PID, 1), None);
    w.set_row(&b, "purging", (DEAD_PID, 1), Some("an earlier failure"));

    w.incremental(w.now);
    assert!(!w.entry(&a).exists(), "no note: the incremental purge resumes it");
    assert!(w.entry(&b).exists() && w.row(&b).state == TrashState::Purging, "a note: only the explicit purge does");

    let out = w.purge().unwrap();
    assert!(out.starts_with(&format!("purged {b} ")), "{out}");
    assert!(w.rows().is_empty());
}

#[test]
fn a_due_row_whose_trash_cannot_be_found_is_kept_with_a_note_and_nothing_is_deleted() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    let bogus = Identity::new(r(w.root()).identity.volume_serial(), [9; 16]);
    w.db()
        .execute("UPDATE trash SET trash_dir_identity = ?2 WHERE id = ?1", rusqlite::params![id, bogus.to_bytes().as_slice()])
        .unwrap();
    let f = expect_code(w.purge(), Code::Partial, 3);
    assert!(f.stderr.contains("cannot be found by its identity"), "{}", f.stderr);
    assert_eq!(w.row(&id).state, TrashState::Moved);
    assert!(w.note_of(&id).unwrap().contains("cannot be found by its identity"));
    assert!(w.entry(&id).join("sub/deeper/c.txt").exists());
}

#[test]
fn a_purge_and_a_restore_race_is_won_by_whichever_claims_the_row_first() {
    let w = world();
    let (ia, ib) = (w.trash_it(&w.kept("a")), w.trash_it(&w.kept("b")));
    let (ra, rb) = (w.row(&ia), w.row(&ib));
    let mut reg = w.registry();
    reg.claim_for_purge(&ra, 1, 1).unwrap();
    assert!(reg.claim_for_restore(&ra, None, 2, 2).is_err(), "the restore lost");
    reg.claim_for_restore(&rb, None, 2, 2).unwrap();
    assert!(reg.claim_for_purge(&rb, 1, 1).is_err(), "the purge lost");
    assert_eq!((w.row(&ia).state, w.row(&ib).state), (TrashState::Purging, TrashState::Staged));
}

// ------------------------------------------------------------- the incremental purge

#[test]
fn the_incremental_purge_takes_the_oldest_due_row_without_a_note_and_only_one_per_call() {
    let w = world();
    let ids: Vec<String> = ["f", "a", "b", "c", "d", "e"].iter().map(|rel| w.trash_it(&w.kept(rel))).collect();
    let [f, a, b, c, d, e] = &ids[..] else { unreachable!() };
    for (n, id) in ids.iter().enumerate() {
        w.db()
            .execute("UPDATE trash SET created_at = ?2 WHERE id = ?1", rusqlite::params![id, 10 * (n as i64 + 1)])
            .unwrap();
    }
    for id in [f, a, b, c, d] {
        w.make_due(id);
    }
    w.set_row(f, "purging", (DEAD_PID, 1), None);
    w.db().execute("UPDATE trash SET note = 'refused earlier' WHERE id = ?1", rusqlite::params![a]).unwrap();
    w.db().execute("UPDATE trash SET entry_count = 5000 WHERE id = ?1", rusqlite::params![b]).unwrap();

    w.incremental(w.now);
    assert_eq!(w.rows().len(), 5);
    assert!(!w.entry(f).exists(), "the oldest row of all was a purging one without a note");
    w.incremental(w.now);
    assert!(!w.entry(c).exists() && w.entry(d).exists(), "the noted and the large rows are skipped");
    w.incremental(w.now);
    w.incremental(w.now);
    let left: Vec<String> = w.rows().into_iter().map(|t| t.id).collect();
    assert_eq!(left.len(), 3);
    for id in [a, b, e] {
        assert!(left.contains(id) && w.entry(id).join("a.txt").exists(), "{id} is left in place");
    }
}

#[test]
fn the_incremental_purge_starts_nothing_once_the_process_has_run_past_its_budget() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    w.incremental_past_the_budget();
    assert!(w.entry(&id).join("a.txt").exists() && w.row(&id).state == TrashState::Moved);
    w.incremental(w.now);
    assert!(!w.entry(&id).exists() && w.rows().is_empty());
}

#[test]
fn the_incremental_purge_starts_only_when_the_age_and_the_entries_fit_the_limit() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    w.db().execute("UPDATE trash SET entry_count = 700 WHERE id = ?1", rusqlite::params![id]).unwrap();

    assert_eq!(w.incremental_carrying(Some(w.carry(false)), None), Ran::Skipped, "no readable age, no purge");
    let five = Some(Duration::from_millis(5));
    assert_eq!(w.incremental_carrying(Some(w.carry(false)), five), Ran::Skipped, "5 + 9 + 700 x 0.055 = 52.5 ms");
    assert!(w.entry(&id).join("a.txt").exists());
    assert_eq!(
        w.incremental_carrying(Some(w.carry(false)), Some(Duration::ZERO)),
        Ran::Purged { rebuilt: false },
        "9 + 38.5 = 47.5 ms"
    );
    assert!(!w.entry(&id).exists() && w.rows().is_empty());
}

#[test]
fn the_incremental_purge_reuses_what_the_rm_built_unless_the_rm_asks_for_a_rebuild() {
    let w = world();
    let first = w.trash_it(&w.kept("first"));
    w.make_due(&first);
    let reused = w.incremental_carrying(Some(w.carry(false)), Some(Duration::ZERO));
    assert_eq!(reused, Ran::Purged { rebuilt: false }, "the database is not reopened either: the context points nowhere");
    assert!(!w.entry(&first).exists());

    let second = w.trash_it(&w.kept("second"));
    w.make_due(&second);
    let rebuilt = w.incremental_carrying(Some(w.carry(true)), Some(Duration::ZERO));
    assert_eq!(rebuilt, Ran::Purged { rebuilt: true });
    assert!(!w.entry(&second).exists() && w.rows().is_empty());
}

#[test]
fn without_what_the_rm_built_the_incremental_purge_starts_and_builds_for_itself() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    assert_eq!(w.incremental_carrying(None, Some(Duration::ZERO)), Ran::Skipped, "the context points nowhere");
    assert!(w.entry(&id).exists());
    let confirmer = Record::new(true);
    let ctx = w.context(&confirmer, w.now, None, &session_env(), &operator_chain);
    assert_eq!(moira::purge::incremental_after(&ctx, None, Some(Duration::ZERO)), Ran::Purged { rebuilt: true });
}

#[test]
fn an_rm_asks_for_a_rebuild_only_when_it_registered_a_trash_or_failed() {
    let w = world();
    let (result, carry) = w.rm_carrying(None, &[&w.kept("first")]);
    assert!(result.is_ok());
    assert!(carry.rebuild, "the first trash of the place was registered during the call");

    let (result, carry) = w.rm_carrying(None, &[&w.kept("second")]);
    assert!(result.is_ok());
    assert!(!carry.rebuild, "the trash was already registered");
    assert!(carry.protect.is_current(&carry.started.registry), "an rm into a known trash leaves the recorded set as it was");

    let (result, carry) = w.rm_carrying(None, &[&ungranted(&w)]);
    assert!(result.is_err());
    assert!(!carry.rebuild, "a refusal before anything was staged changes nothing");
}

#[test]
fn an_rm_that_settled_a_recovery_row_asks_for_a_rebuild() {
    let w = world();
    let id = w.trash_it(&w.kept("first"));
    let other = w.mktemp();
    filled(&other);
    let (result, carry) = w.rm_carrying(None, &[&other]);
    assert!(result.is_ok());
    assert!(!carry.rebuild, "nothing else is registered or settled by this one");

    w.set_row(&id, "deleting", (DEAD_PID, 1), None);
    let other = w.mktemp();
    filled(&other);
    let (result, carry) = w.rm_carrying(None, &[&other]);
    assert!(result.is_ok());
    assert!(!w.entry(&id).exists() && w.rows().iter().all(|t| t.id != id), "the row of the dead owner was finished");
    assert!(carry.rebuild);
}

#[cfg(feature = "test-hooks")]
#[test]
fn an_rm_that_fails_after_the_build_asks_for_a_rebuild() {
    let w = world();
    w.trash_it(&w.kept("first"));
    let other = w.mktemp();
    filled(&other);
    let (result, carry) = w.rm_carrying(Some("rm_replace_target"), &[&other]);
    expect_code(result, Code::Changed, 1);
    assert!(carry.rebuild);
}

#[test]
fn a_scope_or_a_trash_recorded_by_another_process_makes_the_purge_rebuild() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    let reused = w.incremental_carrying(Some(w.carry(false)), Some(Duration::ZERO));
    assert_eq!(reused, Ran::Purged { rebuilt: false }, "nothing was recorded since the build");

    let (a, b) = (w.trash_it(&w.kept("a")), w.trash_it(&w.kept("b")));
    w.make_due(&a);
    let carry = w.carry(false);
    w.registry()
        .put_scope(&moira::registry::ScopeRow {
            scope: "session:another".into(),
            main_root: Some((Identity::new(7, [3; 16]), r"C:\recorded".into())),
            common_dir: None,
            last_seen_at: w.now,
        })
        .unwrap();
    assert_eq!(w.incremental_carrying(Some(carry), Some(Duration::ZERO)), Ran::Purged { rebuilt: true }, "a scope");

    w.make_due(&b);
    let carry = w.carry(false);
    w.registry().register_trash(&Identity::new(7, [4; 16]), None).unwrap();
    assert_eq!(w.incremental_carrying(Some(carry), Some(Duration::ZERO)), Ran::Purged { rebuilt: true }, "a trash");
}

#[test]
fn the_incremental_purge_of_a_row_whose_trash_is_gone_only_notes_the_row() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    let bogus = Identity::new(r(w.root()).identity.volume_serial(), [9; 16]);
    w.db()
        .execute("UPDATE trash SET trash_dir_identity = ?2 WHERE id = ?1", rusqlite::params![id, bogus.to_bytes().as_slice()])
        .unwrap();
    w.incremental(w.now);
    assert!(w.note_of(&id).unwrap().contains("cannot be found by its identity"));
    assert_eq!(w.row(&id).state, TrashState::Moved);
    assert!(w.entry(&id).join("a.txt").exists());
}

// ------------------------------------------------------- deletion mode in the trash

#[cfg(feature = "test-hooks")]
#[test]
fn deletion_mode_detaches_into_an_existing_registered_trash() {
    let w = world();
    let first_id = w.trash_it(&w.kept("first"));
    let gone = w.mktemp();
    filled(&gone);
    let rights = w.rights();

    // The id is taken inside the trash: only a detach into it collides.
    let taken = w.trash().join("cccccccccccccccc");
    std::fs::create_dir_all(&taken).unwrap();
    expect_code(w.rm_with(Some("rm_fixed_id:cccccccccccccccc"), &[&gone]), Code::Io, 1);
    assert!(gone.join("a.txt").exists() && w.rows().len() == 1);
    assert_eq!(w.rights(), rights);
    std::fs::remove_dir(&taken).unwrap();

    let shown = r(&gone).final_path;
    let out = w.rm(&[&gone]).unwrap();
    assert_eq!(out, format!("removed {shown}\n"));
    assert!(!gone.exists());
    assert_eq!(w.rows().into_iter().map(|t| t.id).collect::<Vec<_>>(), vec![first_id.clone()]);
    assert_eq!(listing(&w.trash()).unwrap(), vec![first_id]);
    assert!(detached_names(&w.temp()).is_empty());
}

#[test]
fn deletion_mode_without_a_registered_trash_detaches_beside_and_creates_or_registers_nothing() {
    let w = world();
    let gone = w.mktemp();
    filled(&gone);
    let shown = r(&gone).final_path;
    assert_eq!(w.rm(&[&gone]).unwrap(), format!("removed {shown}\n"));
    assert!(!w.trash().exists() && w.registry().registered_trashes().unwrap().is_empty());

    std::fs::create_dir_all(w.trash()).unwrap();
    let again = w.mktemp();
    filled(&again);
    assert!(w.rm(&[&again]).is_ok());
    assert!(w.registry().registered_trashes().unwrap().is_empty());
    assert!(listing(&w.trash()).unwrap().is_empty());

    let elsewhere = w.dir("elsewhere");
    w.registry().register_trash(&r(&elsewhere).identity, None).unwrap();
    let third = w.mktemp();
    filled(&third);
    assert!(w.rm(&[&third]).is_ok());
    assert!(listing(&w.trash()).unwrap().is_empty() && w.rows().is_empty());
}

#[test]
fn a_deletion_mode_operand_after_a_trash_mode_one_that_creates_the_trash_detaches_beside() {
    let w = world();
    let kept = w.kept("kept");
    let gone = w.mktemp();
    filled(&gone);
    let out = w.rm(&[&kept, &gone]).unwrap();
    assert!(out.starts_with("trashed ") && out.contains("\nremoved "), "{out}");
    let inside = listing(&w.trash()).unwrap();
    assert_eq!(inside.len(), 1, "only the trash-mode operand is in the trash: {inside:?}");
    assert!(w.rows().len() == 1 && detached_names(&w.temp()).is_empty());
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_trash_replaced_between_authorization_and_stage_sends_the_operand_beside_without_a_refusal() {
    let w = world();
    let first_id = w.trash_it(&w.kept("first"));
    let gone = w.mktemp();
    filled(&gone);
    let out = w.rm_with(Some("rm_replace_trash"), &[&gone]).unwrap();
    assert!(out.starts_with("removed "), "{out}");
    assert!(!gone.exists() && w.rows().len() == 1);
    assert!(listing(&w.trash()).unwrap().is_empty(), "nothing went into the folder that took its place");
    let swapped = PathBuf::from(format!("{}.swapped", w.trash().display()));
    assert_eq!(listing(&swapped).unwrap(), vec![first_id]);
}

// ------------------------------------------------------------------ trash adopt

#[test]
fn a_purging_row_with_a_partial_entry_and_a_foreign_file_stays_purging_and_restore_refuses_it() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.set_row(&id, "purging", (DEAD_PID, 1), None);
    let entry = w.entry(&id);
    std::fs::remove_file(entry.join("a.txt")).unwrap();
    std::fs::write(entry.join("sub").join("foreign.txt"), "f").unwrap();

    expect_code(w.purge(), Code::Partial, 3);
    let row = w.row(&id);
    assert_eq!(row.state, TrashState::Purging, "an entry that may be partial is never offered to restore");
    let note = w.note_of(&id).unwrap();
    assert!(note.contains("foreign"), "{note}");
    for p in ["sub/b.txt", "sub/deeper/c.txt", "sub/foreign.txt"] {
        assert!(entry.join(p).exists(), "{p}");
    }
    let confirmer = Record::new(true);
    expect_code(w.restore_with(&confirmer, &id), Code::Busy, 1);
    assert!(confirmer.shown.borrow().is_empty());
}

#[test]
fn a_purging_row_whose_trash_cannot_be_found_stays_purging_with_a_note_and_nothing_is_deleted() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.set_row(&id, "purging", (DEAD_PID, 1), None);
    let bogus = Identity::new(r(w.root()).identity.volume_serial(), [9; 16]);
    w.db()
        .execute("UPDATE trash SET trash_dir_identity = ?2 WHERE id = ?1", rusqlite::params![id, bogus.to_bytes().as_slice()])
        .unwrap();

    expect_code(w.purge(), Code::Partial, 3);
    assert_eq!(w.row(&id).state, TrashState::Purging);
    assert!(w.note_of(&id).unwrap().contains("cannot be found by its identity"));
    assert!(w.entry(&id).join("sub/deeper/c.txt").exists());
    expect_code(w.restore(&id), Code::Busy, 1);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_trash_replaced_between_the_check_and_the_move_sends_a_deletion_mode_operand_beside() {
    let w = world();
    let first_id = w.trash_it(&w.kept("first"));
    let gone = w.mktemp();
    filled(&gone);
    let out = w.rm_with(Some("rm_replace_trash_late"), &[&gone]).unwrap();
    assert!(out.starts_with("removed "), "{out}");
    assert!(!gone.exists() && w.rows().len() == 1);
    assert!(listing(&w.trash()).unwrap().is_empty());
    assert!(detached_names(&w.temp()).is_empty());
    let swapped = PathBuf::from(format!("{}.swapped", w.trash().display()));
    assert_eq!(listing(&swapped).unwrap(), vec![first_id]);
}

fn unrecorded(out: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.strip_prefix("unrecorded ")).map(str::to_string).collect()
}

#[test]
fn adopt_registers_a_trash_with_the_protected_dacl_and_lists_what_has_no_row() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    let loose_dir = w.trash().join("loose-folder");
    std::fs::create_dir_all(&loose_dir).unwrap();
    std::fs::write(loose_dir.join("x.txt"), "x").unwrap();
    let loose_file = w.trash().join("loose.txt");
    std::fs::write(&loose_file, "y").unwrap();
    w.db().execute("DELETE FROM meta WHERE key LIKE 'trash_dir:%'", []).unwrap();
    let e = w.kept("e");
    expect_code(w.rm(&[&e]), Code::NoTrash, 1);
    let sddl = dacl_sddl(&w.trash());
    let trash = r(&w.trash());

    let confirmer = Record::new(true);
    let out = w.adopt(&confirmer).unwrap();
    assert!(out.starts_with(&format!("adopted {} as the trash of {}\n", trash.final_path, w.drive())), "{out}");
    let mut expected = vec![format!("{}\\loose-folder", trash.final_path), format!("{}\\loose.txt", trash.final_path)];
    expected.sort();
    assert_eq!(unrecorded(&out), expected, "{out}");
    assert!(confirmer.last_effect().contains("records this folder as the trash of"), "{}", confirmer.last_effect());
    assert_eq!(confirmer.shown.borrow().last().unwrap().target.as_deref(), Some(trash.final_path.as_str()));
    assert_eq!(dacl_sddl(&w.trash()), sddl, "adopt never edits the access list");
    assert_eq!(w.registry().registered_trashes().unwrap(), vec![(trash.identity.volume_serial(), trash.identity)]);

    let e_id = w.trash_it(&e);
    w.make_due(&id);
    w.make_due(&e_id);
    let purged = w.purge().unwrap();
    assert_eq!(purged.lines().count(), 2, "{purged}");
    assert!(loose_dir.join("x.txt").exists() && loose_file.exists());
    assert!(!w.entry(&id).exists() && !w.entry(&e_id).exists());
}

#[test]
fn adopt_after_a_database_reset_lists_every_child_and_nothing_is_ever_purged() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    for sql in ["DELETE FROM trash", "DELETE FROM trash_entries", "DELETE FROM meta WHERE key LIKE 'trash_dir:%'"] {
        w.db().execute(sql, []).unwrap();
    }
    let out = w.adopt(&Record::new(true)).unwrap();
    assert_eq!(unrecorded(&out).len(), 1, "{out}");
    assert!(unrecorded(&out)[0].ends_with(&id));
    assert_eq!(w.purge().unwrap(), "");
    assert!(w.entry(&id).join("a.txt").exists());
}

#[test]
fn adopt_is_refused_from_a_tool_call_and_without_the_code_and_changes_nothing() {
    let w = world();
    w.trash_it(&w.kept("kept"));
    w.db().execute("DELETE FROM meta WHERE key LIKE 'trash_dir:%'", []).unwrap();
    let before = w.dump();
    let f = expect_code(w.call_as_tool(w.now, &["trash", "adopt", &w.drive()]), Code::ToolCall, 1);
    assert!(f.stdout.is_empty());
    expect_code(w.adopt(&Record::new(false)), Code::NotConfirmed, 1);
    assert_eq!(w.dump(), before);
}

fn adopt_is_refused_and_nothing_changes(w: &World, check_dacl: bool) {
    let before = w.dump();
    let sddl = check_dacl.then(|| dacl_sddl(&w.trash()));
    let confirmer = Record::new(true);
    let f = expect_code(w.adopt(&confirmer), Code::NoTrash, 1);
    assert!(f.stdout.is_empty());
    assert!(confirmer.shown.borrow().is_empty(), "a refusal comes before the code is asked for");
    assert_eq!(w.dump(), before);
    if let Some(s) = sddl {
        assert_eq!(dacl_sddl(&w.trash()), s);
    }
}

#[test]
fn adopt_refuses_a_folder_with_an_inherited_dacl() {
    let w = world();
    std::fs::create_dir_all(w.trash()).unwrap();
    adopt_is_refused_and_nothing_changes(&w, true);
    assert!(w.registry().registered_trashes().unwrap().is_empty());
}

#[test]
fn adopt_refuses_a_protected_dacl_with_an_extra_entry() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.restore(&id).unwrap();
    w.db().execute("DELETE FROM meta WHERE key LIKE 'trash_dir:%'", []).unwrap();
    let granted = Command::new("icacls").arg(w.trash()).arg("/grant").arg("*S-1-1-0:(OI)(CI)R").output().unwrap();
    assert!(granted.status.success(), "{}", String::from_utf8_lossy(&granted.stdout));
    assert_eq!(dacl_sddl(&w.trash()).matches('(').count(), 3);
    adopt_is_refused_and_nothing_changes(&w, true);
}

#[test]
fn adopt_refuses_a_folder_with_the_right_dacl_and_another_owner() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.restore(&id).unwrap();
    w.db().execute("DELETE FROM meta WHERE key LIKE 'trash_dir:%'", []).unwrap();
    let set = Command::new("icacls").arg(w.trash()).arg("/setowner").arg("*S-1-5-19").output().unwrap();
    if !set.status.success() {
        eprintln!("skipped: the owner of a folder cannot be changed here ({})", String::from_utf8_lossy(&set.stdout).trim());
        return;
    }
    adopt_is_refused_and_nothing_changes(&w, true);
}

#[test]
fn adopt_refuses_a_junction_and_a_file() {
    let w = world();
    let witness = w.dir("witness");
    junction(w.root(), &w.trash(), &witness);
    adopt_is_refused_and_nothing_changes(&w, false);
    std::fs::remove_dir(w.trash()).unwrap();

    std::fs::write(w.trash(), "not a folder").unwrap();
    adopt_is_refused_and_nothing_changes(&w, false);
    assert_eq!(read(&w.trash()), "not a folder");
}

#[test]
fn adopt_refuses_while_another_registered_trash_of_the_volume_still_exists() {
    let mut w = world();
    w.trash_root = Some(w.root().join("trash-a"));
    let id_a = r(&{
        let id = w.trash_it(&w.kept("one"));
        w.restore(&id).unwrap();
        w.root().join("trash-a")
    })
    .identity;
    w.db().execute("DELETE FROM meta WHERE key LIKE 'trash_dir:%'", []).unwrap();
    w.trash_root = Some(w.root().join("trash-b"));
    let id_b = r(&{
        let id = w.trash_it(&w.kept("two"));
        w.restore(&id).unwrap();
        w.root().join("trash-b")
    })
    .identity;
    w.registry().register_trash(&id_a, Some(&id_b)).unwrap();

    adopt_is_refused_and_nothing_changes(&w, true);

    // Once the other one is gone, the registration is replaced.
    std::fs::remove_dir(w.root().join("trash-a")).unwrap();
    w.adopt(&Record::new(true)).unwrap();
    assert_eq!(w.registry().registered_trashes().unwrap(), vec![(id_b.volume_serial(), id_b)]);
}

#[test]
fn trash_adopt_takes_one_drive_letter_and_a_colon_and_purge_takes_nothing() {
    let w = world();
    for bad in [
        &["trash", "adopt"][..],
        &["trash", "adopt", "C"],
        &["trash", "adopt", "C:\\"],
        &["trash", "adopt", "CC:"],
        &["trash", "adopt", "1:"],
        &["trash", "adopt", ":"],
        &["trash", "adopt", ""],
        &["trash", "adopt", "C:", "D:"],
        &["purge", "--now"],
        &["purge", "x"],
    ] {
        let f = w.run(&plain_env(), bad).unwrap_err();
        assert_eq!(f.code, 2, "{bad:?}: {}", f.stderr);
        assert!(f.stderr.contains("moira trash adopt <letter>:") && f.stderr.contains("moira purge"), "{}", f.stderr);
    }
}

#[test]
fn purge_runs_from_a_tool_call_and_adopt_does_not() {
    let w = world();
    let id = w.trash_it(&w.kept("kept"));
    w.make_due(&id);
    let out = w.call_as_tool(w.now, &["purge"]).unwrap();
    assert!(out.starts_with(&format!("purged {id} ")), "{out}");
    expect_code(w.call_as_tool(w.now, &["trash", "adopt", &w.drive()]), Code::ToolCall, 1);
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


    impl Bin {
        fn db(&self) -> rusqlite::Connection {
            let c = rusqlite::Connection::open(self.home.join("moira.db")).unwrap();
            c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
            c
        }
        fn purge(&self, extra: &[(&str, &str)]) -> std::process::Output {
            session(self, extra).arg("purge").output().unwrap()
        }
        fn entry(&self, id: &str) -> PathBuf {
            self.trash.join(id)
        }
        fn make_due(&self, id: &str) {
            self.db().execute("UPDATE trash SET purge_after = 1 WHERE id = ?1", rusqlite::params![id]).unwrap();
        }
        /// Trashes a filled folder of the trash-mode location and returns the id of its entry.
        fn trashed(&self) -> String {
            let known: Vec<String> = self.rows().into_iter().map(|t| t.id).collect();
            let dir = self.mktemp();
            filled(&dir);
            let out = self.rm(&[], &[&dir]);
            assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
            self.rows().into_iter().map(|t| t.id).find(|id| !known.contains(id)).unwrap()
        }
    }

    /// A debug build is slower than the incremental purge is admitted for.
    const UNBOUNDED: [(&str, &str); 1] = [("MOIRA_FAULT", "incremental_unbounded")];

    fn text(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }

    /// A trash that exists and is registered, a trash-mode location and a deletion-mode one.
    fn with_a_trash() -> (Bin, PathBuf, String) {
        let b = bin_world(true);
        let plain = b.sb.root.join("plain");
        let first = b.trashed();
        (b, plain, first)
    }

    // ------------------------------------------------------------ incremental purge

    #[test]
    fn the_incremental_purge_after_an_rm_purges_one_row_and_the_caller_sees_nothing_of_it() {
        let b = bin_world(true);
        let plain = b.sb.root.join("plain");
        let ids: Vec<String> = (0..5).map(|_| b.trashed()).collect();
        for (n, id) in ids.iter().enumerate() {
            b.db()
                .execute("UPDATE trash SET created_at = ?2 WHERE id = ?1", rusqlite::params![id, 10 * (n as i64 + 1)])
                .unwrap();
        }
        let shape = |out: &std::process::Output, shown: &str| (out.status.code(), text(&out.stdout).replace(shown, "<target>"), text(&out.stderr));

        // Nothing is due yet: the reference.
        let u0 = b.mktemp_in(&plain);
        let shown0 = r(&u0).final_path.as_str().to_string();
        let reference = b.rm(&UNBOUNDED, &[&u0]);
        assert_eq!(reference.status.code(), Some(0));

        for id in &ids[..4] {
            b.make_due(id);
        }
        b.db().execute("UPDATE trash SET note = 'refused earlier' WHERE id = ?1", rusqlite::params![ids[0]]).unwrap();
        b.db().execute("UPDATE trash SET entry_count = 5000 WHERE id = ?1", rusqlite::params![ids[1]]).unwrap();
        let u1 = b.mktemp_in(&plain);
        let shown1 = r(&u1).final_path.as_str().to_string();
        let run = b.rm(&UNBOUNDED, &[&u1]);
        assert_eq!(shape(&run, &shown1), shape(&reference, &shown0));

        let left: Vec<String> = b.rows().into_iter().map(|t| t.id).collect();
        assert_eq!(left.len(), 4, "exactly one row was purged");
        assert!(!left.contains(&ids[2]) && !b.entry(&ids[2]).exists(), "the oldest due row without a note");
        for id in [&ids[0], &ids[1], &ids[3], &ids[4]] {
            assert!(left.contains(id) && b.entry(id).join("a.txt").exists(), "{id} is left in place");
        }
    }

    #[test]
    fn the_incremental_purge_follows_the_clock_of_the_call() {
        let b = bin_world(true);
        let plain = b.sb.root.join("plain");
        let id = b.trashed();
        let due = b.rows()[0].purge_after;
        let early = b.mktemp_in(&plain);
        assert_eq!(b.rm(&[], &[&early]).status.code(), Some(0));
        assert_eq!(b.rows().len(), 1, "not due yet");

        let later = (due + 3600).to_string();
        let env = [("MOIRA_NOW", later.as_str()), UNBOUNDED[0]];
        let made = session(&b, &env).args(["mktemp", "--in"]).arg(&plain).output().unwrap();
        assert_eq!(made.status.code(), Some(0), "{}", text(&made.stderr));
        let u = PathBuf::from(text(&made.stdout).trim());
        let out = b.rm(&env, &[&u]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert!(b.rows().is_empty() && !b.entry(&id).exists());
    }

    #[test]
    fn an_incremental_purge_whose_trash_is_gone_only_notes_the_row_and_the_rm_is_unchanged() {
        let b = bin_world(true);
        let plain = b.sb.root.join("plain");
        let id = b.trashed();
        b.make_due(&id);
        let bogus = Identity::new(r(&b.sb.root).identity.volume_serial(), [9; 16]);
        b.db()
            .execute("UPDATE trash SET trash_dir_identity = ?2 WHERE id = ?1", rusqlite::params![id, bogus.to_bytes().as_slice()])
            .unwrap();
        let u = b.mktemp_in(&plain);
        let shown = r(&u).final_path.as_str().to_string();
        let out = b.rm(&UNBOUNDED, &[&u]);
        assert_eq!((out.status.code(), text(&out.stdout), text(&out.stderr)), (Some(0), format!("removed {shown}\n"), String::new()));
        assert!(b.registry().trash_notes().unwrap().get(&id).unwrap().contains("identity"));
        assert!(b.entry(&id).join("a.txt").exists());
    }

    // --------------------------------------------------------------- explicit purge

    #[test]
    fn a_purge_killed_after_its_claim_is_finished_by_the_next_purge() {
        let b = bin_world(false);
        let id = b.trashed();
        b.make_due(&id);
        let out = b.purge(&[("MOIRA_FAULT", "purge_after_claim")]);
        assert_eq!(out.status.code(), Some(75), "{}", text(&out.stderr));
        let row = b.rows().remove(0);
        assert_eq!(row.state, TrashState::Purging);
        assert!(row.owner_pid.is_some());
        assert!(b.entry(&id).join("a.txt").exists(), "nothing was deleted before the walk");

        let restore = operator(&b, &[]).args(["trash", "restore", &id]).output().unwrap();
        assert_eq!(restore.status.code(), Some(1));
        assert!(text(&restore.stderr).contains("MOIRA-E-BUSY"), "{}", text(&restore.stderr));

        let next = b.purge(&[]);
        assert_eq!(next.status.code(), Some(0), "{}", text(&next.stderr));
        assert!(text(&next.stdout).starts_with(&format!("purged {id} ")), "{}", text(&next.stdout));
        assert!(b.rows().is_empty() && !b.entry(&id).exists());
    }

    #[test]
    fn a_due_row_whose_entry_is_gone_is_deleted_with_a_warning() {
        let b = bin_world(false);
        let id = b.trashed();
        b.make_due(&id);
        std::fs::remove_dir_all(b.entry(&id)).unwrap();
        let out = b.purge(&[]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert!(text(&out.stderr).contains("already gone") && text(&out.stderr).contains(&id), "{}", text(&out.stderr));
        assert!(b.rows().is_empty());
    }

    #[test]
    fn a_purge_that_fails_after_it_started_deleting_keeps_the_row_purging_and_the_next_purge_resumes_it() {
        use std::os::windows::fs::OpenOptionsExt;
        let b = bin_world(false);
        let id = b.trashed();
        b.make_due(&id);
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(b.entry(&id).join("sub").join("b.txt")).unwrap();

        let out = b.purge(&[]);
        assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
        assert!(text(&out.stderr).contains("MOIRA-E-PARTIAL"), "{}", text(&out.stderr));
        let row = b.rows().remove(0);
        assert_eq!(row.state, TrashState::Purging);
        assert!(b.registry().trash_notes().unwrap().contains_key(&id));
        drop(held);

        let next = b.purge(&[]);
        assert_eq!(next.status.code(), Some(0), "{}", text(&next.stderr));
        assert!(text(&next.stdout).starts_with(&format!("purged {id} ")));
        assert!(b.rows().is_empty() && !b.entry(&id).exists());
    }

    #[test]
    fn a_protected_object_that_enters_an_entry_after_the_walk_stops_the_deletion_and_survives() {
        use moira::registry::ScopeRow;
        let b = bin_world(false);
        let id = b.trashed();
        b.make_due(&id);
        let precious = b.sb.root.join("precious.txt");
        std::fs::write(&precious, "precious").unwrap();
        let precious_id = r(&precious).identity;
        // Registered as a repository root it is protected; its identity is also recorded
        // for the entry, so only the protected set can stop its deletion.
        b.registry()
            .put_scope(&ScopeRow {
                scope: "repo:test".into(),
                main_root: Some((precious_id, precious.display().to_string())),
                common_dir: None,
                last_seen_at: 1,
            })
            .unwrap();
        b.db()
            .execute(
                "INSERT INTO trash_entries (trash_id, identity) VALUES (?1, ?2)",
                rusqlite::params![id, precious_id.to_bytes().as_slice()],
            )
            .unwrap();

        let flag = b.sb.root.join("go");
        let fault = format!("purge_wait_for_go:{}", flag.display());
        let reached = PathBuf::from(format!("{}.reached", flag.display()));
        let child = session(&b, &[("MOIRA_FAULT", fault.as_str())])
            .arg("purge")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..400 {
            if reached.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(reached.exists(), "the purge walked the entry and is waiting");
        std::fs::rename(&precious, b.entry(&id).join("precious.txt")).unwrap();
        std::fs::write(&flag, "").unwrap();

        let out = child.wait_with_output().unwrap();
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{err}");
        assert!(err.contains("MOIRA-E-PARTIAL"), "{err}");
        assert_eq!(std::fs::read_to_string(b.entry(&id).join("precious.txt")).unwrap(), "precious");
        assert_eq!(b.rows()[0].state, TrashState::Purging);
        assert!(b.registry().trash_notes().unwrap().get(&id).unwrap().contains("precious"));
    }

    // ----------------------------------------------- deletion mode in the trash

    fn id_of_object(b: &Bin, object: &Identity) -> TrashRow {
        b.rows().into_iter().find(|t| t.object == *object).expect("a row for the object")
    }

    #[test]
    fn a_revocation_written_before_the_commit_puts_a_trash_mode_and_a_deletion_mode_operand_back_out_of_an_existing_trash() {
        let (b, plain, first) = with_a_trash();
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
            if b.rows().len() == 3 && !a.exists() && !c.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(b.rows().len(), 3, "both operands are staged");
        let staged = id_of_object(&b, &c_id);
        assert_ne!(staged.trash_dir, staged.object, "the deletion-mode operand waits in the trash");
        assert!(b.entry(&staged.id).exists() && detached_names(&plain).is_empty());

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
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-REVOKED"), "{err}");
        assert_eq!((r(&a).identity, r(&c).identity), (a_id, c_id));
        assert_eq!(b.rows().into_iter().map(|t| t.id).collect::<Vec<_>>(), vec![first.clone()]);
        assert_eq!(b.registry().rights().unwrap(), before);
        assert_eq!(listing(&b.trash).unwrap(), vec![first]);
        assert!(detached_names(&plain).is_empty());
    }

    #[test]
    fn a_deletion_mode_rm_killed_after_the_detach_into_the_trash_is_put_back_by_the_next_rm() {
        let (b, plain, first) = with_a_trash();
        let (lost, other) = (b.mktemp_in(&plain), b.mktemp_in(&plain));
        filled(&lost);
        let lost_id = r(&lost).identity;
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_detach")], &[&lost]);
        assert_eq!(out.status.code(), Some(70), "{}", text(&out.stderr));
        let row = id_of_object(&b, &lost_id);
        assert_eq!(row.state, TrashState::Staged);
        assert_ne!(row.trash_dir, row.object);
        assert!(b.entry(&row.id).join("a.txt").exists() && !lost.exists() && detached_names(&plain).is_empty());

        let next = b.rm(&[], &[&other]);
        assert_eq!(next.status.code(), Some(0), "{}", text(&next.stderr));
        assert_eq!(r(&lost).identity, lost_id);
        assert_eq!(std::fs::read_to_string(lost.join("sub/b.txt")).unwrap(), "b");
        assert_eq!(b.rows().into_iter().map(|t| t.id).collect::<Vec<_>>(), vec![first]);
    }

    #[test]
    fn a_deletion_mode_rm_killed_after_the_commit_is_finished_in_the_trash_by_the_next_rm() {
        let (b, plain, first) = with_a_trash();
        let (lost, other) = (b.mktemp_in(&plain), b.mktemp_in(&plain));
        filled(&lost);
        let lost_id = r(&lost).identity;
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_deleting")], &[&lost]);
        assert_eq!(out.status.code(), Some(71), "{}", text(&out.stderr));
        let row = id_of_object(&b, &lost_id);
        assert_eq!(row.state, TrashState::Deleting);
        assert!(b.entry(&row.id).join("sub/deeper/c.txt").exists());

        let next = b.rm(&[], &[&other]);
        assert_eq!(next.status.code(), Some(0), "{}", text(&next.stderr));
        assert!(!lost.exists() && !b.entry(&row.id).exists());
        assert_eq!(b.rows().into_iter().map(|t| t.id).collect::<Vec<_>>(), vec![first]);
    }

    #[test]
    fn a_deletion_mode_entry_with_a_foreign_file_is_left_with_a_warning_and_purge_and_restore_leave_it_alone() {
        let (b, plain, first) = with_a_trash();
        let (lost, other) = (b.mktemp_in(&plain), b.mktemp_in(&plain));
        filled(&lost);
        let lost_id = r(&lost).identity;
        let out = b.rm(&[("MOIRA_FAULT", "rm_after_deleting")], &[&lost]);
        assert_eq!(out.status.code(), Some(71), "{}", text(&out.stderr));
        let row = id_of_object(&b, &lost_id);
        std::fs::write(b.entry(&row.id).join("foreign.txt"), "f").unwrap();

        let next = b.rm(&[], &[&other]);
        let err = text(&next.stderr);
        assert_eq!(next.status.code(), Some(0), "{err}");
        assert!(err.contains(&row.id) && err.contains("left as it is"), "{err}");
        assert_eq!(id_of_object(&b, &lost_id).state, TrashState::Deleting);
        for p in ["foreign.txt", "a.txt", "sub/deeper/c.txt"] {
            assert!(b.entry(&row.id).join(p).exists(), "{p}");
        }

        let restore = operator(&b, &[]).args(["trash", "restore", &row.id]).output().unwrap();
        assert!(text(&restore.stderr).contains("MOIRA-E-BUSY"), "{}", text(&restore.stderr));
        b.make_due(&row.id);
        b.make_due(&first);
        let purge = b.purge(&[]);
        assert_eq!(purge.status.code(), Some(0), "{}", text(&purge.stderr));
        assert_eq!(id_of_object(&b, &lost_id).state, TrashState::Deleting);
        assert!(b.entry(&row.id).join("foreign.txt").exists());
        assert!(!b.entry(&first).exists(), "the due `moved` row was purged");
    }
}
