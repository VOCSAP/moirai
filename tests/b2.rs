//! `moira hook` grants rights from what the disk shows between a Pre and its
//! Post. The binary tests run with a cleared environment and the test
//! redirections: every file operation is under a fresh temporary folder, and
//! every link a test creates points inside it and is removed by the test.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{plain_env, real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{Origin, Registry, Revocation, Right};
use moira::windows::{self, State, WindowStore};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
const S2: &str = "22222222-2222-4222-8222-222222222222";

struct Rig {
    sb: Sandbox,
    home: PathBuf,
    _real: RealTrash,
}

fn mk(p: &Path) -> PathBuf {
    std::fs::create_dir_all(p).unwrap();
    p.to_path_buf()
}

fn put(p: &Path, content: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn id_of(p: &Path) -> Identity {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap().identity
}

impl Rig {
    /// A main database, a configuration with one location of each mode, and the
    /// folders it names. Outside them the default mode is `created`.
    fn new() -> Rig {
        let sb = sandbox();
        let rig = Rig { home: sb.root.join("home"), _real: RealTrash::watch(&sb.root), sb };
        Registry::create(&rig.home).unwrap();
        for d in ["touch", "created", "prot", "plain", "scratch"] {
            mk(&rig.sb.root.join(d));
        }
        let at = |d: &str| rig.sb.root.join(d).display().to_string();
        std::fs::write(
            rig.home.join("config.toml"),
            format!(
                "schema = 1\n\
                 [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"tree\"\n\
                 [default]\nmode = \"created\"\ntrash = \"none\"\n",
                at("touch"),
                at("touch_absent"),
                at("created"),
                at("prot")
            ),
        )
        .unwrap();
        common::accept_config(&rig.home);
        rig
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.sb.root.join(rel.replace('/', "\\"))
    }

    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("MOIRA_TEST", "1")
            .env("MOIRA_HOME", &self.home)
            .env("MOIRA_TRASH_ROOT", self.sb.root.join("trash-root"))
            .env("MOIRA_FAULT", "incremental_unbounded");
        c
    }

    fn run(&self, c: &mut Command, stdin: Vec<u8>) -> Output {
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        std::thread::spawn(move || {
            use std::io::Write;
            let _ = pipe.write_all(&stdin);
        });
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        rx.recv_timeout(Duration::from_secs(60)).expect("the process ended").unwrap()
    }

    fn send_at(&self, now: i64, event: &str, payload: &Value) -> Output {
        let mut c = self.command();
        c.args(["hook", event]).env("MOIRA_NOW", now.to_string());
        self.run(&mut c, serde_json::to_vec(payload).unwrap())
    }

    fn send(&self, event: &str, payload: &Value) -> Output {
        self.send_at(real_now(), event, payload)
    }

    fn payload(&self, event: &str, session: &str, tool: &str, id: &str, file: &Path) -> Value {
        let key = if tool == "NotebookEdit" { "notebook_path" } else { "file_path" };
        let mut p = json!({
            "hook_event_name": event,
            "session_id": session,
            "cwd": self.sb.root.to_str(),
            "tool_name": tool,
            "tool_use_id": id,
            "tool_input": {key: file.to_str()},
        });
        if event == "PostToolUse" {
            p["tool_response"] = json!({"type": "create"});
        }
        p
    }

    fn pre_as(&self, session: &str, tool: &str, id: &str, file: &Path) -> Output {
        self.send("PreToolUse", &self.payload("PreToolUse", session, tool, id, file))
    }

    fn post_as(&self, session: &str, tool: &str, id: &str, file: &Path) -> Output {
        self.send("PostToolUse", &self.payload("PostToolUse", session, tool, id, file))
    }

    fn pre(&self, id: &str, file: &Path) -> Output {
        self.pre_as(S1, "Write", id, file)
    }

    fn post(&self, id: &str, file: &Path) -> Output {
        self.post_as(S1, "Write", id, file)
    }

    /// Pre, the write the tool would do, Post.
    fn write_through(&self, id: &str, file: &Path, content: &str) {
        silent(&self.pre(id, file));
        put(file, content);
        silent(&self.post(id, file));
    }

    fn rights(&self) -> Vec<Right> {
        Registry::open(&self.home).unwrap().rights().unwrap()
    }

    fn right_paths(&self) -> Vec<String> {
        let mut v: Vec<String> = self.rights().into_iter().map(|r| r.path).collect();
        v.sort();
        v
    }

    fn rm(&self, session: &str, cwd: &Path, target: &Path) -> Output {
        let mut c = self.command();
        c.args(["rm"]).arg(target).env("CLAUDE_CODE_SESSION_ID", session).current_dir(cwd);
        self.run(&mut c, vec![])
    }

    fn rm_ok(&self, session: &str, cwd: &Path, target: &Path) {
        let out = self.rm(session, cwd, target);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!target.exists(), "{} is still there", target.display());
    }

    fn rm_refused(&self, session: &str, cwd: &Path, target: &Path) {
        let out = self.rm(session, cwd, target);
        assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(target.exists(), "{} was removed", target.display());
    }

    fn windows_state(&self, session: &str, id: &str) -> Option<State> {
        if !windows::file_in(&self.home).is_file() {
            return None;
        }
        WindowStore::open(&self.home).unwrap().window(session, id, real_now()).unwrap().map(|w| w.state)
    }

    /// The database file and what its log holds: any reader leaves an empty log behind.
    fn main_db(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
    }

    /// Puts the main database back one schema, as it is after a binary with a newer one is installed.
    /// With `repairable` the last migration can run again; without it, it fails midway.
    fn age(&self, repairable: bool) {
        let conn = rusqlite::Connection::open(self.home.join("moira.db")).unwrap();
        if repairable {
            conn.execute_batch("DROP TABLE rm_refusals;").unwrap();
        }
        conn.pragma_update(None, "user_version", Registry::latest_schema() - 1).unwrap();
    }

    /// Replaces the main database by an empty file, with no log beside it.
    fn empty_the_database(&self) {
        for name in ["moira.db-wal", "moira.db-shm"] {
            let _ = std::fs::remove_file(self.home.join(name));
        }
        std::fs::write(self.home.join("moira.db"), b"").unwrap();
    }

    /// The schema and the number of rights, read without migrating.
    fn schema_and_rights(&self) -> (i64, i64) {
        let conn = rusqlite::Connection::open_with_flags(self.home.join("moira.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let version = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        (version, conn.query_row("SELECT count(*) FROM rights", [], |r| r.get(0)).unwrap())
    }
}

fn quiet(out: &Output) -> Vec<String> {
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    String::from_utf8_lossy(&out.stderr).lines().map(str::to_string).collect()
}

fn silent(out: &Output) {
    assert_eq!(quiet(out), Vec::<String>::new());
}

fn one_line(out: &Output) {
    let lines = quiet(out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(!lines[0].chars().any(|c| c.is_control()), "{:?}", lines[0]);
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

fn repo(p: &Path) -> PathBuf {
    mk(p);
    git(p, &["init", "-q"]);
    git(p, &["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"]);
    p.to_path_buf()
}

struct Link(PathBuf);

impl Link {
    fn junction(link: &Path, target: &Path) -> Link {
        let out = Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        Link(link.to_path_buf())
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

// ------------------------------------------------------------------ creation

#[test]
fn a_created_folder_chain_is_granted_at_its_highest_folder_and_rm_removes_it() {
    let rig = Rig::new();
    let file = rig.at("plain/a/b/c/f.txt");
    rig.write_through("t1", &file, "x");
    assert_eq!(rig.right_paths(), [rig.at("plain/a").to_str().unwrap()]);
    let right = &rig.rights()[0];
    assert_eq!((right.origin, right.scope.as_str()), (Origin::Hook, format!("session:{S1}").as_str()));
    assert_eq!(right.expires_at - right.created_at, 86_400);
    assert_eq!(right.created_at, right.last_seen_at);
    assert_eq!(rig.windows_state(S1, "t1"), Some(State::Closed));
    rig.rm_ok(S1, &rig.sb.root, &rig.at("plain/a"));
}

#[test]
fn the_same_holds_in_a_git_repository_and_the_right_is_the_scope_of_the_repository() {
    let rig = Rig::new();
    let main = repo(&rig.at("work/repo"));
    let file = main.join("fresh").join("deep").join("f.txt");
    let mut pre = rig.payload("PreToolUse", S1, "Write", "t1", &file);
    pre["cwd"] = json!(main.to_str());
    silent(&rig.send("PreToolUse", &pre));
    put(&file, "x");
    let mut post = rig.payload("PostToolUse", S1, "Write", "t1", &file);
    post["cwd"] = json!(main.to_str());
    silent(&rig.send("PostToolUse", &post));
    let rights = rig.rights();
    assert_eq!(rights.len(), 1);
    assert!(rights[0].scope.starts_with("repo:"), "{}", rights[0].scope);
    assert_eq!(rights[0].path, main.join("fresh").to_str().unwrap());
    rig.rm_ok(S1, &main, &main.join("fresh"));
}

#[test]
fn a_session_first_recorded_by_rm_in_another_folder_keeps_that_scope_for_the_right() {
    let rig = Rig::new();
    let main = repo(&rig.at("work/repo"));
    let out = rig.rm(S1, &rig.at("plain"), &rig.at("plain/nothing"));
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(Registry::open(&rig.home).unwrap().session(S1).unwrap().unwrap().scope, format!("session:{S1}"));
    let file = main.join("fresh").join("f.txt");
    let mut pre = rig.payload("PreToolUse", S1, "Write", "t1", &file);
    pre["cwd"] = json!(main.to_str());
    silent(&rig.send("PreToolUse", &pre));
    put(&file, "x");
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"type": "create"});
    silent(&rig.send("PostToolUse", &post));
    assert_eq!(rig.rights()[0].scope, format!("session:{S1}"));
    rig.rm_ok(S1, &main, &main.join("fresh"));
}

#[test]
fn the_first_event_of_a_session_commits_it_before_granting() {
    let rig = Rig::new();
    assert!(Registry::open(&rig.home).unwrap().session(S2).unwrap().is_none());
    let file = rig.at("plain/n/f.txt");
    silent(&rig.pre_as(S2, "Write", "t1", &file));
    assert!(Registry::open(&rig.home).unwrap().session(S2).unwrap().is_none(), "a Pre commits nothing");
    put(&file, "x");
    silent(&rig.post_as(S2, "Write", "t1", &file));
    assert_eq!(Registry::open(&rig.home).unwrap().session(S2).unwrap().unwrap().scope, rig.rights()[0].scope);
}

#[test]
fn two_sessions_creating_the_same_folder_only_the_one_whose_pre_saw_it_absent_is_granted() {
    let rig = Rig::new();
    let file = rig.at("plain/shared/f.txt");
    silent(&rig.pre_as(S1, "Write", "t1", &file));
    put(&file, "x");
    silent(&rig.pre_as(S2, "Write", "t2", &file));
    silent(&rig.post_as(S1, "Write", "t1", &file));
    silent(&rig.post_as(S2, "Write", "t2", &file));
    let rights = rig.rights();
    assert_eq!(rights.len(), 1);
    assert_eq!(rights[0].scope, format!("session:{S1}"));
}

#[test]
fn a_folder_created_then_deleted_before_the_post_grants_nothing() {
    let rig = Rig::new();
    let file = rig.at("plain/gone/f.txt");
    silent(&rig.pre("t1", &file));
    put(&file, "x");
    std::fs::remove_dir_all(rig.at("plain/gone")).unwrap();
    silent(&rig.post("t1", &file));
    assert!(rig.rights().is_empty());
}

#[test]
fn a_long_path_and_a_path_with_a_control_character_are_handled_and_stay_on_one_line() {
    let rig = Rig::new();
    let mut file = rig.at("plain");
    for n in 0..9 {
        file = file.join(format!("{n}{}", "d".repeat(39)));
    }
    let file = file.join("f.txt");
    assert!(file.to_str().unwrap().len() > 300);
    rig.write_through("t1", &file, "x");
    assert_eq!(rig.right_paths().len(), 1);
    let bad = format!("{}\\plain\\bad\u{7}name.txt", rig.sb.root.display());
    one_line(&rig.pre("t2", Path::new(&bad)));
    assert_eq!(rig.windows_state(S1, "t2"), None);
}

// ------------------------------------------------------------- forged events

#[test]
fn forged_or_unreliable_events_grant_nothing_and_rm_stays_refused() {
    let rig = Rig::new();
    type Scenario = Box<dyn Fn(&Rig, &str, &Path)>;
    let cases: Vec<(&str, Scenario)> = vec![
        ("pre and post with nothing on the disk", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            silent(&r.post(id, f));
        })),
        ("post without a pre", Box::new(|r, id, f| {
            put(f, "x");
            silent(&r.post(id, f));
        })),
        ("replayed post", Box::new(|r, id, f| {
            r.write_through(id, f, "x");
            assert_eq!(r.rights().len(), 1);
            rusqlite::Connection::open(r.home.join("moira.db")).unwrap().execute("DELETE FROM rights", []).unwrap();
            silent(&r.post(id, f));
        })),
        ("window made uncertain by a batch", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            put(f, "x");
            let mut batch = json!({"hook_event_name": "PostToolBatch", "session_id": S1, "cwd": r.sb.root.to_str()});
            batch["tool_calls"] = json!([{"tool_use_id": id}]);
            silent(&r.send("PostToolBatch", &batch));
            silent(&r.post(id, f));
        })),
        ("window made uncertain by Stop", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            put(f, "x");
            let stop = json!({"hook_event_name": "Stop", "session_id": S1, "cwd": r.sb.root.to_str()});
            silent(&r.send("Stop", &stop));
            silent(&r.post(id, f));
        })),
        ("window past its time to live", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            put(f, "x");
            silent(&r.send_at(real_now() + 700, "PostToolUse", &r.payload("PostToolUse", S1, "Write", id, f)));
        })),
        ("PostToolUseFailure", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            put(f, "x");
            silent(&r.send("PostToolUseFailure", &r.payload("PostToolUseFailure", S1, "Write", id, f)));
        })),
        ("NotebookEdit response with an error", Box::new(|r, id, f| {
            silent(&r.pre_as(S1, "NotebookEdit", id, f));
            put(f, "x");
            let mut post = r.payload("PostToolUse", S1, "NotebookEdit", id, f);
            post["tool_response"] = json!({"error": "cell not found"});
            silent(&r.send("PostToolUse", &post));
        })),
        ("post of another tool than its pre", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            put(f, "x");
            one_line(&r.post_as(S1, "Edit", id, f));
        })),
        ("post of another agent than its pre", Box::new(|r, id, f| {
            silent(&r.pre(id, f));
            put(f, "x");
            let mut post = r.payload("PostToolUse", S1, "Write", id, f);
            post["agent_id"] = json!("agent-9");
            one_line(&r.send("PostToolUse", &post));
        })),
    ];
    for (n, (name, run)) in cases.iter().enumerate() {
        let folder = rig.at(&format!("plain/c{n}"));
        run(&rig, &format!("t{n}"), &folder.join("f.txt"));
        assert!(rig.rights().is_empty(), "{name}: {:?}", rig.right_paths());
        if folder.exists() {
            rig.rm_refused(S1, &rig.sb.root, &folder);
        }
    }
}

#[test]
fn a_folder_moved_into_place_between_the_pre_and_the_post_is_not_a_creation() {
    let rig = Rig::new();
    for (n, zone) in ["plain", "touch", "created"].iter().enumerate() {
        let made = mk(&rig.at(&format!("scratch/m{n}")));
        put(&made.join("f.txt"), "x");
        std::thread::sleep(Duration::from_millis(60));
        let target = rig.at(&format!("{zone}/moved{n}/f.txt"));
        let now = real_now() + 10;
        let id = format!("t{n}");
        silent(&rig.send_at(now, "PreToolUse", &rig.payload("PreToolUse", S1, "Write", &id, &target)));
        std::fs::rename(&made, rig.at(&format!("{zone}/moved{n}"))).unwrap();
        silent(&rig.send_at(now + 1, "PostToolUse", &rig.payload("PostToolUse", S1, "Write", &id, &target)));
        assert!(rig.rights().is_empty(), "{zone}");
        rig.rm_refused(S1, &rig.sb.root, &rig.at(&format!("{zone}/moved{n}")));
    }
}

// ------------------------------------------------------------ location rules

#[test]
fn in_a_touched_location_a_write_grants_the_folder_that_holds_the_file_and_never_the_root() {
    let rig = Rig::new();
    for f in ["touch/D/f.txt", "touch/D/a/f.txt", "touch/f.txt"] {
        put(&rig.at(f), "before");
    }
    for (n, f) in ["touch/D/f.txt", "touch/D/a/f.txt", "touch/f.txt"].iter().enumerate() {
        rig.write_through(&format!("m{n}"), &rig.at(f), "a longer content than before");
    }
    rig.write_through("c", &rig.at("touch/N/f.txt"), "x");
    rig.write_through("c2", &rig.at("touch/P/q/f.txt"), "x");
    let mut expected: Vec<String> = ["touch/D", "touch/D/a", "touch/N", "touch/P"]
        .iter()
        .map(|p| rig.at(p).to_str().unwrap().to_string())
        .collect();
    expected.sort();
    assert_eq!(rig.right_paths(), expected);
}

#[test]
fn the_edit_tools_that_replace_or_rewrite_a_file_count_as_a_modification() {
    let rig = Rig::new();
    for (tool, dir, key) in [("Edit", "E", "file_path"), ("MultiEdit", "M", "file_path"), ("NotebookEdit", "N", "notebook_path")] {
        let f = rig.at(&format!("touch/{dir}/f.txt"));
        put(&f, "before");
        let mut pre = rig.payload("PreToolUse", S1, tool, dir, &f);
        pre["tool_input"] = json!({key: f.to_str()});
        silent(&rig.send("PreToolUse", &pre));
        let temp = rig.at(&format!("touch/{dir}/f.tmp"));
        put(&temp, "before");
        std::fs::rename(&temp, &f).unwrap();
        let mut post = pre.clone();
        post["hook_event_name"] = json!("PostToolUse");
        silent(&rig.send("PostToolUse", &post));
    }
    assert_eq!(rig.right_paths().len(), 3);
}

#[test]
fn in_a_created_location_a_modification_grants_nothing_and_a_creation_grants_the_new_folder() {
    let rig = Rig::new();
    put(&rig.at("created/D/f.txt"), "before");
    rig.write_through("m", &rig.at("created/D/f.txt"), "a longer content than before");
    rig.write_through("r", &rig.at("created/root.txt"), "x");
    assert!(rig.rights().is_empty());
    rig.write_through("c", &rig.at("created/N/f.txt"), "x");
    assert_eq!(rig.right_paths(), [rig.at("created/N").to_str().unwrap()]);
}

#[test]
fn a_protected_location_grants_nothing_and_neither_do_the_moira_folders() {
    let rig = Rig::new();
    put(&rig.at("prot/D/f.txt"), "before");
    rig.write_through("m", &rig.at("prot/D/f.txt"), "a longer content than before");
    rig.write_through("c", &rig.at("prot/N/f.txt"), "x");
    let inside = rig.home.join("sub").join("f.txt");
    assert_eq!(rig.pre("h", &inside).status.code(), Some(2), "the guard refuses the Pre");
    put(&inside, "x");
    assert_eq!(rig.post("h", &inside).status.code(), Some(0));
    assert!(rig.rights().is_empty());
}

#[test]
fn the_root_of_a_location_is_never_the_unit_even_when_the_write_creates_it() {
    let rig = Rig::new();
    rig.write_through("t", &rig.at("touch_absent/f.txt"), "x");
    assert!(rig.rights().is_empty());
    assert!(rig.at("touch_absent").is_dir());
}

#[test]
fn a_path_under_a_revocation_grants_nothing() {
    let rig = Rig::new();
    put(&rig.at("touch/R/f.txt"), "before");
    put(&rig.at("touch/R/s/f.txt"), "before");
    let mut reg = Registry::open(&rig.home).unwrap();
    reg.put_revocation(&Revocation {
        identity: id_of(&rig.at("touch/R")),
        path: rig.at("touch/R").to_str().unwrap().to_string(),
        scope: format!("session:{S2}"),
        reason: "moved".into(),
        created_at: real_now(),
    })
    .unwrap();
    drop(reg);
    rig.write_through("a", &rig.at("touch/R/f.txt"), "a longer content than before");
    rig.write_through("b", &rig.at("touch/R/s/f.txt"), "a longer content than before");
    rig.write_through("c", &rig.at("touch/R/new/f.txt"), "x");
    assert!(rig.rights().is_empty());
}

#[test]
fn an_existing_right_is_never_granted_again_whatever_its_state() {
    let rig = Rig::new();
    let valid = (rig.at("touch/V"), real_now() + 3_600);
    let expired = (rig.at("touch/X"), 6_000);
    let mut reg = Registry::open(&rig.home).unwrap();
    let mut before = Vec::new();
    for (dir, expires_at) in [&valid, &expired] {
        put(&dir.join("f.txt"), "before");
        let r = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: format!("session:{S1}"),
            origin: Origin::Mktemp,
            created_at: 5_000,
            last_seen_at: 5_000,
            expires_at: *expires_at,
            moved_in_floor: None,
        };
        reg.put_right(&r).unwrap();
        before.push(r);
    }
    drop(reg);
    rig.write_through("a", &valid.0.join("f.txt"), "a longer content than before");
    rig.write_through("b", &expired.0.join("f.txt"), "a longer content than before");
    let mut after = rig.rights();
    after.sort_by(|a, b| a.path.cmp(&b.path));
    before.sort_by(|a, b| a.path.cmp(&b.path));
    let renewal = |rights: &mut Vec<Right>| {
        let v = rights.iter_mut().find(|r| r.path.ends_with("\\V")).unwrap();
        (v.last_seen_at, v.expires_at) = (0, 0);
    };
    assert!(after.iter().find(|r| r.path.ends_with("\\V")).unwrap().expires_at > valid.1, "a valid row is renewed");
    renewal(&mut after);
    renewal(&mut before);
    assert_eq!(after, before);
}

// ----------------------------------------------------------------- fail closed

#[test]
fn a_post_that_grants_nothing_does_not_write_the_main_database() {
    let rig = Rig::new();
    put(&rig.at("plain/D/f.txt"), "before");
    let before = rig.main_db();
    silent(&rig.pre("t1", &rig.at("plain/nothing/f.txt")));
    silent(&rig.post("t1", &rig.at("plain/nothing/f.txt")));
    assert_eq!(rig.main_db(), before, "no change");
    rig.write_through("t2", &rig.at("plain/D/f.txt"), "a longer content than before");
    assert_eq!(rig.main_db(), before, "a change the mode does not reward");
    assert!(rig.rights().is_empty());
}

#[test]
fn a_post_that_observed_a_write_migrates_an_older_database_and_grants() {
    let rig = Rig::new();
    rig.age(true);
    let file = rig.at("plain/a/b/f.txt");
    silent(&rig.pre("t1", &file));
    assert_eq!(rig.schema_and_rights().0, Registry::latest_schema() - 1, "the Pre leaves the database alone");
    put(&file, "x");
    silent(&rig.post("t1", &file));
    assert_eq!(rig.schema_and_rights(), (Registry::latest_schema(), 1));
    assert_eq!(rig.right_paths(), [rig.at("plain/a").to_str().unwrap()]);
}

#[test]
fn a_post_that_observed_no_write_leaves_an_older_database_as_it_is() {
    let rig = Rig::new();
    put(&rig.at("plain/D/f.txt"), "before");
    rig.age(true);
    let before = rig.main_db();
    silent(&rig.pre("t1", &rig.at("plain/D/f.txt")));
    silent(&rig.post("t1", &rig.at("plain/D/f.txt")));
    assert_eq!(rig.main_db(), before);
    assert_eq!(rig.schema_and_rights(), (Registry::latest_schema() - 1, 0));
}

#[test]
fn a_migration_that_fails_midway_grants_nothing_and_leaves_the_older_schema_whole() {
    let rig = Rig::new();
    rig.age(false);
    let file = rig.at("plain/a/f.txt");
    silent(&rig.pre("t1", &file));
    put(&file, "x");
    one_line(&rig.post("t1", &file));
    assert_eq!(rig.schema_and_rights(), (Registry::latest_schema() - 1, 0));
    assert_eq!(rig.windows_state(S1, "t1"), Some(State::Closed));
}

#[test]
fn a_post_that_observed_a_write_does_not_recreate_an_empty_database() {
    let rig = Rig::new();
    rig.empty_the_database();
    let file = rig.at("plain/a/b/f.txt");
    silent(&rig.pre("t1", &file));
    put(&file, "x");
    one_line(&rig.post("t1", &file));
    assert_eq!(std::fs::metadata(rig.home.join("moira.db")).unwrap().len(), 0);
    assert_eq!(rig.windows_state(S1, "t1"), Some(State::Closed));
}

#[test]
fn two_posts_migrating_at_once_migrate_once_and_both_grant() {
    let rig = Rig::new();
    rig.age(true);
    let files = [(S1, "t1", rig.at("plain/a/f.txt")), (S2, "t2", rig.at("plain/b/f.txt"))];
    for (session, id, file) in &files {
        silent(&rig.pre_as(session, "Write", id, file));
        put(file, "x");
    }
    let children: Vec<_> = files
        .iter()
        .map(|(session, id, file)| {
            let mut c = rig.command();
            c.args(["hook", "PostToolUse"]).env("MOIRA_NOW", real_now().to_string());
            c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = c.spawn().unwrap();
            let payload = rig.payload("PostToolUse", session, "Write", id, file);
            std::io::Write::write_all(&mut child.stdin.take().unwrap(), &serde_json::to_vec(&payload).unwrap()).unwrap();
            child
        })
        .collect();
    for child in children {
        silent(&child.wait_with_output().unwrap());
    }
    assert_eq!(rig.schema_and_rights(), (Registry::latest_schema(), 2));
}

#[test]
fn the_window_is_closed_before_the_right_is_written() {
    let rig = Rig::new();
    let file = rig.at("plain/n/f.txt");
    silent(&rig.pre("t1", &file));
    put(&file, "x");
    let db = rig.home.join("moira.db");
    let writable = std::fs::metadata(&db).unwrap().permissions();
    let mut locked = writable.clone();
    locked.set_readonly(true);
    std::fs::set_permissions(&db, locked).unwrap();
    let out = rig.post("t1", &file);
    std::fs::set_permissions(&db, writable).unwrap();
    one_line(&out);
    assert_eq!(rig.windows_state(S1, "t1"), Some(State::Closed));
    assert!(rig.rights().is_empty());
}

#[test]
fn an_unusable_environment_grants_nothing_with_one_line_and_exit_zero() {
    type Break = Box<dyn Fn(&Rig)>;
    let cases: Vec<(&str, Break)> = vec![
        ("invalid configuration", Box::new(|r| std::fs::write(r.home.join("config.toml"), "not = [valid").unwrap())),
        ("missing database", Box::new(|r| {
            for s in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(r.home.join(format!("moira.db{s}")));
            }
        })),
        ("clock behind the recorded one", Box::new(|r| {
            Registry::open(&r.home).unwrap().reset_clock(real_now() + 100_000, 86_400).unwrap();
        })),
    ];
    for (name, spoil) in cases {
        let rig = Rig::new();
        let file = rig.at("plain/n/f.txt");
        silent(&rig.pre("t1", &file));
        put(&file, "x");
        spoil(&rig);
        one_line(&rig.post("t1", &file));
        if rig.home.join("moira.db").is_file() {
            assert!(rig.rights().is_empty(), "{name}");
        }
    }
}

#[test]
fn a_scope_that_cannot_be_resolved_grants_nothing() {
    let rig = Rig::new();
    let bad = mk(&rig.at("plain/badrepo"));
    mk(&bad.join(".git"));
    let file = bad.join("n").join("f.txt");
    let mut pre = rig.payload("PreToolUse", S1, "Write", "t1", &file);
    pre["cwd"] = json!(bad.to_str());
    silent(&rig.send("PreToolUse", &pre));
    put(&file, "x");
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    one_line(&rig.send("PostToolUse", &post));
    assert!(rig.rights().is_empty());
    assert!(Registry::open(&rig.home).unwrap().session(S1).unwrap().is_none());
}

#[test]
fn a_junction_on_the_path_or_in_place_of_the_new_folder_grants_nothing() {
    let rig = Rig::new();
    let real = mk(&rig.at("plain/real"));
    let _through = Link::junction(&rig.at("plain/through"), &real);
    one_line(&rig.pre("t1", &rig.at("plain/through/n/f.txt")));
    assert_eq!(rig.windows_state(S1, "t1"), None);

    let file = rig.at("plain/swapped/f.txt");
    silent(&rig.pre("t2", &file));
    let _swapped = Link::junction(&rig.at("plain/swapped"), &real);
    one_line(&rig.post("t2", &file));
    assert!(rig.rights().is_empty());
}

#[test]
fn a_path_or_a_folder_that_is_not_canonical_grants_nothing() {
    let rig = Rig::new();
    let root = rig.sb.root.display().to_string();
    for (n, bad) in [
        "f.txt".to_string(),
        format!(r"{root}\plain\a\..\n\f.txt"),
        format!(r"{root}\plain\.\n\f.txt"),
        format!(r"\\?\{root}\plain\n\f.txt"),
        format!(r"{root}\plain\n\f."),
        format!("{root}/plain/n/f.txt"),
        format!(r"{root}\plain\\n\f.txt"),
    ]
    .iter()
    .enumerate()
    {
        one_line(&rig.pre(&format!("p{n}"), Path::new(bad)));
        assert_eq!(rig.windows_state(S1, &format!("p{n}")), None, "{bad}");
    }

    let file = rig.at("plain/n/f.txt");
    let mut pre = rig.payload("PreToolUse", S1, "Write", "t1", &file);
    pre["cwd"] = json!(format!(r"{root}\plain\."));
    silent(&rig.send("PreToolUse", &pre));
    put(&file, "x");
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    one_line(&rig.send("PostToolUse", &post));
    assert!(rig.rights().is_empty());
}

// ------------------------------------------------------------------ the origin

#[test]
fn a_hook_row_is_listed_by_ls_removable_by_rm_and_ignored_by_purge() {
    let rig = Rig::new();
    let dir = mk(&rig.at("plain/hk"));
    put(&dir.join("f.txt"), "x");
    Registry::open(&rig.home)
        .unwrap()
        .put_right(&Right {
            identity: id_of(&dir),
            path: dir.to_str().unwrap().to_string(),
            scope: format!("session:{S1}"),
            origin: Origin::Hook,
            created_at: real_now(),
            last_seen_at: real_now(),
            expires_at: real_now() + 3_600,
            moved_in_floor: None,
        })
        .unwrap();
    let ls = |args: &[&str]| {
        let mut c = rig.command();
        c.args(args).env("CLAUDE_CODE_SESSION_ID", S1).current_dir(&rig.sb.root);
        let out = rig.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(ls(&["ls"]).contains("\thook\t"));
    assert!(ls(&["ls", "--json"]).contains("\"origin\":\"hook\""));
    ls(&["purge"]);
    rig.rm_ok(S1, &rig.sb.root, &dir);
}

// ------------------------------------------------- audit corrections

#[test]
fn a_creation_right_refuses_a_folder_moved_in_afterwards_and_a_modification_right_carries_no_floor() {
    let rig = Rig::new();
    let victim = mk(&rig.at("scratch/victim"));
    put(&victim.join("precious.txt"), "x");
    std::thread::sleep(Duration::from_millis(60));
    rig.write_through("c", &rig.at("touch/N/f.txt"), "x");
    let right = rig.rights().remove(0);
    assert!(right.moved_in_floor.is_some_and(|f| f > 0));
    std::fs::rename(&victim, rig.at("touch/N/victim")).unwrap();
    rig.rm_refused(S1, &rig.sb.root, &rig.at("touch/N"));
    assert!(rig.at("touch/N/victim/precious.txt").exists());

    put(&rig.at("touch/M/f.txt"), "before");
    rig.write_through("m", &rig.at("touch/M/f.txt"), "a longer content than before");
    let kept = rig.rights().into_iter().find(|r| r.path.ends_with("\\M")).unwrap();
    assert_eq!(kept.moved_in_floor, None);
}

#[test]
fn a_creation_right_still_removes_what_was_made_under_it() {
    let rig = Rig::new();
    rig.write_through("c", &rig.at("touch/N/a/f.txt"), "x");
    put(&rig.at("touch/N/later/g.txt"), "y");
    rig.rm_ok(S1, &rig.sb.root, &rig.at("touch/N"));
}

#[test]
fn the_root_of_a_worktree_is_never_granted_by_a_modification_and_rm_refuses_its_git_file() {
    let rig = Rig::new();
    let main = repo(&rig.at("work/repo"));
    let wt = rig.at("touch/wt");
    git(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]);
    assert!(wt.join(".git").is_file());
    rig.write_through("w", &wt.join("README.txt"), "x");
    assert!(rig.rights().is_empty());

    Registry::open(&rig.home)
        .unwrap()
        .put_right(&Right {
            identity: id_of(&wt),
            path: wt.to_str().unwrap().to_string(),
            scope: format!("session:{S1}"),
            origin: Origin::Grant,
            created_at: real_now() + 5,
            last_seen_at: real_now() + 5,
            expires_at: real_now() + 3_600,
            moved_in_floor: None,
        })
        .unwrap();
    rig.rm_refused(S1, &rig.sb.root, &wt);
}

#[test]
fn a_folder_replaced_during_the_window_grants_nothing_even_for_an_existing_file() {
    let rig = Rig::new();
    let file = rig.at("touch/D/f.txt");
    put(&file, "before");
    silent(&rig.pre("t1", &file));
    std::fs::rename(rig.at("touch/D"), rig.at("scratch/D.old")).unwrap();
    put(&file, "a longer content than before");
    one_line(&rig.post("t1", &file));
    assert!(rig.rights().is_empty());
}

#[test]
fn a_folder_another_process_made_without_the_declared_file_is_not_attributed() {
    let rig = Rig::new();
    let file = rig.at("plain/other/f.txt");
    silent(&rig.pre("t1", &file));
    put(&rig.at("plain/other/g.txt"), "x");
    silent(&rig.post("t1", &file));
    assert!(rig.rights().is_empty());
}

#[test]
fn an_unchanged_existing_file_in_a_touched_location_grants_nothing_and_rm_stays_refused() {
    let rig = Rig::new();
    let file = rig.at("touch/D/f.txt");
    put(&file, "before");
    silent(&rig.pre("t1", &file));
    silent(&rig.post("t1", &file));
    assert!(rig.rights().is_empty());
    rig.rm_refused(S1, &rig.sb.root, &rig.at("touch/D"));
}

/// Pre, a rewrite of `touch/D/f.txt`, Post, as session S2 with `cwd`.
fn rewrite_as_s2(rig: &Rig, cwd: &Path) {
    let f = rig.at("touch/D/f.txt");
    let mut pre = rig.payload("PreToolUse", S2, "Write", "t1", &f);
    pre["cwd"] = json!(cwd.to_str());
    silent(&rig.send("PreToolUse", &pre));
    put(&f, "a longer content than before, and again");
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"type": "update"});
    silent(&rig.send("PostToolUse", &post));
}

fn session_recorded(rig: &Rig, session: &str) -> bool {
    Registry::open(&rig.home).unwrap().session(session).unwrap().is_some()
}

#[test]
fn a_post_that_would_find_the_right_already_there_writes_nothing() {
    let rig = Rig::new();
    let d = rig.at("touch/D");
    put(&d.join("f.txt"), "before");
    let existing = Right {
        identity: id_of(&d),
        path: d.to_str().unwrap().to_string(),
        scope: format!("session:{S2}"),
        origin: Origin::Grant,
        created_at: 5,
        last_seen_at: 5,
        expires_at: 6,
        moved_in_floor: None,
    };
    Registry::open(&rig.home).unwrap().put_right(&existing).unwrap();
    let before = rig.main_db();
    rewrite_as_s2(&rig, &rig.sb.root);
    assert_eq!(rig.main_db(), before);
    assert!(!session_recorded(&rig, S2));
    assert_eq!(rig.rights(), [existing]);
}

#[test]
fn a_post_for_a_folder_above_the_repository_of_its_unrecorded_scope_writes_nothing() {
    let rig = Rig::new();
    put(&rig.at("touch/D/f.txt"), "before");
    let inner = repo(&rig.at("touch/D/repo"));
    let before = rig.main_db();
    rewrite_as_s2(&rig, &inner);
    assert_eq!(rig.main_db(), before);
    assert!(!session_recorded(&rig, S2));
    assert!(rig.rights().is_empty());
}

#[test]
fn the_control_of_the_two_tests_above_is_a_post_that_does_grant_and_records_the_session() {
    let rig = Rig::new();
    put(&rig.at("touch/D/f.txt"), "before");
    rewrite_as_s2(&rig, &rig.sb.root);
    assert_eq!(rig.right_paths(), [rig.at("touch/D").to_str().unwrap()]);
    assert!(session_recorded(&rig, S2));
}
