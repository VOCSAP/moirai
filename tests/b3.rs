//! `moira hook` renews the rights that cover a file moira saw change between a
//! Pre and its Post. The binary tests run with a cleared environment and the
//! test redirections: every file operation is under a fresh temporary folder,
//! and every link a test creates points inside it and is removed by the test.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{plain_env, real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{Origin, Registry, Revocation, Right};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
const S2: &str = "22222222-2222-4222-8222-222222222222";
const DAY: i64 = 86_400;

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

fn scope_of(session: &str) -> String {
    format!("session:{session}")
}

impl Rig {
    /// A main database and a configuration with a `touched` location, a
    /// `created` one and a `protected` one. Elsewhere the default is `created`.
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
                 [[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"tree\"\n\
                 [default]\nmode = \"created\"\ntrash = \"none\"\n\
                 [rights]\nrenew_grant = true\n",
                at("touch"),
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

    fn command(&self, now: i64) -> Command {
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
            .env("MOIRA_FAULT", "incremental_unbounded")
            .env("MOIRA_NOW", now.to_string());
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
        let mut c = self.command(now);
        c.args(["hook", event]);
        self.run(&mut c, serde_json::to_vec(payload).unwrap())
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

    fn pre_at(&self, now: i64, session: &str, id: &str, file: &Path) -> Output {
        self.send_at(now, "PreToolUse", &self.payload("PreToolUse", session, "Write", id, file))
    }

    fn post_at(&self, now: i64, session: &str, id: &str, file: &Path) -> Output {
        self.send_at(now, "PostToolUse", &self.payload("PostToolUse", session, "Write", id, file))
    }

    /// Pre, the write the tool would do, Post, all at `now`.
    fn write_as_at(&self, now: i64, session: &str, id: &str, file: &Path, content: &str) {
        silent(&self.pre_at(now, session, id, file));
        put(file, content);
        silent(&self.post_at(now, session, id, file));
    }

    fn write_at(&self, now: i64, id: &str, file: &Path, content: &str) {
        self.write_as_at(now, S1, id, file, content);
    }

    fn seed(&self, dir: &Path, scope: &str, origin: Origin, expires_at: i64) -> Right {
        mk(dir);
        let right = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: scope.to_string(),
            origin,
            created_at: 5_000,
            last_seen_at: 5_000,
            expires_at,
            moved_in_floor: None,
        };
        Registry::open(&self.home).unwrap().put_right(&right).unwrap();
        right
    }

    fn rights(&self) -> Vec<Right> {
        Registry::open(&self.home).unwrap().rights().unwrap()
    }

    fn right(&self, dir: &Path, scope: &str) -> Right {
        let id = id_of(dir);
        self.rights().into_iter().find(|r| r.identity == id && r.scope == scope).expect("the right is there")
    }

    fn revoke(&self, dir: &Path, scope: &str) {
        Registry::open(&self.home)
            .unwrap()
            .put_revocation(&Revocation {
                identity: id_of(dir),
                path: dir.to_str().unwrap().to_string(),
                scope: scope.to_string(),
                reason: "moved".into(),
                created_at: 5_000,
            })
            .unwrap();
    }

    fn cli(&self, now: i64, session: &str, cwd: &Path, args: &[&str]) -> Output {
        let mut c = self.command(now);
        c.args(args).env("CLAUDE_CODE_SESSION_ID", session).current_dir(cwd);
        self.run(&mut c, vec![])
    }

    fn rm_ok_at(&self, now: i64, target: &Path) {
        let out = self.cli(now, S1, &self.sb.root, &["rm", target.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(!target.exists(), "{} is still there", target.display());
    }

    fn rm_refused_at(&self, now: i64, target: &Path) {
        let out = self.cli(now, S1, &self.sb.root, &["rm", target.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(target.exists(), "{} was removed", target.display());
    }

    /// The database file and what its log holds: any reader leaves an empty log behind.
    fn main_db(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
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

// --------------------------------------------------------------------- renewal

#[test]
fn a_measured_write_renews_every_valid_right_of_the_scope_on_the_folder_chain() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    let d = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Mktemp, t + 3_600);
    let a = rig.seed(&rig.at("touch/D/a"), &scope_of(S1), Origin::Grant, t + 600);
    let b = rig.seed(&rig.at("touch/D/a/b"), &scope_of(S1), Origin::Hook, t + 60);
    let unrelated = rig.seed(&rig.at("touch/U"), &scope_of(S1), Origin::Grant, t + 3_600);
    let other = rig.seed(&rig.at("touch/D/a"), &scope_of(S2), Origin::Grant, t + 3_600);
    let sibling = rig.seed(&rig.at("touch/D/z"), &scope_of(S1), Origin::Grant, t + 3_600);

    rig.write_at(t, "w1", &rig.at("touch/D/a/b/f.txt"), "x");

    for before in [&d, &a, &b] {
        let after = rig.right(Path::new(&before.path), &before.scope);
        assert_eq!(after.expires_at, t + DAY, "{}", before.path);
        assert_eq!(after.last_seen_at, t, "{}", before.path);
        assert_eq!(after.created_at, before.created_at, "{}", before.path);
        assert_eq!((after.origin, after.moved_in_floor), (before.origin, before.moved_in_floor));
    }
    for untouched in [&unrelated, &other, &sibling] {
        assert_eq!(&rig.right(Path::new(&untouched.path), &untouched.scope), untouched, "{}", untouched.path);
    }
    assert_eq!(rig.rights().len(), 6, "a renewal inserts nothing");
}

#[test]
fn a_right_already_valid_for_longer_than_a_day_keeps_its_expiry() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Grant, t + 3 * DAY);
    rig.write_at(t, "w1", &rig.at("touch/D/f.txt"), "x");
    let after = rig.right(&rig.at("touch/D"), &scope_of(S1));
    assert_eq!((after.expires_at, after.last_seen_at), (t + 3 * DAY, t));
}

#[test]
fn a_modification_in_a_created_location_grants_nothing_but_still_renews() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    put(&rig.at("created/D/f.txt"), "before");
    rig.seed(&rig.at("created/D"), &scope_of(S1), Origin::Mktemp, t + 3_600);
    rig.write_at(t, "w1", &rig.at("created/D/f.txt"), "a longer content than before");
    assert_eq!(rig.rights().len(), 1);
    assert_eq!(rig.right(&rig.at("created/D"), &scope_of(S1)).expires_at, t + DAY);
}

#[test]
fn a_file_written_under_a_folder_created_in_the_same_call_renews_the_existing_ancestor_and_grants_the_new_folder_once() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    rig.seed(&rig.at("touch/P"), &scope_of(S1), Origin::Grant, t + 3_600);
    rig.write_at(t, "w1", &rig.at("touch/P/new/deep/f.txt"), "x");
    assert_eq!(rig.right(&rig.at("touch/P"), &scope_of(S1)).expires_at, t + DAY);
    let fresh = rig.right(&rig.at("touch/P/new"), &scope_of(S1));
    assert_eq!((fresh.created_at, fresh.last_seen_at, fresh.expires_at), (t, t, t + DAY));
    assert_eq!(rig.rights().len(), 2);
}

#[test]
fn a_covering_right_of_a_replaced_folder_is_not_renewed() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    put(&rig.at("touch/D/f.txt"), "before");
    let old = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Grant, t + 3_600);
    std::fs::remove_dir_all(rig.at("touch/D")).unwrap();
    put(&rig.at("touch/D/f.txt"), "before");
    assert_ne!(id_of(&rig.at("touch/D")), old.identity);
    rig.write_at(t, "w1", &rig.at("touch/D/f.txt"), "a longer content than before");
    let kept = rig.rights().into_iter().find(|r| r.identity == old.identity).unwrap();
    assert_eq!(kept, old);
}

// ------------------------------------------------------------------------ O13

#[test]
fn an_expired_right_is_never_reactivated_by_a_measured_write() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    let at_the_bound = rig.seed(&rig.at("touch/X"), &scope_of(S1), Origin::Grant, t);
    let past = rig.seed(&rig.at("touch/Y"), &scope_of(S1), Origin::Hook, t - 100);
    let elsewhere = rig.seed(&rig.at("plain/Z"), &scope_of(S1), Origin::Mktemp, t - 1);
    put(&rig.at("touch/X/f.txt"), "before");

    rig.write_at(t, "w1", &rig.at("touch/X/f.txt"), "a longer content than before");
    rig.write_at(t, "w2", &rig.at("touch/Y/g.txt"), "x");
    rig.write_at(t, "w3", &rig.at("touch/X/n/h.txt"), "x");
    rig.write_at(t, "w4", &rig.at("plain/Z/g.txt"), "x");

    for expired in [&at_the_bound, &past, &elsewhere] {
        let rows: Vec<Right> = rig.rights().into_iter().filter(|r| r.identity == expired.identity).collect();
        assert_eq!(rows, std::slice::from_ref(expired), "{}", expired.path);
    }
    for dir in ["touch/X", "touch/Y", "plain/Z"] {
        rig.rm_refused_at(t, &rig.at(dir));
    }
    let ls = rig.cli(t, S1, &rig.sb.root, &["ls"]);
    let listing = String::from_utf8(ls.stdout).unwrap();
    for dir in ["touch\\X", "touch\\Y", "plain\\Z"] {
        let line = listing.lines().find(|l| l.ends_with(dir)).unwrap_or_else(|| panic!("{dir} in {listing}"));
        assert!(line.starts_with("expired\t"), "{line}");
    }
}

// ---------------------------------------------------------- no evidence, no renewal

#[test]
fn nothing_renews_without_a_change_the_hook_measured_itself() {
    let rig = Rig::new();
    type Scenario = Box<dyn Fn(&Rig, &str, &Path, &Right)>;
    let cases: Vec<(&str, Scenario)> = vec![
        ("pre and post with nothing on the disk", Box::new(|r, id, f, _| {
            silent(&r.pre_at(real_now(), S1, id, f));
            silent(&r.post_at(real_now(), S1, id, f));
        })),
        ("an existing file left unchanged", Box::new(|r, id, f, _| {
            put(f, "before");
            silent(&r.pre_at(real_now(), S1, id, f));
            silent(&r.post_at(real_now(), S1, id, f));
        })),
        ("post without a pre", Box::new(|r, id, f, _| {
            put(f, "x");
            silent(&r.post_at(real_now(), S1, id, f));
        })),
        ("replayed post", Box::new(|r, id, f, seeded| {
            r.write_at(real_now(), id, f, "x");
            Registry::open(&r.home).unwrap().put_right(seeded).unwrap();
            silent(&r.post_at(real_now(), S1, id, f));
        })),
        ("window made uncertain by a batch", Box::new(|r, id, f, _| {
            silent(&r.pre_at(real_now(), S1, id, f));
            put(f, "x");
            let mut batch = json!({"hook_event_name": "PostToolBatch", "session_id": S1, "cwd": r.sb.root.to_str()});
            batch["tool_calls"] = json!([{"tool_use_id": id}]);
            silent(&r.send_at(real_now(), "PostToolBatch", &batch));
            silent(&r.post_at(real_now(), S1, id, f));
        })),
        ("window made uncertain by Stop", Box::new(|r, id, f, _| {
            silent(&r.pre_at(real_now(), S1, id, f));
            put(f, "x");
            let stop = json!({"hook_event_name": "Stop", "session_id": S1, "cwd": r.sb.root.to_str()});
            silent(&r.send_at(real_now(), "Stop", &stop));
            silent(&r.post_at(real_now(), S1, id, f));
        })),
        ("window past its time to live", Box::new(|r, id, f, _| {
            silent(&r.pre_at(real_now(), S1, id, f));
            put(f, "x");
            silent(&r.post_at(real_now() + 700, S1, id, f));
        })),
        ("PostToolUseFailure", Box::new(|r, id, f, _| {
            silent(&r.pre_at(real_now(), S1, id, f));
            put(f, "x");
            let p = r.payload("PostToolUseFailure", S1, "Write", id, f);
            silent(&r.send_at(real_now(), "PostToolUseFailure", &p));
        })),
        ("NotebookEdit response with an error", Box::new(|r, id, f, _| {
            let pre = r.payload("PreToolUse", S1, "NotebookEdit", id, f);
            silent(&r.send_at(real_now(), "PreToolUse", &pre));
            put(f, "x");
            let mut post = r.payload("PostToolUse", S1, "NotebookEdit", id, f);
            post["tool_response"] = json!({"error": "cell not found"});
            silent(&r.send_at(real_now(), "PostToolUse", &post));
        })),
        ("post of another tool than its pre", Box::new(|r, id, f, _| {
            silent(&r.pre_at(real_now(), S1, id, f));
            put(f, "x");
            one_line(&r.send_at(real_now(), "PostToolUse", &r.payload("PostToolUse", S1, "Edit", id, f)));
        })),
        ("a folder replaced during the window", Box::new(|r, id, f, _| {
            put(f, "before");
            silent(&r.pre_at(real_now(), S1, id, f));
            let dir = f.parent().unwrap();
            std::fs::rename(dir, r.at(&format!("scratch/{id}"))).unwrap();
            put(f, "a longer content than before");
            one_line(&r.post_at(real_now(), S1, id, f));
        })),
    ];
    for (n, (name, run)) in cases.iter().enumerate() {
        let folder = rig.at(&format!("touch/c{n}"));
        let seeded = rig.seed(&folder, &scope_of(S1), Origin::Grant, real_now() + 3_600);
        run(&rig, &format!("t{n}"), &folder.join("f.txt"), &seeded);
        let kept = rig.rights().into_iter().find(|r| r.identity == seeded.identity && r.scope == seeded.scope);
        assert_eq!(kept.as_ref(), Some(&seeded), "{name}");
    }
}

#[test]
fn a_clock_far_behind_the_recorded_one_renews_and_grants_nothing() {
    let rig = Rig::new();
    let t = real_now();
    let seeded = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Grant, t + 3_600);
    Registry::open(&rig.home).unwrap().reset_clock(t + 100_000, 86_400).unwrap();
    silent(&rig.pre_at(t, S1, "t1", &rig.at("touch/D/f.txt")));
    put(&rig.at("touch/D/f.txt"), "x");
    one_line(&rig.post_at(t, S1, "t1", &rig.at("touch/D/f.txt")));
    assert_eq!(rig.rights(), [seeded]);
}

#[test]
fn a_clock_stepped_back_within_the_tolerance_does_not_bring_an_expired_right_back() {
    let rig = Rig::new();
    let t = real_now();
    let seeded = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Grant, t);
    Registry::open(&rig.home).unwrap().reset_clock(t + 200, 86_400).unwrap();
    rig.write_at(t - 50, "w1", &rig.at("touch/D/f.txt"), "x");
    assert_eq!(rig.rights(), [seeded]);
    rig.rm_refused_at(t + 250, &rig.at("touch/D"));
}

#[test]
fn a_change_under_a_folder_covered_only_by_a_right_of_another_scope_writes_nothing() {
    let rig = Rig::new();
    let t = real_now();
    put(&rig.at("created/D/f.txt"), "before");
    let other = rig.seed(&rig.at("created/D"), &scope_of(S2), Origin::Grant, t + 3_600);
    let before = rig.main_db();
    rig.write_at(t, "w1", &rig.at("created/D/f.txt"), "a longer content than before");
    assert_eq!(rig.main_db(), before);
    assert!(Registry::open(&rig.home).unwrap().session(S1).unwrap().is_none());
    assert_eq!(rig.rights(), [other]);
}

#[test]
fn a_path_under_a_revocation_renews_nothing_and_writes_nothing() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    put(&rig.at("touch/R/s/old.txt"), "x");
    let inner = rig.seed(&rig.at("touch/R/s"), &scope_of(S1), Origin::Grant, t + 3_600);
    let outer = rig.seed(&rig.at("touch/R"), &scope_of(S1), Origin::Grant, t + 3_600);
    rig.revoke(&rig.at("touch/R"), &scope_of(S2));
    let before = rig.main_db();
    rig.write_at(t, "w1", &rig.at("touch/R/s/f.txt"), "x");
    assert_eq!(rig.rights(), [inner, outer]);
    assert_eq!(rig.main_db(), before);
}

#[test]
fn a_revocation_below_the_written_folder_does_not_stop_the_renewal_of_the_rights_above_it() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    rig.seed(&rig.at("touch/R"), &scope_of(S1), Origin::Grant, t + 3_600);
    mk(&rig.at("touch/R/gone"));
    rig.revoke(&rig.at("touch/R/gone"), &scope_of(S2));
    rig.write_at(t, "w1", &rig.at("touch/R/f.txt"), "x");
    assert_eq!(rig.right(&rig.at("touch/R"), &scope_of(S1)).expires_at, t + DAY);
}

#[test]
fn a_path_reached_through_a_junction_renews_nothing() {
    let rig = Rig::new();
    let t = real_now() + 7_200;
    let real = mk(&rig.at("plain/real"));
    let seeded = rig.seed(&real, &scope_of(S1), Origin::Grant, t + 3_600);
    let _through = Link::junction(&rig.at("plain/through"), &real);
    one_line(&rig.pre_at(t, S1, "t1", &rig.at("plain/through/f.txt")));
    put(&real.join("f.txt"), "x");
    silent(&rig.post_at(t, S1, "t1", &rig.at("plain/through/f.txt")));
    assert_eq!(rig.rights(), std::slice::from_ref(&seeded));

    let file = rig.at("plain/swapped/f.txt");
    silent(&rig.pre_at(t, S1, "t2", &file));
    let _swapped = Link::junction(&rig.at("plain/swapped"), &real);
    one_line(&rig.post_at(t, S1, "t2", &file));
    assert_eq!(rig.rights(), [seeded]);
}

// --------------------------------------------------------------------- database

#[test]
fn a_post_that_renews_nothing_does_not_write_the_main_database() {
    let rig = Rig::new();
    let t = real_now();
    put(&rig.at("touch/D/f.txt"), "before");
    rig.seed(&rig.at("touch/E"), &scope_of(S1), Origin::Grant, t + 3_600);
    let before = rig.main_db();
    rig.write_at(t, "w1", &rig.at("prot/D/f.txt"), "x");
    silent(&rig.pre_at(t, S1, "w2", &rig.at("touch/D/f.txt")));
    silent(&rig.post_at(t, S1, "w2", &rig.at("touch/D/f.txt")));
    assert_eq!(rig.main_db(), before);
}

#[test]
fn two_sessions_of_one_repository_renewing_the_same_right_at_once_both_succeed_and_the_later_value_wins() {
    let rig = Rig::new();
    let main = repo(&rig.at("work/repo"));
    let t = real_now();
    let fresh = main.join("fresh");
    let mut pre = rig.payload("PreToolUse", S1, "Write", "c1", &fresh.join("f.txt"));
    pre["cwd"] = json!(main.to_str());
    silent(&rig.send_at(t, "PreToolUse", &pre));
    put(&fresh.join("f.txt"), "x");
    let mut post = rig.payload("PostToolUse", S1, "Write", "c1", &fresh.join("f.txt"));
    post["cwd"] = json!(main.to_str());
    silent(&rig.send_at(t, "PostToolUse", &post));
    let granted = rig.rights().remove(0);
    assert!(granted.scope.starts_with("repo:"), "{}", granted.scope);

    let session_of = [(S1, t + 5, "a"), (S2, t + 9, "b")];
    for (s, now, tag) in session_of {
        let f = fresh.join(format!("{tag}.txt"));
        let mut pre = rig.payload("PreToolUse", s, "Write", tag, &f);
        pre["cwd"] = json!(main.to_str());
        silent(&rig.send_at(now, "PreToolUse", &pre));
        put(&f, "x");
    }
    let posts: Vec<_> = session_of
        .iter()
        .map(|(s, now, tag)| {
            let mut post = rig.payload("PostToolUse", s, "Write", tag, &fresh.join(format!("{tag}.txt")));
            post["cwd"] = json!(main.to_str());
            let mut c = rig.command(*now);
            c.args(["hook", "PostToolUse"]);
            let body = serde_json::to_vec(&post).unwrap();
            let rig = &rig;
            (c, body, rig)
        })
        .collect();
    std::thread::scope(|sc| {
        let handles: Vec<_> = posts.into_iter().map(|(mut c, body, rig)| sc.spawn(move || rig.run(&mut c, body))).collect();
        for h in handles {
            silent(&h.join().unwrap());
        }
    });
    let after = rig.right(&fresh, &granted.scope);
    assert_eq!((after.expires_at, after.created_at), (t + 9 + DAY, granted.created_at));
}

// ------------------------------------------------------------------ end to end

#[test]
fn a_measured_write_a_few_hours_in_keeps_a_mktemp_folder_removable_past_the_first_day() {
    let rig = Rig::new();
    let t0 = real_now();
    let made = |_: ()| {
        let out = rig.cli(t0, S1, &rig.sb.root, &["mktemp", "--format", "win", "--in", rig.at("plain").to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim().replace('/', "\\"))
    };
    let renewed = made(());
    let neglected = made(());
    assert_eq!(rig.right(&renewed, &scope_of(S1)).expires_at, t0 + DAY);

    rig.write_at(t0 + 23 * 3_600, "w1", &renewed.join("f.txt"), "x");
    assert_eq!(rig.right(&renewed, &scope_of(S1)).expires_at, t0 + 47 * 3_600);

    rig.rm_refused_at(t0 + 25 * 3_600, &neglected);
    rig.rm_ok_at(t0 + 25 * 3_600, &renewed);
}
