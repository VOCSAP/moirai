//! The rights journal: the hook, `mktemp` and `grant` write it in the
//! transaction of the right they grant or renew, and nothing else reads it
//! back to decide. Every test runs the binary with a cleared environment and
//! the test redirections, on folders under a fresh temporary folder it owns.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{plain_env, real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{Journal, JournalRow, Origin, Registry, Revocation, Right};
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

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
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

impl Rig {
    /// A database and a configuration with a `touched` and a `created`
    /// location, the right lifetime left at its default.
    fn new(renew_grant: bool) -> Rig {
        let sb = sandbox();
        let rig = Rig { home: sb.root.join("home"), _real: RealTrash::watch(&sb.root), sb };
        Registry::create(&rig.home).unwrap();
        for d in ["touch", "created", "plain"] {
            mk(&rig.sb.root.join(d));
        }
        let at = |d: &str| rig.sb.root.join(d).display().to_string();
        std::fs::write(
            rig.home.join("config.toml"),
            format!(
                "schema = 1\n\
                 [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"none\"\n\
                 [default]\nmode = \"created\"\ntrash = \"none\"\n\
                 [rights]\nrenew_grant = {renew_grant}\n",
                at("touch"),
                at("created"),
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

    /// The binary as an operator at a console that types the code back.
    fn operator(&self, now: i64) -> Command {
        let answer = self.sb.root.join("answer.txt");
        let _ = std::fs::remove_file(format!("{}.prompt", answer.display()));
        std::fs::write(&answer, "{code}\n").unwrap();
        let mut c = self.command(now);
        c.env("MOIRA_FAKE_CHAIN", format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap()))
            .env("MOIRA_FAKE_CONFIRM", &answer);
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

    fn payload(&self, event: &str, session: &str, id: &str, file: &Path) -> Value {
        let mut p = json!({
            "hook_event_name": event,
            "session_id": session,
            "cwd": self.sb.root.to_str(),
            "tool_name": "Write",
            "tool_use_id": id,
            "tool_input": {"file_path": file.to_str()},
        });
        if event == "PostToolUse" {
            p["tool_response"] = json!({"type": "create"});
        }
        p
    }

    /// Pre, the write the tool would do, Post, all at `now`; the Post's output.
    fn write_with(&self, now: i64, session: &str, id: &str, file: &Path, content: &str, cwd: Option<&Path>) -> Output {
        let mut pre = self.payload("PreToolUse", session, id, file);
        let mut post = self.payload("PostToolUse", session, id, file);
        if let Some(cwd) = cwd {
            pre["cwd"] = json!(cwd.to_str());
            post["cwd"] = json!(cwd.to_str());
        }
        silent(&self.send_at(now, "PreToolUse", &pre));
        put(file, content);
        self.send_at(now, "PostToolUse", &post)
    }

    fn write_as_at(&self, now: i64, session: &str, id: &str, file: &Path, content: &str) {
        silent(&self.write_with(now, session, id, file, content, None));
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

    fn journal(&self) -> Vec<JournalRow> {
        Registry::open(&self.home).unwrap().journal_view(0).unwrap().rows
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

    /// The database file and what its log holds: any reader leaves an empty log behind.
    fn main_db(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
    }

    /// Makes every later insert into the journal fail, as a full disk would.
    fn break_the_journal(&self) {
        rusqlite::Connection::open(self.home.join("moira.db"))
            .unwrap()
            .execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON rights_journal BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .unwrap();
    }

    fn mktemp_in(&self, now: i64, parent: &Path, session: Option<&str>, cwd: &Path) -> Output {
        let mut c = self.operator(now);
        c.args(["mktemp", "--in"]).arg(parent).current_dir(cwd);
        if let Some(s) = session {
            c.env("CLAUDE_CODE_SESSION_ID", s);
        }
        self.run(&mut c, vec![])
    }

    fn grant(&self, now: i64, dir: &Path) -> Output {
        let mut c = self.operator(now);
        c.arg("grant").arg(dir).args(["--session", S1]);
        let out = self.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(0), "{}", err(&out));
        out
    }

    fn rm(&self, now: i64, target: &Path) -> Output {
        let mut c = self.command(now);
        c.args(["rm", target.to_str().unwrap()]).env("CLAUDE_CODE_SESSION_ID", S1).current_dir(&self.sb.root);
        self.run(&mut c, vec![])
    }
}

// ------------------------------------------------------------------------ hook

#[test]
fn a_right_granted_by_a_measured_write_is_journaled_with_the_file_and_the_declared_session() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let file = rig.at("touch/N/f.txt");
    rig.write_as_at(t, S1, "w1", &file, "x");

    let rights = rig.rights();
    assert_eq!(rights.len(), 1);
    let rows = rig.journal();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row.session.as_deref(), Some(S1));
    assert_eq!((row.identity, row.scope.as_str(), row.origin), (rights[0].identity, "session:11111111-1111-4111-8111-111111111111", Origin::Hook));
    assert_eq!((row.folder.as_str(), row.file.as_str()), (rights[0].path.as_str(), file.to_str().unwrap()));
    assert_eq!((row.first_at, row.last_at, row.count), (t, t, 1));
}

#[test]
fn the_journaled_file_is_the_one_the_pre_measured_whatever_path_the_post_declares() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let measured = rig.at("touch/N/f.txt");
    let forged = rig.at("touch/N/<img src=x onerror=alert(1)>\u{202e}gpj.txt");

    silent(&rig.send_at(t, "PreToolUse", &rig.payload("PreToolUse", S1, "w1", &measured)));
    put(&measured, "x");
    silent(&rig.send_at(t, "PostToolUse", &rig.payload("PostToolUse", S1, "w1", &forged)));
    let rows = rig.journal();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].file, measured.to_str().unwrap());

    silent(&rig.send_at(t, "PreToolUse", &rig.payload("PreToolUse", S1, "w2", &measured)));
    put(&measured, "a longer content than before");
    let mut bare = rig.payload("PostToolUse", S1, "w2", &measured);
    bare["tool_input"] = json!({});
    silent(&rig.send_at(t + 10, "PostToolUse", &bare));
    let rows = rig.journal();
    assert_eq!((rows.len(), rows[0].count, rows[0].file.as_str()), (1, 2, measured.to_str().unwrap()), "a Post with no file_path still renews and journals the measured file");
}

#[test]
fn the_same_file_written_again_by_the_same_session_updates_the_row_instead_of_adding_one() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let file = rig.at("touch/N/f.txt");
    rig.write_as_at(t, S1, "w1", &file, "x");
    rig.write_as_at(t + 60, S1, "w2", &file, "a longer content than before");

    let rows = rig.journal();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].first_at, rows[0].last_at, rows[0].count), (t, t + 60, 2));
}

#[test]
fn the_same_file_written_by_two_sessions_of_one_repository_gives_two_rows_each_under_its_session() {
    let rig = Rig::new(true);
    let main = repo(&rig.at("work/repo"));
    let t = real_now() + 7_200;
    let file = main.join("fresh").join("f.txt");
    silent(&rig.write_with(t, S1, "a", &file, "x", Some(&main)));
    silent(&rig.write_with(t + 5, S2, "b", &file, "a longer content than before", Some(&main)));

    let rights = rig.rights();
    assert_eq!(rights.len(), 1);
    assert!(rights[0].scope.starts_with("repo:"), "{}", rights[0].scope);
    let mut rows: Vec<(Option<String>, i64)> = rig.journal().into_iter().map(|r| (r.session, r.count)).collect();
    rows.sort();
    assert_eq!(rows, [(Some(S1.to_string()), 1), (Some(S2.to_string()), 1)]);
}

#[test]
fn one_post_renewing_nested_rights_journals_one_row_per_renewed_right_with_the_same_file() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let d = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Mktemp, t + 3_600);
    let a = rig.seed(&rig.at("touch/D/a"), &scope_of(S1), Origin::Grant, t + 600);
    let b = rig.seed(&rig.at("touch/D/a/b"), &scope_of(S1), Origin::Hook, t + 60);
    let file = rig.at("touch/D/a/b/f.txt");
    rig.write_as_at(t, S1, "w1", &file, "x");

    let mut got: Vec<_> = rig.journal().into_iter().map(|r| (r.identity.to_bytes(), r.file)).collect();
    got.sort();
    let mut want: Vec<_> = [d, a, b].iter().map(|r| (r.identity.to_bytes(), file.to_str().unwrap().to_string())).collect();
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn a_write_that_renews_nothing_journals_nothing_and_leaves_the_database_untouched() {
    let rig = Rig::new(false);
    let t = real_now() + 7_200;
    let grant = rig.seed(&rig.at("touch/G"), &scope_of(S1), Origin::Grant, t + 3_600);
    let expired = rig.seed(&rig.at("touch/E"), &scope_of(S1), Origin::Hook, t - 1);
    let revoked = rig.seed(&rig.at("touch/R"), &scope_of(S1), Origin::Hook, t + 3_600);
    rig.revoke(&rig.at("touch/R"), &scope_of(S2));
    put(&rig.at("touch/G/old.txt"), "before");
    let before = rig.main_db();

    rig.write_as_at(t, S1, "w1", &rig.at("touch/G/f.txt"), "x");
    rig.write_as_at(t, S1, "w2", &rig.at("touch/E/f.txt"), "x");
    rig.write_as_at(t, S1, "w3", &rig.at("touch/R/f.txt"), "x");

    assert!(rig.journal().is_empty());
    assert_eq!(rig.main_db(), before, "no new transaction on that path");
    assert_eq!(rig.rights(), [grant, expired, revoked]);
}

#[test]
fn an_empty_session_id_grants_and_journals_nothing_and_the_hook_still_exits_clean() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let file = rig.at("touch/N/f.txt");
    one_line(&rig.send_at(t, "PreToolUse", &rig.payload("PreToolUse", "", "w1", &file)));
    put(&file, "x");
    one_line(&rig.send_at(t, "PostToolUse", &rig.payload("PostToolUse", "", "w1", &file)));
    assert!(rig.rights().is_empty());
    assert!(rig.journal().is_empty());
}

// ------------------------------------------------------------ failure and rollback

#[test]
fn a_journal_that_cannot_be_written_fails_the_grant_as_it_would_the_right_and_the_hook_exits_clean() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    rig.break_the_journal();
    let out = rig.write_with(t, S1, "w1", &rig.at("touch/N/f.txt"), "x", None);
    one_line(&out);
    assert!(rig.rights().is_empty(), "no right without its journal row");
}

#[test]
fn a_journal_that_cannot_be_written_leaves_a_renewal_undone() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let seeded = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Hook, t + 60);
    rig.break_the_journal();
    one_line(&rig.write_with(t, S1, "w1", &rig.at("touch/D/f.txt"), "x", None));
    assert_eq!(rig.rights(), [seeded]);
}

#[test]
fn a_journal_that_cannot_be_written_fails_mktemp_and_no_right_nor_folder_is_left() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    rig.break_the_journal();
    let out = rig.mktemp_in(t, &rig.at("plain"), Some(S1), &rig.sb.root);
    assert_ne!(out.status.code(), Some(0), "{}", text(&out));
    assert!(rig.rights().is_empty());
    assert_eq!(std::fs::read_dir(rig.at("plain")).unwrap().count(), 0, "the empty folder is removed");
}

// ------------------------------------------------------------- mktemp and grant

#[test]
fn mktemp_journals_the_created_folder_with_the_declared_session() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let out = rig.mktemp_in(t, &rig.at("plain"), Some(S1), &rig.sb.root);
    assert_eq!(out.status.code(), Some(0), "{}", err(&out));

    let rights = rig.rights();
    assert_eq!(rights.len(), 1);
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].session.as_deref(), Some(S1));
    assert_eq!((rows[0].origin, rows[0].scope.as_str()), (Origin::Mktemp, rights[0].scope.as_str()));
    assert_eq!((rows[0].folder.as_str(), rows[0].file.as_str()), (rights[0].path.as_str(), rights[0].path.as_str()));
    assert_eq!((rows[0].first_at, rows[0].last_at, rows[0].count), (t, t, 1));
}

#[test]
fn mktemp_without_a_declared_session_journals_with_no_session() {
    let rig = Rig::new(true);
    let main = repo(&rig.at("work/repo"));
    let t = real_now() + 7_200;
    let out = rig.mktemp_in(t, &rig.at("plain"), None, &main);
    assert_eq!(out.status.code(), Some(0), "{}", err(&out));
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].session.as_deref(), rows[0].origin), (None, Origin::Mktemp));
    assert!(rows[0].scope.starts_with("repo:"), "{}", rows[0].scope);
}

#[test]
fn grant_journals_the_folder_for_the_operator_with_no_session() {
    let rig = Rig::new(false);
    let t = real_now() + 7_200;
    let dir = mk(&rig.at("touch/granted"));
    rig.grant(t, &dir);

    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].session.as_deref(), rows[0].origin, rows[0].scope.as_str()), (None, Origin::Grant, "session:11111111-1111-4111-8111-111111111111"));
    assert_eq!((rows[0].folder.as_str(), rows[0].file.as_str()), (rig.rights()[0].path.as_str(), rig.rights()[0].path.as_str()));
}

// --------------------------------------------------------------------- retention

#[test]
fn a_journal_write_removes_rows_untouched_for_thirty_days_and_keeps_younger_ones() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let seeded = rig.seed(&rig.at("touch/D"), &scope_of(S1), Origin::Hook, t + 3_600);
    {
        let mut registry = Registry::open(&rig.home).unwrap();
        for (file, at) in [("old.txt", t - 31 * DAY), ("young.txt", t - 29 * DAY)] {
            let j = Journal { session: Some(S1), origin: Origin::Hook, file, now: at };
            registry.put_right_journaled(&seeded, Some(&j)).unwrap();
        }
    }
    assert_eq!(rig.journal().len(), 2);

    rig.write_as_at(t, S1, "w1", &rig.at("touch/D/f.txt"), "x");
    let mut files: Vec<String> = rig.journal().into_iter().map(|r| r.file).collect();
    files.sort();
    assert_eq!(files.len(), 2, "{files:?}");
    assert!(files.iter().any(|f| f == "young.txt"));
    assert!(files.iter().all(|f| f != "old.txt"));
}

// ------------------------------------------------------------- the journal decides nothing

#[test]
fn rm_decides_the_same_whether_the_journal_is_full_empty_or_holds_rows_for_vanished_rights() {
    let rig = Rig::new(true);
    let t = real_now() + 7_200;
    let made = |_: ()| {
        let out = rig.mktemp_in(t, &rig.at("plain"), Some(S1), &rig.sb.root);
        assert_eq!(out.status.code(), Some(0), "{}", err(&out));
        PathBuf::from(text(&out).trim_end().replace('/', "\\"))
    };

    let populated = made(());
    assert_eq!(rig.journal().len(), 1);
    assert_eq!(rig.rm(t, &populated).status.code(), Some(0));

    let emptied = made(());
    rusqlite::Connection::open(rig.home.join("moira.db")).unwrap().execute("DELETE FROM rights_journal", []).unwrap();
    assert!(rig.journal().is_empty());
    assert_eq!(rig.rm(t, &emptied).status.code(), Some(0));

    let beside_vanished = made(());
    let gone = Right {
        identity: Identity::new(9, [9; 16]),
        path: r"C:\vanished".into(),
        scope: scope_of(S1),
        origin: Origin::Hook,
        created_at: 1,
        last_seen_at: 1,
        expires_at: 2,
        moved_in_floor: None,
    };
    let j = Journal { session: Some(S1), origin: Origin::Hook, file: r"C:\vanished\f.txt", now: t };
    Registry::open(&rig.home).unwrap().put_right_journaled(&gone, Some(&j)).unwrap();
    rusqlite::Connection::open(rig.home.join("moira.db")).unwrap().execute("DELETE FROM rights WHERE path = 'C:\\vanished'", []).unwrap();
    assert_eq!(rig.rm(t, &beside_vanished).status.code(), Some(0));

    let unright = mk(&rig.at("plain/no-right"));
    let claim = Right { identity: id_of(&unright), path: unright.to_str().unwrap().into(), ..gone };
    Registry::open(&rig.home).unwrap().put_right_journaled(&claim, Some(&j)).unwrap();
    rusqlite::Connection::open(rig.home.join("moira.db")).unwrap().execute("DELETE FROM rights", []).unwrap();
    assert_ne!(rig.rm(t, &unright).status.code(), Some(0), "a journal row is no right");
    assert!(unright.exists());
}
