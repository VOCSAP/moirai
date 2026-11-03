//! The `[rights]` table: how long a right lives and whether a write moira
//! observes extends the rights the operator granted. Every test runs the
//! binary with a cleared environment and the test redirections, on folders
//! under a fresh temporary folder it owns.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{Origin, Registry, Right};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
const HOUR: i64 = 3_600;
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

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

impl Rig {
    /// A database and a configuration with a `touched` and a `created`
    /// location; `rights` is the text of the `[rights]` table, or empty.
    fn new(rights: &str) -> Rig {
        let sb = sandbox();
        let rig = Rig { home: sb.root.join("home"), _real: RealTrash::watch(&sb.root), sb };
        Registry::create(&rig.home).unwrap();
        for d in ["touch", "created"] {
            mk(&rig.sb.root.join(d));
        }
        rig.configure(rights);
        rig
    }

    fn configure(&self, rights: &str) {
        let at = |d: &str| self.sb.root.join(d).display().to_string();
        std::fs::write(
            self.home.join("config.toml"),
            format!(
                "schema = 1\n\
                 [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"none\"\n\
                 [default]\nmode = \"created\"\ntrash = \"none\"\n{rights}",
                at("touch"),
                at("created"),
            ),
        )
        .unwrap();
        let _ = common::try_accept_config(&self.home);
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

    fn prompt(&self) -> String {
        std::fs::read_to_string(format!("{}.prompt", self.sb.root.join("answer.txt").display())).unwrap()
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

    fn payload(&self, event: &str, id: &str, file: &Path) -> Value {
        let mut p = json!({
            "hook_event_name": event,
            "session_id": S1,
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

    fn pre_at(&self, now: i64, id: &str, file: &Path) -> Output {
        self.send_at(now, "PreToolUse", &self.payload("PreToolUse", id, file))
    }

    fn post_at(&self, now: i64, id: &str, file: &Path) -> Output {
        self.send_at(now, "PostToolUse", &self.payload("PostToolUse", id, file))
    }

    /// Pre, the write the tool would do, Post, all at `now`.
    fn write_at(&self, now: i64, id: &str, file: &Path, content: &str) {
        silent(&self.pre_at(now, id, file));
        put(file, content);
        silent(&self.post_at(now, id, file));
    }

    fn seed(&self, dir: &Path, origin: Origin, expires_at: i64) -> Right {
        mk(dir);
        let right = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: scope_of(S1),
            origin,
            created_at: 5_000,
            last_seen_at: 5_000,
            expires_at,
            moved_in_floor: None,
        };
        Registry::open(&self.home).unwrap().put_right(&right).unwrap();
        right
    }

    fn right(&self, dir: &Path) -> Right {
        let id = id_of(dir);
        Registry::open(&self.home)
            .unwrap()
            .rights()
            .unwrap()
            .into_iter()
            .find(|r| r.identity == id && r.scope == scope_of(S1))
            .expect("the right is there")
    }

    fn rights_count(&self) -> usize {
        Registry::open(&self.home).unwrap().rights().unwrap().len()
    }

    fn main_db(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
    }

    fn mktemp_in(&self, now: i64, parent: &Path) -> PathBuf {
        let mut c = self.operator(now);
        c.args(["mktemp", "--in"]).arg(parent).env("CLAUDE_CODE_SESSION_ID", S1).current_dir(&self.sb.root);
        let out = self.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(0), "{}", err(&out));
        PathBuf::from(text(&out).trim_end())
    }

    fn grant(&self, now: i64, dir: &Path) -> Output {
        let mut c = self.operator(now);
        c.arg("grant").arg(dir).args(["--session", S1]);
        let out = self.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(0), "{}", err(&out));
        out
    }
}

fn rights_table(duration: &str, renew: bool) -> String {
    format!("[rights]\nduration = \"{duration}\"\nrenew_grant = {renew}\n")
}

// ---------------------------------------------------------------- duration

fn every_path_sets_now_plus(rights: &str, span: i64) {
    let rig = Rig::new(rights);
    let t = real_now() + 7_200;

    let made = rig.mktemp_in(t, &rig.at("touch"));
    assert_eq!(rig.right(&made).expires_at, t + span, "mktemp");

    let granted = rig.at("touch/granted");
    mk(&granted);
    rig.grant(t, &granted);
    assert_eq!(rig.right(&granted).expires_at, t + span, "grant");

    rig.write_at(t, "w1", &rig.at("created/N/f.txt"), "x");
    let fresh = rig.right(&rig.at("created/N"));
    assert_eq!((fresh.origin, fresh.expires_at), (Origin::Hook, t + span), "hook creation");

    rig.seed(&rig.at("touch/R"), Origin::Hook, t + 60);
    rig.write_at(t + 10, "w2", &rig.at("touch/R/f.txt"), "x");
    assert_eq!(rig.right(&rig.at("touch/R")).expires_at, t + 10 + span, "renewal");
}

#[test]
fn a_configured_duration_sets_every_new_right_and_every_renewal() {
    every_path_sets_now_plus(&rights_table("72h", false), 72 * HOUR);
}

#[test]
fn without_a_rights_table_every_right_lasts_a_day() {
    every_path_sets_now_plus("", DAY);
}

#[test]
fn the_grant_confirmation_states_the_configured_duration() {
    let rig = Rig::new(&rights_table("72h", false));
    let d = rig.at("touch/g");
    mk(&d);
    rig.grant(real_now() + 7_200, &d);
    let shown = rig.prompt();
    assert!(shown.contains("3 days") && !shown.contains("24 hours"), "{shown}");

    let rig = Rig::new(&rights_table("36h", true));
    mk(&rig.at("touch/g"));
    rig.grant(real_now() + 7_200, &rig.at("touch/g"));
    assert!(rig.prompt().contains("36 hours"), "{}", rig.prompt());

    let rig = Rig::new("");
    mk(&rig.at("touch/g"));
    rig.grant(real_now() + 7_200, &rig.at("touch/g"));
    assert!(rig.prompt().contains("24 hours"), "{}", rig.prompt());
}

#[test]
fn a_right_written_before_the_duration_changed_keeps_its_expiry_and_its_next_renewal_uses_the_new_one() {
    let rig = Rig::new("");
    let t = real_now() + 7_200;
    rig.write_at(t, "w1", &rig.at("created/N/f.txt"), "x");
    let before = rig.right(&rig.at("created/N"));
    assert_eq!(before.expires_at, t + DAY);

    rig.configure(&rights_table("72h", false));
    let mut c = rig.command(t + 5);
    c.args(["config", "check"]);
    let checked = rig.run(&mut c, vec![]);
    assert_eq!(checked.status.code(), Some(0), "{}", err(&checked));
    assert!(text(&checked).contains("rights: duration=3d renew_grant=false"), "{}", text(&checked));
    assert_eq!(rig.right(&rig.at("created/N")), before, "a configuration change rewrites no right");

    rig.write_at(t + 20, "w2", &rig.at("created/N/g.txt"), "y");
    assert_eq!(rig.right(&rig.at("created/N")).expires_at, t + 20 + 72 * HOUR);
}

#[test]
fn a_clock_reset_clamps_expiries_to_the_configured_duration() {
    for (rights, span) in [(rights_table("72h", false), 72 * HOUR), (String::new(), DAY)] {
        let rig = Rig::new(&rights);
        let t = real_now() + 7_200;
        rig.seed(&rig.at("touch/far"), Origin::Mktemp, t + 100 * DAY);
        rig.seed(&rig.at("touch/near"), Origin::Mktemp, t + 600);
        let mut c = rig.operator(t);
        c.args(["clock", "reset"]);
        let out = rig.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(0), "{}", err(&out));
        assert_eq!(rig.right(&rig.at("touch/far")).expires_at, t + span);
        assert_eq!(rig.right(&rig.at("touch/near")).expires_at, t + 600);
    }
}

#[test]
fn a_clock_reset_under_an_invalid_rights_value_is_refused_and_moves_no_expiry() {
    let rig = Rig::new("[rights]\nduration = \"31d\"\n");
    let t = real_now() + 7_200;
    let far = rig.seed(&rig.at("touch/far"), Origin::Mktemp, t + 100 * DAY);
    let max_before = Registry::open(&rig.home).unwrap().max_now().unwrap();
    let mut c = rig.operator(t);
    c.args(["clock", "reset"]);
    let out = rig.run(&mut c, vec![]);
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(err(&out).contains("MOIRA-E-CONFIG"), "{}", err(&out));
    assert_eq!(rig.right(&rig.at("touch/far")), far);
    assert_eq!(Registry::open(&rig.home).unwrap().max_now().unwrap(), max_before);
}

// ------------------------------------------------------------ renew_grant

#[test]
fn a_write_leaves_a_grant_alone_by_default_and_still_renews_mktemp_and_hook_rights() {
    let rig = Rig::new("");
    let t = real_now() + 7_200;
    let grant = rig.seed(&rig.at("touch/D"), Origin::Grant, t + HOUR);
    rig.seed(&rig.at("touch/D/m"), Origin::Mktemp, t + 60);
    rig.seed(&rig.at("touch/D/h"), Origin::Hook, t + 60);

    rig.write_at(t, "w1", &rig.at("touch/D/m/f.txt"), "x");
    assert_eq!(rig.right(&rig.at("touch/D")), grant, "expires_at and last_seen_at are unchanged");
    let renewed = rig.right(&rig.at("touch/D/m"));
    assert_eq!((renewed.expires_at, renewed.last_seen_at), (t + DAY, t));

    rig.write_at(t + 5, "w2", &rig.at("touch/D/h/f.txt"), "x");
    assert_eq!(rig.right(&rig.at("touch/D")), grant);
    assert_eq!(rig.right(&rig.at("touch/D/h")).expires_at, t + 5 + DAY, "a hook right on D/h is renewed, D is not");
}

#[test]
fn renew_grant_true_renews_the_grant_with_the_other_rights() {
    let rig = Rig::new(&rights_table("24h", true));
    let t = real_now() + 7_200;
    rig.seed(&rig.at("touch/D"), Origin::Grant, t + HOUR);
    rig.seed(&rig.at("touch/D/m"), Origin::Mktemp, t + 60);
    rig.write_at(t, "w1", &rig.at("touch/D/m/f.txt"), "x");
    for d in ["touch/D", "touch/D/m"] {
        let r = rig.right(&rig.at(d));
        assert_eq!((r.expires_at, r.last_seen_at), (t + DAY, t), "{d}");
    }
}

#[test]
fn a_post_that_renews_nothing_because_only_a_grant_covers_the_path_does_not_write_the_database() {
    let rig = Rig::new("");
    let t = real_now() + 7_200;
    rig.seed(&rig.at("touch/D"), Origin::Grant, t + HOUR);
    let file = rig.at("touch/D/f.txt");
    put(&file, "before");

    silent(&rig.pre_at(t, "w1", &file));
    put(&file, "a longer content than before");
    let (db, log) = rig.main_db();
    silent(&rig.post_at(t, "w1", &file));
    assert_eq!(rig.main_db(), (db, log), "the Post wrote moira.db");
    assert_eq!(rig.right(&rig.at("touch/D")).last_seen_at, 5_000);
}

#[test]
fn the_same_post_writes_the_database_once_grants_are_renewed() {
    let rig = Rig::new(&rights_table("24h", true));
    let t = real_now() + 7_200;
    rig.seed(&rig.at("touch/D"), Origin::Grant, t + HOUR);
    let file = rig.at("touch/D/f.txt");
    put(&file, "before");
    silent(&rig.pre_at(t, "w1", &file));
    put(&file, "a longer content than before");
    silent(&rig.post_at(t, "w1", &file));
    assert_eq!(rig.right(&rig.at("touch/D")).expires_at, t + DAY);
}

// ------------------------------------------------------------- fail closed

#[test]
fn an_invalid_rights_value_makes_rm_mktemp_and_the_hook_refuse_or_do_nothing() {
    for bad in ["59m", "31d", "0h", "abc"] {
        let rig = Rig::new(&format!("[rights]\nduration = \"{bad}\"\n"));
        let t = real_now() + 7_200;
        let victim = rig.seed(&rig.at("touch/V"), Origin::Hook, t + HOUR);
        put(&rig.at("touch/V/f.txt"), "x");

        let mut c = rig.command(t);
        c.args(["rm"]).arg(rig.at("touch/V")).env("CLAUDE_CODE_SESSION_ID", S1).current_dir(&rig.sb.root);
        let out = rig.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(1), "{bad}: {}", err(&out));
        assert!(err(&out).contains("MOIRA-E-CONFIG") && err(&out).contains("rights duration"), "{bad}: {}", err(&out));
        assert!(rig.at("touch/V").exists());

        let mut c = rig.command(t);
        c.args(["mktemp", "--in"]).arg(rig.at("touch")).env("CLAUDE_CODE_SESSION_ID", S1);
        let out = rig.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(1), "{bad}: {}", err(&out));
        assert!(err(&out).contains("MOIRA-E-CONFIG"), "{bad}: {}", err(&out));

        let file = rig.at("created/N/f.txt");
        silent(&rig.pre_at(t, "w1", &file));
        put(&file, "x");
        let post = rig.post_at(t, "w1", &file);
        assert_eq!(quiet(&post).len(), 1, "{bad}: one line on stderr");
        silent(&rig.pre_at(t + 1, "w2", &rig.at("touch/V/f.txt")));
        put(&rig.at("touch/V/f.txt"), "a longer content than before");
        assert_eq!(quiet(&rig.post_at(t + 1, "w2", &rig.at("touch/V/f.txt"))).len(), 1);

        assert_eq!(rig.rights_count(), 1, "{bad}: nothing was granted");
        assert_eq!(rig.right(&rig.at("touch/V")), victim, "{bad}: nothing was renewed");
    }
}

#[test]
fn an_unknown_key_or_a_non_boolean_in_the_rights_table_is_an_invalid_configuration() {
    for table in ["[rights]\nrenew_grant = \"yes\"\n", "[rights]\nforever = true\n"] {
        let rig = Rig::new(table);
        let mut c = rig.command(real_now() + 7_200);
        c.args(["mktemp", "--in"]).arg(rig.at("touch")).env("CLAUDE_CODE_SESSION_ID", S1);
        let out = rig.run(&mut c, vec![]);
        assert_eq!(out.status.code(), Some(1), "{table}: {}", err(&out));
        assert!(err(&out).contains("MOIRA-E-CONFIG"), "{table}: {}", err(&out));
    }
}

#[test]
fn a_configuration_written_before_the_rights_table_loads_and_accepts_as_it_did() {
    let rig = Rig::new("");
    let t = real_now() + 7_200;
    let made = rig.mktemp_in(t, &rig.at("touch"));
    assert_eq!(rig.right(&made).expires_at, t + DAY);
    let mut c = rig.command(t);
    c.args(["config", "check"]);
    let out = rig.run(&mut c, vec![]);
    assert_eq!(out.status.code(), Some(0), "{}", err(&out));
    assert!(text(&out).contains("rights: duration=1d renew_grant=false"), "{}", text(&out));
}
