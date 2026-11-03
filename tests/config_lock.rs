//! The accepted configuration content: a change to anything the operator
//! never confirmed is refused where a retargeted location is refused, until
//! `moira config accept`. Every test runs the binary with a cleared
//! environment and the test redirections, under a fresh temporary folder.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{real_now, sandbox, RealTrash, Sandbox};
use moira::config::{self, Document};
use moira::folders::SystemFolders;
use moira::paths::Dirs;
use moira::registry::Registry;
use serde_json::json;

const S1: &str = "11111111-1111-4111-8111-111111111111";

struct Rig {
    sb: Sandbox,
    home: PathBuf,
    _real: RealTrash,
}

fn put(p: &Path, content: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

impl Rig {
    /// A database, three folders (`touch`, `created`, `keep`) and no configuration file.
    fn bare() -> Rig {
        let sb = sandbox();
        let rig = Rig {
            home: sb.root.join("home"),
            _real: RealTrash::watch(&sb.root),
            sb,
        };
        Registry::create(&rig.home).unwrap();
        for d in ["touch", "created", "keep"] {
            std::fs::create_dir_all(rig.sb.root.join(d)).unwrap();
        }
        rig
    }

    /// The base configuration written and accepted by the operator.
    fn recorded() -> Rig {
        let rig = Rig::bare();
        rig.write(&rig.base());
        assert_ok(&rig.accept(), "the first acceptance");
        rig
    }

    fn at(&self, rel: &str) -> String {
        self.sb.root.join(rel.replace('/', "\\")).display().to_string()
    }

    fn base(&self) -> String {
        format!(
            "schema = 1\n\
             [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
             [[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"72h\"\n\
             [[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"self\"\n\
             [default]\nmode = \"created\"\ntrash = \"72h\"\n",
            self.at("touch"),
            self.at("created"),
            self.at("keep"),
        )
    }

    fn write(&self, config: &str) {
        put(&self.home.join("config.toml"), config);
    }

    fn dirs(&self) -> Dirs {
        Dirs {
            config_dir: self.home.clone(),
            db_dir: self.home.clone(),
        }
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

    fn now(&self) -> i64 {
        real_now() + 7_200
    }

    /// A call that loads the configuration and records what it loaded: `purge`.
    fn load(&self) -> Output {
        let mut c = self.command(self.now());
        c.arg("purge").env("CLAUDE_CODE_SESSION_ID", S1).current_dir(&self.sb.root);
        self.run(&mut c, vec![])
    }

    fn check(&self) -> Output {
        let mut c = self.command(self.now());
        c.args(["config", "check"]);
        self.run(&mut c, vec![])
    }

    fn accept(&self) -> Output {
        let mut c = self.operator(self.now());
        c.args(["config", "accept"]);
        self.run(&mut c, vec![])
    }

    fn state_path(&self) -> PathBuf {
        self.home.join("state")
    }

    fn state_policy(&self) -> Option<String> {
        std::fs::read_to_string(self.state_path())
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("policy=").map(str::to_string))
    }

    fn db_policy(&self) -> Option<String> {
        Registry::open_read_only(&self.home).unwrap().meta_get("policy_seen").unwrap()
    }

    fn set_state_policy(&self, value: Option<&str>) {
        let kept: String = std::fs::read_to_string(self.state_path())
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("policy="))
            .map(|l| format!("{l}\n"))
            .collect();
        let line = value.map(|v| format!("policy={v}\n")).unwrap_or_default();
        std::fs::write(self.state_path(), format!("{kept}{line}")).unwrap();
    }

    fn set_db_policy(&self, value: Option<&str>) {
        let c = rusqlite::Connection::open(self.home.join("moira.db")).unwrap();
        match value {
            Some(v) => c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('policy_seen', ?1)", [v]).unwrap(),
            None => c.execute("DELETE FROM meta WHERE key = 'policy_seen'", []).unwrap(),
        };
    }

    /// A Write tool call seen by the hook: Pre, the write, Post.
    fn hook_write(&self, id: &str, file: &str) -> [Output; 2] {
        let payload = |event: &str| {
            let mut p = json!({
                "hook_event_name": event,
                "session_id": S1,
                "cwd": self.sb.root.to_str(),
                "tool_name": "Write",
                "tool_use_id": id,
                "tool_input": {"file_path": file},
            });
            if event == "PostToolUse" {
                p["tool_response"] = json!({"type": "create"});
            }
            p
        };
        let send = |event: &str| {
            let mut c = self.command(self.now());
            c.args(["hook", event]);
            self.run(&mut c, serde_json::to_vec(&payload(event)).unwrap())
        };
        let pre = send("PreToolUse");
        put(Path::new(file), "x");
        [pre, send("PostToolUse")]
    }

    fn rights(&self) -> usize {
        Registry::open_read_only(&self.home).unwrap().rights().unwrap().len()
    }

    fn prompt(&self) -> String {
        std::fs::read_to_string(format!("{}.prompt", self.sb.root.join("answer.txt").display())).unwrap()
    }

    fn set_db_policy_blob(&self) {
        let c = rusqlite::Connection::open(self.home.join("moira.db")).unwrap();
        c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('policy_seen', x'00ff10')", []).unwrap();
    }

    /// Replaces the folder at `touch` by another one: its identity changes.
    fn replace_touch(&self) {
        std::fs::rename(self.at("touch"), self.at("touch-old")).unwrap();
        std::fs::create_dir(self.at("touch")).unwrap();
    }

    fn db_bytes(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
    }
}

fn assert_ok(out: &Output, what: &str) {
    assert_eq!(out.status.code(), Some(0), "{what}: {}", err(out));
}

fn assert_content_refusal(out: &Output, what: &str) {
    assert_eq!(out.status.code(), Some(1), "{what}: {}", err(out));
    let e = err(out);
    assert!(e.contains("MOIRA-E-CONFIG") && e.contains("moira config accept"), "{what}: {e}");
}

// ------------------------------------------------------- one test per kind of change

#[test]
fn every_kind_of_content_change_is_refused_listed_and_cleared_by_accept() {
    type Edit = Box<dyn Fn(&Rig, String) -> String>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "location mode",
            Box::new(|_, c| c.replacen("mode = \"touched\"", "mode = \"created\"", 1)),
            "mode touched -> created",
        ),
        (
            "location trash",
            Box::new(|_, c| c.replacen("trash = \"none\"", "trash = \"24h\"", 1)),
            "trash none -> 1d",
        ),
        (
            "location applies",
            Box::new(|_, c| c.replace("applies = \"self\"", "applies = \"tree\"")),
            "applies self -> tree",
        ),
        (
            "added location",
            Box::new(|r, c| {
                c.replace(
                    "[default]",
                    &format!("[[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n[default]", r.at("extra")),
                )
            }),
            ": added",
        ),
        (
            "removed location",
            Box::new(|r, c| {
                c.replace(
                    &format!("[[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"self\"\n", r.at("keep")),
                    "",
                )
            }),
            ": removed",
        ),
        (
            "default mode",
            Box::new(|_, c| c.replace("[default]\nmode = \"created\"", "[default]\nmode = \"touched\"")),
            "default.mode created -> touched",
        ),
        (
            "default trash",
            Box::new(|_, c| c.replace("[default]\nmode = \"created\"\ntrash = \"72h\"", "[default]\nmode = \"created\"\ntrash = \"24h\"")),
            "default.trash 3d -> 1d",
        ),
        (
            "rights duration",
            Box::new(|_, c| format!("{c}[rights]\nduration = \"72h\"\n")),
            "rights.duration 1d -> 3d",
        ),
        (
            "rights renew_grant",
            Box::new(|_, c| format!("{c}[rights]\nrenew_grant = true\n")),
            "rights.renew_grant false -> true",
        ),
        (
            "location text case",
            Box::new(|r, c| c.replace(&r.at("touch"), &r.at("touch").to_uppercase())),
            "added",
        ),
        (
            "location text trailing separator",
            Box::new(|r, c| c.replace(&format!("'{}'", r.at("touch")), &format!("'{}\\'", r.at("touch")))),
            "added",
        ),
        (
            "reordered locations",
            Box::new(|r, c| {
                let first = format!("[[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n", r.at("touch"));
                let second = format!("[[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"72h\"\n", r.at("created"));
                c.replace(&format!("{first}{second}"), &format!("{second}{first}"))
            }),
            "locations reordered",
        ),
    ];
    for (label, edit, expected) in cases {
        let rig = Rig::recorded();
        let edited = edit(&rig, rig.base());
        assert_ne!(edited, rig.base(), "{label}: the edit changes the file");
        rig.write(&edited);

        let (db, state) = (rig.db_bytes(), std::fs::read(rig.state_path()).unwrap());
        let checked = rig.check();
        assert_content_refusal(&checked, label);
        assert!(text(&checked).contains("content: changed"), "{label}: {}", text(&checked));
        assert!(text(&checked).contains(expected), "{label}: {}", text(&checked));
        assert_eq!(rig.db_bytes(), db, "{label}: check writes no database");
        assert_eq!(std::fs::read(rig.state_path()).unwrap(), state, "{label}: check writes no state");

        assert_content_refusal(&rig.load(), label);
        assert_eq!(rig.state_policy(), rig.db_policy(), "{label}: a refusal records nothing");

        assert_ok(&rig.accept(), label);
        assert_ok(&rig.load(), label);
        let after = rig.check();
        assert_ok(&after, label);
        assert!(text(&after).contains("content: accepted") && !text(&after).contains("difference:"), "{label}: {}", text(&after));
    }
}

// ----------------------------------------------------------- what is not a change

#[test]
fn spelling_comments_and_defaults_are_not_a_change() {
    let rig = Rig::recorded();
    let base = rig.base();
    let variants = [
        format!("# a comment\n\n{}", base.replace("\n[[location]]", "\n\n   # another\n[[location]]")),
        base.replace("trash = \"72h\"", "trash = \"3d\""),
        base.replace("trash = \"72h\"", "trash = \"0072h\""),
        base.replace("mode = \"touched\"\ntrash = \"none\"", "trash = \"none\"\nmode = \"touched\""),
        format!("{base}[rights]\nduration = \"24h\"\nrenew_grant = false\n"),
        format!("{base}[rights]\nduration = \"1d\"\n"),
    ];
    for (i, v) in variants.iter().enumerate() {
        rig.write(v);
        assert_ok(&rig.load(), &format!("variant {i}"));
        let checked = rig.check();
        assert_ok(&checked, &format!("variant {i}"));
        assert!(text(&checked).contains("content: accepted"), "variant {i}: {}", text(&checked));
    }
}

#[test]
fn a_location_that_is_absent_counts_but_its_folder_appearing_or_vanishing_does_not() {
    let rig = Rig::bare();
    let ghost = rig.at("ghost");
    let with_ghost = rig.base().replace(
        "[default]",
        &format!("[[location]]\npath = '{ghost}'\nmode = \"created\"\ntrash = \"72h\"\n[default]"),
    );
    rig.write(&with_ghost);
    assert_ok(&rig.accept(), "ghost absent");

    std::fs::create_dir_all(&ghost).unwrap();
    assert_ok(&rig.load(), "ghost appears as a folder");
    std::fs::remove_dir_all(&ghost).unwrap();
    assert_ok(&rig.load(), "ghost vanishes");

    rig.write(&with_ghost.replace(&format!("path = '{ghost}'\nmode = \"created\"\ntrash = \"72h\""), &format!("path = '{ghost}'\nmode = \"created\"\ntrash = \"24h\"")));
    assert_content_refusal(&rig.load(), "the trash of an absent location");
}

// ------------------------------------------------------ first record and upgrade

#[test]
fn a_file_with_no_policy_in_either_copy_is_refused_until_accept() {
    let rig = Rig::recorded();
    rig.set_state_policy(None);
    rig.set_db_policy(None);
    assert_eq!((rig.state_policy(), rig.db_policy()), (None, None));
    assert!(std::fs::read_to_string(rig.state_path()).unwrap().contains("locations="), "identities stay recorded");

    let unrecorded = |out: &Output, what: &str| {
        assert_eq!(out.status.code(), Some(1), "{what}: {}", err(out));
        assert!(
            err(out).contains("MOIRA-E-CONFIG") && err(out).contains("no accepted configuration content is recorded yet"),
            "{what}: {}",
            err(out)
        );
    };
    unrecorded(&rig.load(), "purge");
    assert_eq!((rig.state_policy(), rig.db_policy()), (None, None), "a refused load records nothing");

    let checked = rig.check();
    unrecorded(&checked, "config check");
    assert!(text(&checked).contains("content: not yet recorded"), "{}", text(&checked));
    assert!(!text(&checked).contains("content: accepted"), "{}", text(&checked));

    let before = rig.db_bytes();
    for out in &rig.hook_write("w1", &rig.at("created/A/f.txt")) {
        assert_eq!(out.status.code(), Some(0), "{}", err(out));
        assert!(out.stdout.is_empty(), "stdout: {:?}", text(out));
    }
    assert_eq!(rig.rights(), 0, "the hook grants nothing");
    assert_eq!(rig.db_bytes(), before, "the hook writes nothing to the database");

    assert_ok(&rig.accept(), "accept");
    assert_ok(&rig.load(), "after accept");
    assert_ok(&rig.check(), "check after accept");
}

#[test]
fn a_refusal_names_a_changed_location_and_the_missing_policy_together() {
    let rig = Rig::recorded();
    rig.set_state_policy(None);
    rig.set_db_policy(None);
    rig.replace_touch();
    let out = rig.load();
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(
        err(&out).contains("locations changed since last accepted") && err(&out).contains("no accepted configuration content"),
        "{}",
        err(&out)
    );
}

#[test]
fn erasing_both_copies_with_the_file_kept_is_refused_not_re_recorded() {
    let rig = Rig::recorded();
    rig.set_state_policy(None);
    rig.set_db_policy(None);
    assert_eq!(rig.load().status.code(), Some(1));
    assert_eq!((rig.state_policy(), rig.db_policy()), (None, None));
}

#[test]
fn db_init_after_the_database_and_state_are_gone_leaves_the_file_unaccepted() {
    let rig = Rig::recorded();
    for f in ["moira.db", "moira.db-wal", "moira.db-shm", "state"] {
        let _ = std::fs::remove_file(rig.home.join(f));
    }
    let mut c = rig.operator(rig.now());
    c.args(["db", "init"]);
    assert_ok(&rig.run(&mut c, vec![]), "db init");
    let out = rig.load();
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(err(&out).contains("no accepted configuration content is recorded yet"), "{}", err(&out));
    assert_ok(&rig.accept(), "accept");
    assert_ok(&rig.load(), "after accept");
}

#[test]
fn a_file_never_accepted_is_refused_on_a_first_install_too() {
    let rig = Rig::bare();
    rig.write(&rig.base());
    let out = rig.load();
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(err(&out).contains("no accepted configuration content is recorded yet"), "{}", err(&out));
    assert_content_refusal(&rig.check(), "check of a file never accepted");
}

#[test]
fn the_built_in_table_is_recorded_and_a_file_that_appears_later_must_be_accepted() {
    let rig = Rig::bare();
    assert_ok(&rig.load(), "the built-in table");
    assert!(rig.state_policy().is_some() && rig.state_policy() == rig.db_policy());

    rig.write(&rig.base());
    assert_content_refusal(&rig.load(), "a file that appears");
    assert_content_refusal(&rig.check(), "check of a file that appears");
    assert_ok(&rig.accept(), "accept");
    assert_ok(&rig.load(), "after accept");
}

#[test]
fn check_on_an_install_that_never_loaded_reports_no_recorded_content() {
    let rig = Rig::bare();
    let checked = rig.check();
    assert_ok(&checked, "check before any load");
    assert!(text(&checked).contains("content: not yet recorded"), "{}", text(&checked));
    assert!(!rig.state_path().exists(), "check writes nothing");
}

// ------------------------------------------------------------------ the two copies

#[test]
fn a_difference_from_either_copy_refuses_and_a_missing_copy_is_refilled() {
    let rig = Rig::recorded();
    let policy = rig.state_policy().unwrap();
    let other = policy.replace("default=created", "default=touched");
    assert_ne!(policy, other);

    rig.set_db_policy(Some(&other));
    assert_content_refusal(&rig.load(), "db copy differs");
    assert_content_refusal(&rig.check(), "db copy differs, check");
    rig.set_db_policy(Some(&policy));
    rig.set_state_policy(Some(&other));
    assert_content_refusal(&rig.load(), "state copy differs");
    rig.set_state_policy(Some(&policy));

    rig.set_db_policy(None);
    assert_ok(&rig.load(), "the db copy is missing and the state copy agrees");
    assert_eq!(rig.db_policy().as_deref(), Some(policy.as_str()));

    rig.set_state_policy(None);
    assert_ok(&rig.load(), "the state copy is missing and the db copy agrees");
    assert_eq!(rig.state_policy().as_deref(), Some(policy.as_str()));

    rig.set_state_policy(None);
    rig.write(&rig.base().replace("trash = \"none\"", "trash = \"24h\""));
    assert_content_refusal(&rig.load(), "one copy missing, the other differs from the file");
}

#[test]
fn an_unreadable_recorded_policy_is_a_config_error_never_an_absence() {
    let rig = Rig::recorded();
    let policy = rig.state_policy().unwrap();

    rig.set_state_policy(Some("garbage"));
    for out in [rig.load(), rig.check()] {
        assert_content_refusal(&out, "garbage in the state file");
    }
    rig.set_state_policy(Some(&policy));

    rig.set_db_policy(Some("garbage"));
    for out in [rig.load(), rig.check()] {
        assert_content_refusal(&out, "garbage in the database");
    }
    rig.set_db_policy(Some(&policy));

    rig.set_state_policy(Some(""));
    let out = rig.load();
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(err(&out).contains("MOIRA-E-CONFIG"), "{}", err(&out));
    assert_eq!(rig.db_policy().as_deref(), Some(policy.as_str()));
}

#[test]
fn a_configuration_removed_after_acceptance_is_the_disappearance_error() {
    let rig = Rig::recorded();
    std::fs::remove_file(rig.home.join("config.toml")).unwrap();
    let out = rig.load();
    assert_eq!(out.status.code(), Some(1));
    assert!(err(&out).contains("has disappeared") && !err(&out).contains("changed since"), "{}", err(&out));
}

// --------------------------------------------------------------------------- accept

#[test]
fn accept_records_identities_and_content_together() {
    let rig = Rig::recorded();
    let old_policy = rig.state_policy().unwrap();

    std::fs::rename(rig.at("touch"), rig.at("touch-old")).unwrap();
    std::fs::create_dir(rig.at("touch")).unwrap();
    rig.write(&rig.base().replace("trash = \"none\"", "trash = \"24h\""));

    let loaded = rig.load();
    assert_eq!(loaded.status.code(), Some(1), "{}", err(&loaded));
    assert!(err(&loaded).contains("moira config accept"));

    assert_ok(&rig.accept(), "accept");
    assert_ne!(rig.state_policy().unwrap(), old_policy);
    assert_eq!(rig.state_policy(), rig.db_policy());
    assert!(text(&rig.accept()).contains("configuration content"));
    assert_ok(&rig.load(), "both the identity and the content are accepted");
    let checked = rig.check();
    assert_ok(&checked, "check");
    assert!(text(&checked).contains("content: accepted") && !text(&checked).contains("fingerprint=changed"), "{}", text(&checked));
}

// -------------------------------------------------------------------- hook and page

#[test]
fn a_hook_grants_and_renews_nothing_while_the_content_is_unaccepted() {
    let rig = Rig::recorded();
    for out in &rig.hook_write("w1", &rig.at("created/A/f.txt")) {
        assert_eq!(out.status.code(), Some(0), "{}", err(out));
    }
    assert_eq!(rig.rights(), 1, "an accepted configuration lets the hook grant");

    rig.write(&rig.base().replace("[default]\nmode = \"created\"", "[default]\nmode = \"touched\""));
    let before = rig.db_bytes();
    for out in &rig.hook_write("w2", &rig.at("created/B/f.txt")) {
        assert_eq!(out.status.code(), Some(0), "{}", err(out));
        assert!(out.stdout.is_empty(), "stdout: {:?}", text(out));
    }
    assert_eq!(rig.rights(), 1, "no right is granted while the content is unaccepted");

    for out in &rig.hook_write("w3", &rig.at("created/A/g.txt")) {
        assert_eq!(out.status.code(), Some(0), "{}", err(out));
        assert!(out.stdout.is_empty(), "stdout: {:?}", text(out));
    }
    assert_eq!(rig.db_bytes(), before, "nothing was written to the database");
}

#[test]
fn a_page_save_records_nothing_and_the_next_rm_is_refused_until_accept() {
    let rig = Rig::recorded();
    let (state, db) = (std::fs::read(rig.state_path()).unwrap(), rig.db_policy());

    let mut doc: Document = config::parse_document(&rig.base()).unwrap();
    doc.default.trash = "24h".into();
    let registry = Registry::open_read_only(&rig.home).unwrap();
    let base = config::content_fingerprint(rig.base().as_bytes());
    let (saved, _) = config::save_document(&SystemFolders, &rig.dirs(), &registry, &doc, &base).unwrap();
    assert_eq!(saved, config::Saved::Written);
    assert_eq!(std::fs::read(rig.state_path()).unwrap(), state, "the page never records a policy");
    assert_eq!(rig.db_policy(), db);

    let victim = rig.at("created/victim");
    std::fs::create_dir_all(&victim).unwrap();
    let rm = |rig: &Rig| {
        let mut c = rig.command(rig.now());
        c.args(["rm", &victim]).env("CLAUDE_CODE_SESSION_ID", S1).current_dir(&rig.sb.root);
        rig.run(&mut c, vec![])
    };
    assert_content_refusal(&rm(&rig), "rm after a page save");
    assert_ok(&rig.accept(), "accept");
    let after = rm(&rig);
    assert!(!err(&after).contains("changed since last accepted"), "{}", err(&after));
}

// --------------------------------------------------- what the operator confirms

#[test]
fn the_accept_prompt_lists_content_differences_and_changed_identities() {
    let rig = Rig::recorded();
    rig.write(&format!("{}[rights]\nduration = \"30d\"\nrenew_grant = true\n", rig.base()));
    rig.replace_touch();
    assert_ok(&rig.accept(), "accept");
    let shown = rig.prompt();
    assert!(shown.contains("rights.duration 1d -> 30d") && shown.contains("rights.renew_grant false -> true"), "{shown}");
    assert!(shown.contains("locations whose identity changed") && shown.contains(&rig.at("touch")), "{shown}");
    assert!(shown.contains("configuration content and the identities"), "{shown}");

    assert_ok(&rig.accept(), "accept again");
    assert!(rig.prompt().contains("nothing changed since the last acceptance"), "{}", rig.prompt());

    let fresh = Rig::bare();
    fresh.write(&fresh.base());
    assert_ok(&fresh.accept(), "first acceptance");
    assert!(fresh.prompt().contains("no content recorded yet"), "{}", fresh.prompt());
}

#[test]
fn a_configuration_that_changes_while_confirming_is_refused_and_nothing_is_recorded() {
    let rig = Rig::recorded();
    let (policy, state, db) = (rig.state_policy(), std::fs::read(rig.state_path()).unwrap(), rig.db_bytes());
    rig.write(&rig.base().replace("trash = \"none\"", "trash = \"24h\""));

    let mut c = rig.operator(rig.now());
    c.args(["config", "accept"]);
    let swapped = rig.base().replace("[default]\nmode = \"created\"", "[default]\nmode = \"touched\"");
    let target = rig.home.join("config.toml");
    std::fs::write(
        format!("{}.rewrite", rig.sb.root.join("answer.txt").display()),
        format!("{}\n{swapped}", target.display()),
    )
    .unwrap();
    let out = rig.run(&mut c, vec![]);
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(err(&out).contains("MOIRA-E-CONFIG") && err(&out).contains("changed while confirming"), "{}", err(&out));
    assert_eq!(rig.state_policy(), policy);
    assert_eq!(std::fs::read(rig.state_path()).unwrap(), state);
    assert_eq!(rig.db_bytes(), db);
    assert_content_refusal(&rig.load(), "the swapped content is still unaccepted");
}

#[test]
fn a_refusal_names_both_causes_when_locations_and_content_changed() {
    let rig = Rig::recorded();
    rig.write(&format!("{}[rights]\nrenew_grant = true\n", rig.base()));
    rig.replace_touch();
    let both = |out: &Output, what: &str| {
        assert_eq!(out.status.code(), Some(1), "{what}: {}", err(out));
        let e = err(out);
        assert!(e.contains("MOIRA-E-CONFIG") && e.contains("locations and configuration content"), "{what}: {e}");
    };
    both(&rig.load(), "purge");
    both(&rig.check(), "config check");
    let mut c = rig.operator(rig.now());
    c.args(["clock", "reset"]);
    both(&rig.run(&mut c, vec![]), "clock reset, read-only load");
}

#[test]
fn a_recorded_policy_that_is_not_text_is_a_config_refusal_and_accept_replaces_it() {
    let rig = Rig::recorded();
    rig.set_db_policy_blob();
    for (what, out) in [("load", rig.load()), ("check", rig.check())] {
        assert_content_refusal(&out, what);
        assert!(!err(&out).contains("MOIRA-E-DB"), "{what}: {}", err(&out));
    }
    assert_ok(&rig.accept(), "accept");
    assert_ok(&rig.load(), "after accept");
    assert_eq!(rig.state_policy(), rig.db_policy());
}
