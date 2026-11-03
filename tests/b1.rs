//! `moira hook`: the observer's windows, its exit-code contract and the scope
//! taken from the payload. The binary tests run with a cleared environment and
//! the test redirections, so they never reach the real application data or the
//! real trash.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{plain_env, sandbox, RealTrash, Sandbox};
use moira::caller::Env;
use moira::registry::Registry;
use moira::scope::{self, GitProgram};
use moira::windows::{self, State, WindowStore};
use serde_json::{json, Value};

const NOW: i64 = 1_800_000_000;
const S1: &str = "11111111-1111-4111-8111-111111111111";
const S2: &str = "22222222-2222-4222-8222-222222222222";

struct Rig {
    sb: Sandbox,
    home: PathBuf,
    _real: RealTrash,
}

impl Rig {
    /// The data folder exists with an empty main database.
    fn new() -> Rig {
        let rig = Rig::bare();
        Registry::create(&rig.home).unwrap();
        rig
    }

    /// The data folder does not exist: nothing has ever run.
    fn bare() -> Rig {
        let sb = sandbox();
        Rig {
            home: sb.root.join("home"),
            _real: RealTrash::watch(&sb.root),
            sb,
        }
    }

    fn command(&self, extra: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("MOIRA_TEST", "1")
            .env("MOIRA_HOME", &self.home)
            .env("MOIRA_TRASH_ROOT", self.sb.root.join("trash-root"));
        for (k, v) in extra {
            c.env(k, v);
        }
        c.current_dir(&self.sb.root);
        c
    }

    /// Runs `moira <args>` with `stdin` written from another thread, so a payload
    /// larger than the pipe cannot deadlock the test.
    fn run(&self, extra: &[(&str, &str)], args: &[&str], stdin: Vec<u8>) -> Output {
        let mut c = self.command(extra);
        c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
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
        rx.recv_timeout(Duration::from_secs(60)).expect("the hook ended").unwrap()
    }

    fn hook_raw(&self, extra: &[(&str, &str)], event: &str, stdin: Vec<u8>) -> Output {
        self.run(extra, &["hook", event], stdin)
    }

    /// Delivers `payload` as `event` at the injected time `now`.
    fn send_at(&self, now: i64, event: &str, payload: &Value) -> Output {
        let now = now.to_string();
        self.hook_raw(&[("MOIRA_NOW", now.as_str())], event, serde_json::to_vec(payload).unwrap())
    }

    fn send(&self, event: &str, payload: &Value) -> Output {
        self.send_at(NOW, event, payload)
    }

    fn cwd(&self) -> String {
        self.sb.root.to_str().unwrap().to_string()
    }

    fn payload(&self, event: &str, session: &str) -> Value {
        json!({"hook_event_name": event, "session_id": session, "cwd": self.cwd()})
    }

    fn tool(&self, event: &str, session: &str, tool: &str, id: &str, agent: Option<&str>) -> Value {
        let mut p = self.payload(event, session);
        p["tool_name"] = json!(tool);
        p["tool_use_id"] = json!(id);
        p["agent_id"] = json!(agent);
        let file = self.sb.root.join("x.txt");
        p["tool_input"] = json!({"file_path": file.to_str().unwrap(), "notebook_path": file.to_str().unwrap()});
        p
    }

    fn pre(&self, session: &str, id: &str, tool: &str) -> Output {
        self.send("PreToolUse", &self.tool("PreToolUse", session, tool, id, None))
    }

    fn windows_file(&self) -> PathBuf {
        windows::file_in(&self.home)
    }

    fn state_at(&self, now: i64, session: &str, id: &str) -> Option<State> {
        if !self.windows_file().is_file() {
            return None;
        }
        WindowStore::open(&self.home).unwrap().window(session, id, now).unwrap().map(|w| w.state)
    }

    fn state(&self, session: &str, id: &str) -> Option<State> {
        self.state_at(NOW, session, id)
    }

    fn rows(&self) -> i64 {
        if !self.windows_file().is_file() {
            return 0;
        }
        let c = rusqlite::Connection::open(self.windows_file()).unwrap();
        c.query_row("SELECT count(*) FROM windows", [], |r| r.get(0)).unwrap()
    }
}

/// Exit code 0, empty stdout; returns the lines written on stderr.
fn quiet(out: &Output) -> Vec<String> {
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    String::from_utf8_lossy(&out.stderr).lines().map(str::to_string).collect()
}

fn silent(out: &Output) {
    assert_eq!(quiet(out), Vec::<String>::new());
}

// ------------------------------------------------------------ exit-code contract

#[test]
fn the_hook_exits_zero_with_an_empty_stdout_for_every_input() {
    let rig = Rig::new();
    std::fs::write(rig.home.join("config.toml"), "this is = not [valid").unwrap();
    let good = rig.tool("PreToolUse", S1, "Write", "t1", None);
    let with = |f: &dyn Fn(&mut Value)| {
        let mut p = good.clone();
        f(&mut p);
        serde_json::to_vec(&p).unwrap()
    };
    let cases: Vec<(&str, &str, Vec<u8>, bool)> = vec![
        ("empty stdin", "PreToolUse", vec![], true),
        ("malformed JSON", "PreToolUse", b"{\"session_id\": ".to_vec(), true),
        ("binary garbage", "PreToolUse", vec![0xff, 0xfe, 0x00, 0x80], true),
        ("JSON null", "PreToolUse", b"null".to_vec(), true),
        ("JSON array", "PreToolUse", b"[1,2]".to_vec(), true),
        ("empty object", "PreToolUse", b"{}".to_vec(), true),
        ("oversize stdin", "PreToolUse", vec![b' '; 17 * 1024 * 1024], true),
        ("unknown event", "Nonsense", serde_json::to_vec(&good).unwrap(), true),
        ("unknown tool", "PreToolUse", with(&|p| p["tool_name"] = json!("Teleport")), false),
        ("session id of the wrong type", "PreToolUse", with(&|p| p["session_id"] = json!(7)), true),
        ("session id not a UUID", "PreToolUse", with(&|p| p["session_id"] = json!("abc")), true),
        ("missing tool_use_id", "PreToolUse", with(&|p| { p.as_object_mut().unwrap().remove("tool_use_id"); }), true),
        ("missing cwd", "PreToolUse", with(&|p| { p.as_object_mut().unwrap().remove("cwd"); }), true),
        ("relative cwd", "PreToolUse", with(&|p| p["cwd"] = json!("work")), true),
        ("cwd that does not exist", "PreToolUse", with(&|p| p["cwd"] = json!(rig.sb.root.join("gone").to_str().unwrap())), true),
        ("event name of another event", "PreToolUse", with(&|p| p["hook_event_name"] = json!("Stop")), true),
        ("SubagentStop without agent_id", "SubagentStop", serde_json::to_vec(&rig.payload("SubagentStop", S1)).unwrap(), true),
    ];
    for (name, event, stdin, expect_line) in cases {
        let lines = quiet(&rig.hook_raw(&[], event, stdin));
        assert_eq!(lines.len(), usize::from(expect_line), "{name}: {lines:?}");
    }
    let no_event = rig.run(&[], &["hook"], b"{}".to_vec());
    assert_eq!(quiet(&no_event).len(), 1);
    assert_eq!(rig.rows(), 0, "no refused input left a window");
}

#[test]
fn an_unwritable_windows_database_is_one_stderr_line_and_exit_zero() {
    let rig = Rig::new();
    std::fs::create_dir(rig.windows_file()).unwrap();
    let lines = quiet(&rig.pre(S1, "t1", "Write"));
    assert_eq!(lines.len(), 1, "{lines:?}");
}

#[test]
fn a_missing_data_folder_records_nothing_and_does_not_create_the_folder() {
    let rig = Rig::bare();
    assert_eq!(quiet(&rig.pre(S1, "t1", "Write")).len(), 1);
    assert!(!rig.home.exists());
}

#[test]
fn the_hook_is_accepted_from_a_claude_code_tool_call() {
    let rig = Rig::new();
    let p = serde_json::to_vec(&rig.tool("PreToolUse", S1, "Write", "t1", None)).unwrap();
    let out = rig.hook_raw(
        &[("CLAUDECODE", "1"), ("MOIRA_FAKE_CHAIN", r"C:\tools\claude.exe"), ("MOIRA_NOW", "1800000000")],
        "PreToolUse",
        p,
    );
    silent(&out);
    assert_eq!(rig.state(S1, "t1"), Some(State::Open));
}

// ----------------------------------------------------------------------- windows

#[test]
fn a_pre_of_each_write_or_shell_tool_opens_a_window_and_other_tools_open_none() {
    let rig = Rig::new();
    for (n, tool) in ["Write", "Edit", "MultiEdit", "NotebookEdit", "Bash", "PowerShell"].iter().enumerate() {
        silent(&rig.pre(S1, &format!("w{n}"), tool));
        assert_eq!(rig.state(S1, &format!("w{n}")), Some(State::Open), "{tool}");
    }
    for (n, tool) in ["Read", "Task", ""].iter().enumerate() {
        silent(&rig.pre(S1, &format!("o{n}"), tool));
        assert_eq!(rig.state(S1, &format!("o{n}")), None, "{tool}");
    }
    assert_eq!(rig.rows(), 6);
}

#[test]
fn the_window_records_the_tool_the_agent_the_cwd_and_the_time() {
    let rig = Rig::new();
    let p = rig.tool("PreToolUse", S1, "Edit", "t1", Some("agent-7"));
    silent(&rig.send_at(NOW + 5, "PreToolUse", &p));
    silent(&rig.send_at(NOW + 5, "PreToolUse", &rig.tool("PreToolUse", S1, "Write", "t2", None)));
    let store = WindowStore::open(&rig.home).unwrap();
    let w = store.window(S1, "t1", NOW + 5).unwrap().unwrap();
    assert_eq!(
        (w.tool_name.as_str(), w.agent_id.as_deref(), w.cwd.as_str(), w.opened_at, w.state),
        ("Edit", Some("agent-7"), rig.cwd().as_str(), NOW + 5, State::Open)
    );
    assert_eq!(store.window(S1, "t2", NOW + 5).unwrap().unwrap().agent_id, None);
}

#[test]
fn the_payload_session_wins_over_the_hook_process_environment() {
    let rig = Rig::new();
    let p = serde_json::to_vec(&rig.tool("PreToolUse", S1, "Write", "t1", None)).unwrap();
    silent(&rig.hook_raw(&[("CLAUDE_CODE_SESSION_ID", S2), ("MOIRA_NOW", "1800000000")], "PreToolUse", p));
    assert_eq!(rig.state(S1, "t1"), Some(State::Open));
    assert_eq!(rig.state(S2, "t1"), None);
}

#[test]
fn a_session_id_in_capitals_is_the_same_session() {
    let rig = Rig::new();
    silent(&rig.pre(&S1.to_uppercase(), "t1", "Write"));
    assert_eq!(rig.state(S1, "t1"), Some(State::Open));
}

#[test]
fn a_post_or_a_failure_closes_the_window_and_a_second_post_changes_nothing() {
    let rig = Rig::new();
    for (id, event, state) in [("a", "PostToolUse", State::Closed), ("b", "PostToolUseFailure", State::Failed)] {
        silent(&rig.pre(S1, id, "Write"));
        silent(&rig.send_at(NOW + 1, event, &rig.tool(event, S1, "Write", id, None)));
        assert_eq!(rig.state(S1, id), Some(state), "{event}");
        silent(&rig.send_at(NOW + 9, event, &rig.tool(event, S1, "Write", id, None)));
        silent(&rig.send_at(NOW + 9, "PostToolUseFailure", &rig.tool("PostToolUseFailure", S1, "Write", id, None)));
        let closed_at: i64 = rusqlite::Connection::open(rig.windows_file())
            .unwrap()
            .query_row("SELECT closed_at FROM windows WHERE tool_use_id = ?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(closed_at, NOW + 1, "{event}");
    }
}

#[test]
fn a_post_use_with_an_error_in_its_response_fails_the_window_and_a_success_does_not() {
    let rig = Rig::new();
    let cases = [
        ("err", Some(json!({"error": "EPERM: operation not permitted"})), State::Failed),
        ("empty", Some(json!({"error": ""})), State::Closed),
        ("nonstring", Some(json!({"error": 3})), State::Closed),
        ("ok", Some(json!({"type": "create", "structuredPatch": []})), State::Closed),
        ("text", Some(json!("done")), State::Closed),
        ("none", None, State::Closed),
    ];
    for (id, response, expected) in cases {
        silent(&rig.pre(S1, id, "NotebookEdit"));
        let mut post = rig.tool("PostToolUse", S1, "NotebookEdit", id, None);
        if let Some(r) = response {
            post["tool_response"] = r;
        }
        silent(&rig.send_at(NOW + 1, "PostToolUse", &post));
        assert_eq!(rig.state(S1, id), Some(expected), "{id}");
    }
}

#[test]
fn a_post_that_does_not_match_its_pre_closes_nothing_and_says_so() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "t1", "Write"));
    silent(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Edit", "t2", Some("agent-1"))));
    let wrong = [
        rig.tool("PostToolUse", S1, "Edit", "t1", None),
        rig.tool("PostToolUse", S1, "Write", "t1", Some("agent-1")),
        rig.tool("PostToolUse", S1, "Edit", "t2", None),
        rig.tool("PostToolUse", S1, "Edit", "t2", Some("agent-2")),
        rig.tool("PostToolUse", S1, "Write", "t2", Some("agent-1")),
    ];
    for post in wrong {
        let lines = quiet(&rig.send_at(NOW + 1, "PostToolUse", &post));
        assert_eq!(lines.len(), 1, "{post}: {lines:?}");
    }
    assert_eq!(rig.state(S1, "t1"), Some(State::Open));
    assert_eq!(rig.state(S1, "t2"), Some(State::Open));
    silent(&rig.send_at(NOW + 1, "PostToolUse", &rig.tool("PostToolUse", S1, "Edit", "t2", Some("agent-1"))));
    assert_eq!(rig.state(S1, "t2"), Some(State::Closed));
}

#[test]
fn a_post_dated_before_its_pre_makes_the_window_uncertain() {
    let rig = Rig::new();
    silent(&rig.send_at(NOW, "PreToolUse", &rig.tool("PreToolUse", S1, "Write", "t1", None)));
    silent(&rig.send_at(NOW - 1, "PostToolUse", &rig.tool("PostToolUse", S1, "Write", "t1", None)));
    assert_eq!(rig.state(S1, "t1"), Some(State::Uncertain));
}

#[test]
fn an_id_over_256_bytes_ignores_the_event_and_a_long_batch_id_is_skipped() {
    let rig = Rig::new();
    let long = "x".repeat(257);
    let edge = "y".repeat(256);
    let lines = quiet(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", &long, None)));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let lines = quiet(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", "t1", Some(&long))));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let mut long_session = rig.tool("PreToolUse", S1, "Write", "t1", None);
    long_session["session_id"] = json!(format!("{S1}{}", "0".repeat(300)));
    assert_eq!(quiet(&rig.send("PreToolUse", &long_session)).len(), 1);
    assert_eq!(rig.rows(), 0);
    silent(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", &edge, None)));
    assert_eq!(rig.state(S1, &edge), Some(State::Open));
    let lines = quiet(&rig.send_at(NOW + 1, "PostToolUse", &rig.tool("PostToolUse", S1, "Write", &long, None)));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let mut batch = rig.payload("PostToolBatch", S1);
    batch["tool_calls"] = json!([{"tool_use_id": long}, {"tool_use_id": edge}]);
    silent(&rig.send("PostToolBatch", &batch));
    assert_eq!(rig.state(S1, &edge), Some(State::Uncertain));
    let mut sub = rig.payload("SubagentStop", S1);
    sub["agent_id"] = json!(long);
    assert_eq!(quiet(&rig.send("SubagentStop", &sub)).len(), 1);
}

#[test]
fn a_post_without_a_pre_records_nothing() {
    let rig = Rig::new();
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "ghost", None)));
    assert_eq!(rig.state(S1, "ghost"), None);
    assert!(!rig.windows_file().exists(), "a Post alone does not even create the database");
    silent(&rig.pre(S1, "other", "Write"));
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "ghost", None)));
    assert_eq!(rig.state(S1, "ghost"), None);
    assert_eq!(rig.rows(), 1);
}

#[test]
fn a_post_of_a_tool_that_is_not_observed_changes_nothing() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "t1", "Write"));
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Read", "t1", None)));
    assert_eq!(rig.state(S1, "t1"), Some(State::Open));
}

#[test]
fn the_batch_marks_uncertain_the_open_windows_it_lists_and_creates_no_row() {
    let rig = Rig::new();
    for id in ["a", "b", "c"] {
        silent(&rig.pre(S1, id, "Write"));
    }
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "c", None)));
    let mut batch = rig.payload("PostToolBatch", S1);
    batch["tool_calls"] = json!([
        {"tool_name": "Write", "tool_use_id": "a", "tool_input": {}, "tool_response": "x"},
        {"tool_name": "Write", "tool_use_id": "c", "tool_input": {}, "tool_response": "x"},
        {"tool_name": "Edit", "tool_use_id": "never-sent", "tool_input": {}, "tool_response": "<tool_use_error>"},
    ]);
    silent(&rig.send("PostToolBatch", &batch));
    assert_eq!(rig.state(S1, "a"), Some(State::Uncertain));
    assert_eq!(rig.state(S1, "b"), Some(State::Open));
    assert_eq!(rig.state(S1, "c"), Some(State::Closed));
    assert_eq!(rig.state(S1, "never-sent"), None);
    assert_eq!(rig.rows(), 3);
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "a", None)));
    assert_eq!(rig.state(S1, "a"), Some(State::Uncertain), "a late Post does not reopen a decision");
}

#[test]
fn stop_and_the_prompt_mark_the_main_agent_windows_and_leave_the_sub_agents_alone() {
    let rig = Rig::new();
    for event in ["Stop", "UserPromptSubmit"] {
        let rig_id = |s: &str| format!("{event}-{s}");
        silent(&rig.pre(S1, &rig_id("main"), "Write"));
        silent(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", &rig_id("sub"), Some("agent-1"))));
        silent(&rig.pre(S2, &rig_id("other"), "Write"));
        silent(&rig.send(event, &rig.payload(event, S1)));
        assert_eq!(rig.state(S1, &rig_id("main")), Some(State::Uncertain), "{event}");
        assert_eq!(rig.state(S1, &rig_id("sub")), Some(State::Open), "{event}");
        assert_eq!(rig.state(S2, &rig_id("other")), Some(State::Open), "{event}");
    }
}

#[test]
fn a_sub_agent_stop_marks_only_that_agent() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "main", "Write"));
    silent(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", "a1", Some("agent-1"))));
    silent(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", "a2", Some("agent-2"))));
    let mut stop = rig.payload("SubagentStop", S1);
    stop["agent_id"] = json!("agent-1");
    silent(&rig.send("SubagentStop", &stop));
    assert_eq!(rig.state(S1, "a1"), Some(State::Uncertain));
    assert_eq!(rig.state(S1, "a2"), Some(State::Open));
    assert_eq!(rig.state(S1, "main"), Some(State::Open));
}

#[test]
fn the_end_of_a_session_marks_all_its_open_windows() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "main", "Write"));
    silent(&rig.send("PreToolUse", &rig.tool("PreToolUse", S1, "Write", "sub", Some("agent-1"))));
    silent(&rig.pre(S1, "done", "Write"));
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "done", None)));
    silent(&rig.pre(S2, "other", "Write"));
    silent(&rig.send("SessionEnd", &rig.payload("SessionEnd", S1)));
    assert_eq!(rig.state(S1, "main"), Some(State::Uncertain));
    assert_eq!(rig.state(S1, "sub"), Some(State::Uncertain));
    assert_eq!(rig.state(S1, "done"), Some(State::Closed));
    assert_eq!(rig.state(S2, "other"), Some(State::Open));
}

#[test]
fn a_window_older_than_660_seconds_is_uncertain_and_stays_so_when_its_post_arrives() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "slow", "Write"));
    assert_eq!(rig.state_at(NOW + 660, S1, "slow"), Some(State::Open));
    assert_eq!(rig.state_at(NOW + 661, S1, "slow"), Some(State::Uncertain));
    silent(&rig.send_at(NOW + 700, "PostToolUse", &rig.tool("PostToolUse", S1, "Write", "slow", None)));
    assert_eq!(rig.state_at(NOW + 700, S1, "slow"), Some(State::Uncertain));
    assert_eq!(rig.state_at(NOW + 5, S1, "slow"), Some(State::Uncertain), "the stored state no longer says open");
}

// ------------------------------------------------------ the database files

#[test]
fn a_corrupt_windows_database_is_replaced_and_the_call_still_succeeds() {
    let rig = Rig::new();
    std::fs::write(rig.windows_file(), vec![0xa5; 8192]).unwrap();
    silent(&rig.pre(S1, "t1", "Write"));
    assert_eq!(rig.state(S1, "t1"), Some(State::Open));
}

#[test]
fn a_deleted_windows_database_loses_the_open_window_and_its_post_grants_nothing() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "t1", "Write"));
    for suffix in ["", "-wal", "-shm"] {
        let mut name = rig.windows_file().into_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(name);
    }
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "t1", None)));
    assert_eq!(rig.state(S1, "t1"), None);
    silent(&rig.pre(S1, "t2", "Write"));
    assert_eq!(rig.rows(), 1);
    assert_eq!(rig.state(S1, "t1"), None);
}

#[test]
fn no_hook_event_writes_the_main_database() {
    let rig = Rig::new();
    let main = rig.home.join("moira.db");
    let wal = rig.home.join("moira.db-wal");
    let snapshot = || (std::fs::read(&main).unwrap(), std::fs::read(&wal).ok());
    let before = snapshot();
    let mut batch = rig.payload("PostToolBatch", S1);
    batch["tool_calls"] = json!([{"tool_use_id": "t1"}]);
    let mut sub = rig.payload("SubagentStop", S1);
    sub["agent_id"] = json!("agent-1");
    silent(&rig.pre(S1, "t1", "Write"));
    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "t1", None)));
    silent(&rig.send("PostToolUseFailure", &rig.tool("PostToolUseFailure", S1, "Edit", "t2", None)));
    silent(&rig.send("PostToolBatch", &batch));
    silent(&rig.send("SubagentStop", &sub));
    for event in ["Stop", "UserPromptSubmit", "SessionEnd"] {
        silent(&rig.send(event, &rig.payload(event, S1)));
    }
    assert_eq!(snapshot(), before);
    let reg = Registry::open(&rig.home).unwrap();
    assert!(reg.session(S1).unwrap().is_none());
    assert!(reg.rights_of(&moira::identity::Identity::new(1, [0; 16])).unwrap().is_empty());
}

#[test]
fn rm_mktemp_ls_and_purge_never_create_or_open_the_windows_database() {
    let rig = Rig::bare();
    let work = rig.sb.root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let env = [("CLAUDE_CODE_SESSION_ID", S1)];
    let made = rig.run(&env, &["mktemp", "--in", work.to_str().unwrap()], vec![]);
    assert_eq!(made.status.code(), Some(0), "{}", String::from_utf8_lossy(&made.stderr));
    let dir = String::from_utf8(made.stdout).unwrap().trim().to_string();
    for args in [vec!["ls"], vec!["rm", dir.as_str()], vec!["purge"]] {
        let out = rig.run(&env, &args, vec![]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(!rig.windows_file().exists());
    assert!(rig.home.join("moira.db").is_file());
}

#[test]
fn only_the_observer_and_the_store_name_the_windows_store_in_the_source() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut users = Vec::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") && std::fs::read_to_string(&path).unwrap().contains("WindowStore") {
            users.push(path.file_name().unwrap().to_str().unwrap().to_string());
        }
    }
    users.sort();
    assert_eq!(users, ["observe.rs", "windows.rs"]);
}

#[test]
fn parallel_hook_processes_lose_no_window() {
    let rig = Rig::new();
    silent(&rig.pre(S1, "first", "Write"));
    std::thread::scope(|s| {
        for n in 0..8 {
            let rig = &rig;
            s.spawn(move || {
                silent(&rig.pre(S1, &format!("p{n}"), "Write"));
                if n % 2 == 0 {
                    silent(&rig.send("PostToolUse", &rig.tool("PostToolUse", S1, "Write", "first", None)));
                }
            });
        }
    });
    assert_eq!(rig.rows(), 9);
    assert_eq!(rig.state(S1, "first"), Some(State::Closed));
    for n in 0..8 {
        assert_eq!(rig.state(S1, &format!("p{n}")), Some(State::Open));
    }
}

#[test]
fn parallel_first_calls_create_the_database_once() {
    let rig = Rig::new();
    std::thread::scope(|s| {
        for n in 0..6 {
            let rig = &rig;
            s.spawn(move || silent(&rig.pre(S2, &format!("c{n}"), "Edit")));
        }
    });
    assert_eq!(rig.rows(), 6);
}

// -------------------------------------------------------------- the payload scope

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
    git(path, &["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x"]);
    path.to_path_buf()
}

fn rm_env(session: &str) -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("CLAUDE_CODE_SESSION_ID".into(), session.into()));
    Env::from_pairs(pairs)
}

fn registry() -> (tempfile::TempDir, Registry) {
    let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
    let r = Registry::create(d.path()).unwrap();
    (d, r)
}

#[test]
fn the_payload_scope_is_the_scope_rm_resolves_in_a_repository() {
    let sb = sandbox();
    let main = repo(&sb.root.join("main"));
    git(&main, &["worktree", "add", "-q", sb.root.join("wt").to_str().unwrap()]);
    let (_d, reg) = registry();
    let system = GitProgram::system;
    for cwd in [main.clone(), sb.root.join("wt")] {
        let from_payload = scope::resolve_payload(&reg, S1, &cwd, &plain_env(), &system).unwrap();
        let from_rm = scope::resolve_with(&reg, &cwd, &rm_env(S1), &system).unwrap();
        assert!(from_payload.key.starts_with("repo:"), "{}", from_payload.key);
        assert_eq!(from_payload.key, from_rm.key);
    }
    let a = scope::resolve_payload(&reg, S1, &main, &plain_env(), &system).unwrap().key;
    let b = scope::resolve_payload(&reg, S1, &sb.root.join("wt"), &plain_env(), &system).unwrap().key;
    assert_eq!(a, b, "a worktree shares the scope of its repository");
}

#[test]
fn the_payload_scope_outside_a_repository_is_the_session_scope_of_rm() {
    let sb = sandbox();
    let (_d, reg) = registry();
    let system = GitProgram::system;
    let from_payload = scope::resolve_payload(&reg, S1, &sb.root, &plain_env(), &system).unwrap();
    let from_rm = scope::resolve_with(&reg, &sb.root, &rm_env(S1), &system).unwrap();
    assert_eq!(from_payload.key, format!("session:{S1}"));
    assert_eq!(from_payload.key, from_rm.key);
    let upper = scope::resolve_payload(&reg, &S1.to_uppercase(), &sb.root, &plain_env(), &system).unwrap();
    assert_eq!(upper.key, from_rm.key);
    let other_session_in_env = scope::resolve_payload(&reg, S1, &sb.root, &rm_env(S2), &system).unwrap();
    assert_eq!(other_session_in_env.key, from_rm.key, "the payload session wins over the environment");
}

#[test]
fn a_recorded_session_keeps_its_first_scope_whatever_the_payload_cwd() {
    let sb = sandbox();
    let main = repo(&sb.root.join("main"));
    let plain = sb.root.join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    let (_d, mut reg) = registry();
    let system = GitProgram::system;
    let mut first = scope::resolve_payload(&reg, S1, &main, &plain_env(), &system).unwrap();
    scope::commit(&mut reg, &mut first, NOW).unwrap();
    let later = scope::resolve_payload(&reg, S1, &plain, &plain_env(), &system).unwrap();
    assert_eq!((later.key.as_str(), later.from_record), (first.key.as_str(), true));
    let rm = scope::resolve_with(&reg, &plain, &rm_env(S1), &system).unwrap();
    assert_eq!(rm.key, first.key);
}

#[test]
fn a_payload_that_names_no_usable_session_or_folder_has_no_scope() {
    let sb = sandbox();
    let (_d, reg) = registry();
    let system = GitProgram::system;
    for session in ["", "abc", "11111111-1111-4111-8111-11111111111", "not-a-uuid-at-all"] {
        assert!(scope::resolve_payload(&reg, session, &sb.root, &plain_env(), &system).is_err(), "{session:?}");
    }
    for cwd in [Path::new("relative"), Path::new(""), sb.root.join("gone").as_path()] {
        assert!(scope::resolve_payload(&reg, S1, cwd, &plain_env(), &system).is_err(), "{cwd:?}");
    }
    let file = sb.root.join("file.txt");
    std::fs::write(&file, "x").unwrap();
    assert!(scope::resolve_payload(&reg, S1, &file, &plain_env(), &system).is_err());
}
