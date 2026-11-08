//! `moira hook SessionStart` and `SubagentStart`: the one line of JSON they
//! print, and the guarantee that they touch nothing on disk. The binary runs
//! with a cleared environment and the test redirections.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{sandbox, Sandbox};
use moira::observe::EVENTS;
use serde_json::{json, Value};

const HINT_EVENTS: [&str; 2] = ["SessionStart", "SubagentStart"];

struct Rig {
    sb: Sandbox,
    home: PathBuf,
}

impl Rig {
    fn bare() -> Rig {
        let sb = sandbox();
        Rig { home: sb.root.join("home"), sb }
    }

    fn hook(&self, event: &str, stdin: Vec<u8>) -> Output {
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
            .current_dir(&self.sb.root)
            .args(["hook", event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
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

    fn payload(&self, event: &str) -> Vec<u8> {
        let cwd = self.sb.root.to_str().unwrap();
        serde_json::to_vec(&json!({
            "hook_event_name": event,
            "session_id": "11111111-1111-4111-8111-111111111111",
            "cwd": cwd,
        }))
        .unwrap()
    }
}

/// Parses the single JSON line the hook printed, after checking exit code 0.
fn hint(out: &Output, event: &str) -> String {
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout.clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "stdout: {text:?}");
    assert!(text.ends_with('\n'), "stdout: {text:?}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], event);
    v["hookSpecificOutput"]["additionalContext"].as_str().unwrap().to_string()
}

fn assert_hint_text(text: &str) {
    assert!(text.contains("moira mktemp"), "{text}");
    assert!(text.contains("TEMP"), "{text}");
}

/// Fails if the hook writes nothing to stdout or names another hookEventName.
#[test]
fn session_start_prints_the_hint_for_session_start() {
    let rig = Rig::bare();
    let out = rig.hook("SessionStart", rig.payload("SessionStart"));
    assert_hint_text(&hint(&out, "SessionStart"));
}

/// Fails if the hook writes nothing to stdout or names another hookEventName.
#[test]
fn subagent_start_prints_the_hint_for_subagent_start() {
    let rig = Rig::bare();
    let out = rig.hook("SubagentStart", rig.payload("SubagentStart"));
    assert_hint_text(&hint(&out, "SubagentStart"));
}

/// Fails if the hook validates the payload as the other events do.
#[test]
fn an_empty_or_invalid_payload_still_gets_the_hint_and_exit_zero() {
    let rig = Rig::bare();
    let bad: [(&str, Vec<u8>); 4] = [
        ("empty", vec![]),
        ("garbage", vec![0xff, 0xfe, 0x00, 0x80]),
        ("not an object", b"[1,2]".to_vec()),
        ("another event name", serde_json::to_vec(&json!({"hook_event_name": "Stop"})).unwrap()),
    ];
    for event in HINT_EVENTS {
        for (name, stdin) in &bad {
            let out = rig.hook(event, stdin.clone());
            assert_hint_text(&hint(&out, event));
            assert!(out.stderr.is_empty(), "{event} {name}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
}

/// Fails if the hook opens the registry or the windows database before writing.
#[test]
fn the_hint_events_create_no_data_folder_and_no_database() {
    let rig = Rig::bare();
    for event in HINT_EVENTS {
        for stdin in [vec![], b"not json".to_vec(), rig.payload(event)] {
            hint(&rig.hook(event, stdin), event);
        }
    }
    assert!(!rig.home.exists(), "the data folder was created");

    std::fs::create_dir(&rig.home).unwrap();
    for event in HINT_EVENTS {
        hint(&rig.hook(event, rig.payload(event)), event);
    }
    let left: Vec<_> = std::fs::read_dir(&rig.home).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(left.is_empty(), "files appeared in an existing data folder: {left:?}");
}

/// Fails if the hint is written for every event instead of the two that carry it.
#[test]
fn the_other_events_keep_an_empty_stdout_and_exit_zero() {
    let rig = Rig::bare();
    let others: Vec<&str> = EVENTS.iter().copied().filter(|e| !HINT_EVENTS.contains(e)).collect();
    assert_eq!(others.len(), EVENTS.len() - HINT_EVENTS.len());
    for event in others {
        for stdin in [vec![], rig.payload(event)] {
            let out = rig.hook(event, stdin);
            assert_eq!(out.status.code(), Some(0), "{event}: {}", String::from_utf8_lossy(&out.stderr));
            assert!(out.stdout.is_empty(), "{event}: {:?}", String::from_utf8_lossy(&out.stdout));
        }
    }
}
