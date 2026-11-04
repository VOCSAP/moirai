//! Keeps the plugin submodule in step with the binary: the hooks it declares,
//! its names and its license.

use std::path::PathBuf;

use moira::observe::EVENTS;
use serde_json::{json, Value};

const TOOL_MATCHER: &str = "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell";
const TOOL_EVENTS: [&str; 3] = ["PreToolUse", "PostToolUse", "PostToolUseFailure"];

fn read_plugin_json(relative: &str) -> Value {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "plugin", relative]
        .iter()
        .collect();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}; run `git submodule update --init`",
            path.display()
        )
    });
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

fn hooks_json() -> Value {
    read_plugin_json("plugins/moira/hooks/hooks.json")
}

/// Every divergence between a hooks.json document and what the binary accepts.
fn hook_problems(doc: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let Some(hooks) = doc.get("hooks").and_then(Value::as_object) else {
        return vec!["no `hooks` object".to_string()];
    };

    for event in EVENTS {
        if !hooks.contains_key(event) {
            problems.push(format!("event {event} is accepted by moira but missing from hooks.json"));
        }
    }
    for event in hooks.keys() {
        if !EVENTS.contains(&event.as_str()) {
            problems.push(format!("event {event} is in hooks.json but moira rejects it"));
        }
    }

    for event in EVENTS {
        let Some(entries) = hooks.get(event).and_then(Value::as_array) else {
            continue;
        };
        if entries.len() != 1 {
            problems.push(format!("{event}: expected one entry, found {}", entries.len()));
            continue;
        }
        let entry = &entries[0];
        let expected_matcher = if TOOL_EVENTS.contains(&event) { TOOL_MATCHER } else { "" };
        if entry.get("matcher").and_then(Value::as_str) != Some(expected_matcher) {
            problems.push(format!("{event}: matcher must be {expected_matcher:?}"));
        }
        let list = entry.get("hooks").and_then(Value::as_array);
        let [hook] = list.map(Vec::as_slice).unwrap_or_default() else {
            problems.push(format!("{event}: expected exactly one hook"));
            continue;
        };
        if hook.get("type") != Some(&json!("command")) {
            problems.push(format!("{event}: hook type must be command"));
        }
        if hook.get("command") != Some(&json!("moira")) {
            problems.push(format!("{event}: command must be moira"));
        }
        if hook.get("args") != Some(&json!(["hook", event])) {
            problems.push(format!("{event}: args must be [\"hook\", {event:?}]"));
        }
        if !hook.get("timeout").is_some_and(Value::is_number) {
            problems.push(format!("{event}: missing timeout"));
        }
        let blocks = hook.get("onFailure") == Some(&json!("block"));
        if event == "PreToolUse" && !blocks {
            problems.push("PreToolUse: onFailure must be block".to_string());
        }
        if event != "PreToolUse" && hook.get("onFailure").is_some() {
            problems.push(format!("{event}: onFailure must be absent"));
        }
    }
    problems
}

#[test]
fn hooks_json_matches_the_events_the_binary_accepts() {
    let problems = hook_problems(&hooks_json());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn plugin_and_marketplace_names_and_license_agree_with_the_crate() {
    let marketplace = read_plugin_json(".claude-plugin/marketplace.json");
    let plugin = read_plugin_json("plugins/moira/.claude-plugin/plugin.json");
    assert_eq!(marketplace["name"], "moirai");
    assert_eq!(plugin["name"], "moira");
    assert_eq!(plugin["license"], env!("CARGO_PKG_LICENSE"));
}

#[test]
fn guard_detects_a_removed_event() {
    let mut doc = hooks_json();
    doc["hooks"].as_object_mut().unwrap().remove("Stop");
    let problems = hook_problems(&doc);
    assert!(problems.iter().any(|p| p.contains("Stop") && p.contains("missing")), "{problems:?}");
}

#[test]
fn guard_detects_an_extra_event() {
    let mut doc = hooks_json();
    let copy = doc["hooks"]["Stop"].clone();
    doc["hooks"].as_object_mut().unwrap().insert("NoSuchEvent".into(), copy);
    let problems = hook_problems(&doc);
    assert!(problems.iter().any(|p| p.contains("NoSuchEvent") && p.contains("rejects")), "{problems:?}");
}

#[test]
fn guard_detects_pre_tool_use_without_on_failure() {
    let mut doc = hooks_json();
    doc["hooks"]["PreToolUse"][0]["hooks"][0]
        .as_object_mut()
        .unwrap()
        .remove("onFailure");
    let problems = hook_problems(&doc);
    assert!(problems.iter().any(|p| p.contains("PreToolUse") && p.contains("onFailure")), "{problems:?}");
}

#[test]
fn guard_detects_on_failure_on_another_event() {
    let mut doc = hooks_json();
    doc["hooks"]["Stop"][0]["hooks"][0]["onFailure"] = json!("block");
    let problems = hook_problems(&doc);
    assert!(problems.iter().any(|p| p.contains("Stop") && p.contains("onFailure")), "{problems:?}");
}

#[test]
fn guard_detects_a_wrong_matcher() {
    let mut doc = hooks_json();
    doc["hooks"]["PostToolUse"][0]["matcher"] = json!("Bash");
    let problems = hook_problems(&doc);
    assert!(problems.iter().any(|p| p.contains("PostToolUse") && p.contains("matcher")), "{problems:?}");
}

#[test]
fn crlf_line_endings_parse() {
    let text = serde_json::to_string_pretty(&hooks_json()).unwrap().replace('\n', "\r\n");
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert!(hook_problems(&doc).is_empty());
}
