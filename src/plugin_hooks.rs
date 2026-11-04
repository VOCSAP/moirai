//! The shape a hooks.json document must have to wire `moira hook`: shared by
//! the plugin test and by `moira doctor`.

use serde_json::{json, Value};

use crate::observe::EVENTS;

const TOOL_MATCHER: &str = "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell";
const TOOL_EVENTS: [&str; 3] = ["PreToolUse", "PostToolUse", "PostToolUseFailure"];

pub fn expected_matcher(event: &str) -> &'static str {
    if TOOL_EVENTS.contains(&event) {
        TOOL_MATCHER
    } else {
        ""
    }
}

/// Every divergence between a hooks.json document and what the binary accepts.
pub fn hook_problems(doc: &Value) -> Vec<String> {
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
        let expected = expected_matcher(event);
        if entry.get("matcher").and_then(Value::as_str) != Some(expected) {
            problems.push(format!("{event}: matcher must be {expected:?}"));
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
