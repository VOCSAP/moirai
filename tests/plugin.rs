//! Keeps the plugin submodule in step with the binary: the hooks it declares,
//! its names and its license.

use std::path::PathBuf;

use moira::plugin_hooks::hook_problems;
use serde_json::{json, Value};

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

/// Fails if the version of plugin.json and the one of its marketplace entry differ.
#[test]
fn plugin_version_is_the_one_of_its_marketplace_entry() {
    let marketplace = read_plugin_json(".claude-plugin/marketplace.json");
    let plugin = read_plugin_json("plugins/moira/.claude-plugin/plugin.json");
    let entry = &marketplace["plugins"][0];
    assert_eq!(entry["name"], plugin["name"]);
    assert_eq!(entry["version"], plugin["version"]);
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
