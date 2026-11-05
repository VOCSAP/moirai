//! `moira doctor`: every verdict is read from fixture files under a redirected
//! profile; nothing here reads the real settings of the machine.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::{operator_chain, plain_env, tool_chain, tool_env, World};
use moira::caller::Env;
use moira::observe::EVENTS;
use moira::plugin_hooks::expected_matcher;
use moira::registry::Registry;
use serde_json::{json, Value};

struct Report {
    code: u8,
    rows: Vec<Value>,
}

impl Report {
    fn of(&self, check: &str) -> &Value {
        self.rows.iter().find(|r| r["check"] == check).unwrap_or_else(|| panic!("no {check} in {:?}", self.rows))
    }
    fn status(&self, check: &str) -> &str {
        self.of(check)["status"].as_str().unwrap()
    }
    fn detail(&self, check: &str) -> &str {
        self.of(check)["detail"].as_str().unwrap()
    }
}

fn doctor_with(w: &World, env: &Env, chain: &dyn Fn() -> Option<Vec<moira::caller::ProcInfo>>) -> Report {
    let (code, text) = match w.run_as(env, chain, &["doctor", "--json"]) {
        Ok(t) => (0, t),
        Err(f) => {
            assert!(f.stderr.is_empty(), "{}", f.stderr);
            (f.code, f.stdout)
        }
    };
    Report {
        code,
        rows: serde_json::from_str::<Vec<Value>>(&text).unwrap_or_else(|e| panic!("{e}: {text}")),
    }
}

fn doctor(w: &World) -> Report {
    doctor_with(w, &plain_env(), &operator_chain)
}

fn claude(w: &World) -> PathBuf {
    w.root().join("profile").join(".claude")
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn entry(event: &str, blocking: bool) -> Value {
    let mut hook = json!({ "type": "command", "command": "moira", "args": ["hook", event], "timeout": 5 });
    if blocking {
        hook["onFailure"] = json!("block");
    }
    json!([{ "matcher": expected_matcher(event), "hooks": [hook] }])
}

fn hooks_object(skip: &[&str]) -> Value {
    let mut hooks = serde_json::Map::new();
    for event in EVENTS {
        if !skip.contains(&event) {
            hooks.insert(event.to_string(), entry(event, event == "PreToolUse"));
        }
    }
    Value::Object(hooks)
}

fn deny_rules() -> Value {
    json!([
        "Bash(moira grant:*)",
        "Bash(moira forget:*)",
        "Bash(moira config accept:*)",
        "Bash(moira db init:*)",
        "Bash(moira clock reset:*)",
        "Bash(moira trash restore:*)",
        "Bash(moira trash adopt:*)",
        "Bash(moira hook:*)"
    ])
}

fn put_settings(w: &World, settings: Value) {
    write(&claude(w).join("settings.json"), &settings.to_string());
}

/// A plugin installed under the profile, with the given `hooks` object.
fn put_plugin(w: &World, hooks: Value) {
    let install = w.root().join("plugin-install");
    write(&install.join("hooks").join("hooks.json"), &json!({ "hooks": hooks }).to_string());
    let installed = json!({
        "version": 2,
        "plugins": { "moira@moirai": [{ "scope": "user", "installPath": install.display().to_string(), "version": "9.9.9" }] }
    });
    write(&claude(w).join("plugins").join("installed_plugins.json"), &installed.to_string());
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.insert(p.strip_prefix(root).unwrap().to_path_buf(), Vec::new());
                walk(&p, root, out);
            } else {
                out.insert(p.strip_prefix(root).unwrap().to_path_buf(), std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn complete_manual_wiring_is_ok() {
    let w = World::new();
    put_settings(&w, json!({ "hooks": hooks_object(&[]), "unknownKey": { "x": 1 } }));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "ok", "{}", r.detail("hooks"));
}

#[test]
fn string_form_commands_count_as_manual_wiring() {
    let w = World::new();
    let mut hooks = serde_json::Map::new();
    for event in EVENTS {
        let mut hook = json!({ "type": "command", "command": format!("moira hook {event}"), "timeout": 5 });
        if event == "PreToolUse" {
            hook["onFailure"] = json!("block");
        }
        hooks.insert(event.to_string(), json!([{ "matcher": expected_matcher(event), "hooks": [hook] }]));
    }
    put_settings(&w, json!({ "hooks": hooks }));
    assert_eq!(doctor(&w).status("hooks"), "ok");
}

#[test]
fn complete_plugin_wiring_is_ok() {
    let w = World::new();
    put_settings(&w, json!({ "enabledPlugins": { "moira@moirai": true } }));
    put_plugin(&w, hooks_object(&[]));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "ok", "{}", r.detail("hooks"));
    assert!(r.detail("hooks").contains("9.9.9"));
}

#[test]
fn plugin_and_manual_entries_together_fail_because_each_hook_runs_twice() {
    let w = World::new();
    put_settings(&w, json!({ "enabledPlugins": { "moira@moirai": true }, "hooks": hooks_object(&[]) }));
    put_plugin(&w, hooks_object(&[]));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("twice"));
    assert_eq!(r.code, 1);
}

#[test]
fn a_plugin_installed_but_disabled_is_not_enabled() {
    let w = World::new();
    put_settings(&w, json!({ "enabledPlugins": { "moira@moirai": false }, "hooks": hooks_object(&[]) }));
    put_plugin(&w, hooks_object(&[]));
    assert_eq!(doctor(&w).status("hooks"), "ok");
}

#[test]
fn a_plugin_enabled_but_not_installed_does_not_count() {
    let w = World::new();
    put_settings(&w, json!({ "enabledPlugins": { "moira@moirai": true } }));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("no moira hook is wired"));
}

#[test]
fn a_plugin_whose_hooks_miss_an_event_fails() {
    let w = World::new();
    put_settings(&w, json!({ "enabledPlugins": { "moira@moirai": true } }));
    put_plugin(&w, hooks_object(&["SessionEnd"]));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("SessionEnd"));
}

#[test]
fn neither_plugin_nor_manual_entries_fails_and_names_the_events() {
    let w = World::new();
    put_settings(&w, json!({}));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    for event in EVENTS {
        assert!(r.detail("hooks").contains(event), "{event}");
    }
}

#[test]
fn a_missing_event_fails_and_is_named() {
    let w = World::new();
    put_settings(&w, json!({ "hooks": hooks_object(&["Stop"]) }));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("Stop"));
}

#[test]
fn a_wrong_matcher_fails() {
    let w = World::new();
    let mut hooks = hooks_object(&[]);
    hooks["PostToolUse"][0]["matcher"] = json!("Bash");
    put_settings(&w, json!({ "hooks": hooks }));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("PostToolUse") && r.detail("hooks").contains("matcher"));
}

#[test]
fn an_event_declared_twice_fails() {
    let w = World::new();
    let mut hooks = hooks_object(&[]);
    hooks["Stop"] = json!([entry("Stop", false)[0].clone(), entry("Stop", false)[0].clone()]);
    put_settings(&w, json!({ "hooks": hooks }));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("Stop") && r.detail("hooks").contains("2 times"));
}

#[test]
fn pre_tool_use_without_on_failure_block_is_a_warning() {
    let w = World::new();
    let mut hooks = hooks_object(&[]);
    hooks["PreToolUse"] = entry("PreToolUse", false);
    put_settings(&w, json!({ "hooks": hooks }));
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "warn");
    assert!(r.detail("hooks").contains("onFailure"));
}

#[test]
fn deny_rules_missing_are_a_warning_that_lists_them() {
    let w = World::new();
    put_settings(&w, json!({ "hooks": hooks_object(&[]), "permissions": { "deny": ["Bash(moira grant:*)"] } }));
    let r = doctor(&w);
    assert_eq!(r.status("deny"), "warn");
    assert!(r.detail("deny").contains("moira forget") && !r.detail("deny").contains("`moira grant`"));
}

#[test]
fn all_deny_rules_present_is_ok() {
    let w = World::new();
    put_settings(&w, json!({ "hooks": hooks_object(&[]), "permissions": { "deny": deny_rules() } }));
    assert_eq!(doctor(&w).status("deny"), "ok");
}

#[test]
fn absent_settings_fail_the_hooks_check_and_the_others_still_run() {
    let w = World::new();
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("settings.json"));
    for check in ["binary", "path", "data", "config", "deny", "page"] {
        r.of(check);
    }
    assert!(r.detail("data").contains("moira.db opens read-only"), "{}", r.detail("data"));
}

#[test]
fn settings_that_are_not_json_utf8_or_small_enough_fail_without_a_panic() {
    let w = World::new();
    let file = claude(&w).join("settings.json");

    write(&file, "{ not json");
    assert!(doctor(&w).detail("hooks").contains("not valid JSON"));

    std::fs::write(&file, [0xff, 0xfe, 0xfd, 0x00]).unwrap();
    assert!(doctor(&w).detail("hooks").contains("UTF-8"));

    std::fs::write(&file, vec![b' '; 5 * 1024 * 1024]).unwrap();
    let r = doctor(&w);
    assert_eq!(r.status("hooks"), "fail");
    assert!(r.detail("hooks").contains("larger"));
}

#[test]
fn settings_that_is_a_symbolic_link_is_followed() {
    let w = World::new();
    let target = w.root().join("elsewhere").join("real-settings.json");
    write(&target, &json!({ "hooks": hooks_object(&[]) }).to_string());
    let link = claude(&w).join("settings.json");
    if std::os::windows::fs::symlink_file(&target, &link).is_err() {
        return;
    }
    assert_eq!(doctor(&w).status("hooks"), "ok");
}

#[test]
fn the_build_flavour_is_reported() {
    let w = World::new();
    let r = doctor(&w);
    if cfg!(feature = "test-hooks") {
        assert_eq!(r.status("binary"), "fail");
        assert!(r.detail("binary").contains("test-hooks"));
        assert_eq!(r.code, 1);
    } else {
        assert_eq!(r.status("binary"), "ok");
        assert!(r.detail("binary").contains("commit"));
    }
}

#[test]
fn a_machine_where_moira_never_ran_fails_the_data_check_and_gets_nothing_created() {
    let w = World::bare();
    let before = snapshot(w.root());
    let r = doctor(&w);
    assert_eq!(r.status("data"), "fail");
    assert!(r.detail("data").contains("moira db init"));
    assert_eq!(r.status("config"), "fail");
    assert!(!w.dirs.db_dir.exists() && !w.dirs.config_dir.exists());
    assert_eq!(snapshot(w.root()), before);
}

#[test]
fn an_older_database_is_reported_with_the_command_that_upgrades_it_and_is_not_migrated() {
    let w = World::new();
    drop(w.registry());
    let latest = Registry::latest_schema();
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    conn.execute_batch("DROP TABLE rm_refusals;").unwrap();
    conn.pragma_update(None, "user_version", latest - 1).unwrap();
    drop(conn);
    let r = doctor(&w);
    assert!(r.detail("data").contains("`moira db migrate`"), "{}", r.detail("data"));
    assert!(r.detail("config").contains("`moira db migrate`"), "{}", r.detail("config"));
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    assert_eq!(conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).unwrap(), latest - 1);
}

#[test]
fn an_empty_database_file_is_a_failure_that_names_db_init_not_db_migrate() {
    let w = World::new();
    drop(w.registry());
    std::fs::write(w.dirs.db_file(), b"").unwrap();
    let r = doctor(&w);
    assert!(r.detail("data").contains("`moira db init`"), "{}", r.detail("data"));
    assert!(!r.detail("data").contains("db migrate"), "{}", r.detail("data"));
    assert_eq!(std::fs::metadata(w.dirs.db_file()).unwrap().len(), 0);
}

#[test]
fn doctor_writes_nothing_even_with_every_file_in_place() {
    let w = World::new();
    put_settings(&w, json!({ "enabledPlugins": { "moira@moirai": true }, "permissions": { "deny": deny_rules() } }));
    put_plugin(&w, hooks_object(&[]));
    write(&w.dirs.db_dir.join("windows.db"), "not a database");
    let before = snapshot(w.root());
    doctor(&w);
    doctor(&w);
    assert_eq!(snapshot(w.root()), before);
}

#[test]
fn a_database_held_open_by_another_connection_is_still_read() {
    let w = World::new();
    let _held = w.registry();
    let started = std::time::Instant::now();
    let r = doctor(&w);
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    assert!(r.detail("data").contains("moira.db opens read-only"), "{}", r.detail("data"));
    assert_ne!(r.status("config"), "fail", "{}", r.detail("config"));
}

#[test]
fn an_absent_windows_database_is_a_warning() {
    let w = World::new();
    let r = doctor(&w);
    assert_eq!(r.status("data"), "warn");
    assert!(r.detail("data").contains("windows.db is absent"));
}

#[test]
fn an_unaccepted_configuration_fails_with_the_reason() {
    let w = World::new();
    assert_eq!(doctor(&w).status("config"), "ok");
    let zone = w.dir("zone");
    write(
        &w.config_file(),
        &format!(
            "schema = 1\n[[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"self\"\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
            zone.display()
        ),
    );
    let r = doctor(&w);
    assert_eq!(r.status("config"), "fail", "{}", r.detail("config"));
    assert!(r.detail("config").contains("not accepted"), "{}", r.detail("config"));
}

#[test]
fn an_invalid_configuration_fails_with_the_reason() {
    let w = World::new();
    write(&w.config_file(), "not toml [");
    let r = doctor(&w);
    assert_eq!(r.status("config"), "fail");
    assert!(r.detail("config").contains("invalid"), "{}", r.detail("config"));
}

#[test]
fn a_stale_server_file_is_not_a_running_server() {
    let w = World::new();
    write(
        &w.dirs.db_dir.join(moira::ui::SERVER_FILE),
        &format!("pid={}\nstart=1\nport=9\ntoken={}\n", std::process::id(), "a".repeat(52)),
    );
    let r = doctor(&w);
    assert_eq!(r.status("page"), "ok");
    assert!(r.detail("page").contains("not running"));
}

#[test]
fn path_without_moira_fails() {
    let w = World::new();
    let empty = w.dir("empty-bin");
    let env = Env::from_pairs([("PATH", empty.display().to_string())]);
    let r = doctor_with(&w, &env, &operator_chain);
    assert_eq!(r.status("path"), "fail");
    assert!(r.detail("path").contains("no moira.exe"));
}

#[test]
fn a_different_binary_first_on_path_fails_and_names_both_paths() {
    let w = World::new();
    let (first, second) = (w.dir("bin-old"), w.dir("bin-new"));
    std::fs::write(first.join("moira.exe"), b"an older copy").unwrap();
    std::fs::write(second.join("moira.exe"), b"another copy").unwrap();
    let env = Env::from_pairs([("PATH", format!("{};{}", first.display(), second.display()))]);
    let r = doctor_with(&w, &env, &operator_chain);
    assert_eq!(r.status("path"), "fail");
    let detail = r.detail("path");
    assert!(detail.contains("bin-old") && detail.contains("bin-new"), "{detail}");
}

#[test]
fn this_executable_first_on_path_is_ok_and_a_later_other_copy_is_a_warning() {
    let w = World::new();
    let (mine, other) = (w.dir("bin-mine"), w.dir("bin-other"));
    if std::fs::hard_link(std::env::current_exe().unwrap(), mine.join("moira.exe")).is_err() {
        return;
    }
    let env = Env::from_pairs([("PATH", mine.display().to_string())]);
    assert_eq!(doctor_with(&w, &env, &operator_chain).status("path"), "ok");

    std::fs::write(other.join("moira.exe"), b"another copy").unwrap();
    let env = Env::from_pairs([("PATH", format!("{};{}", mine.display(), other.display()))]);
    assert_eq!(doctor_with(&w, &env, &operator_chain).status("path"), "warn");
}

#[test]
fn doctor_is_allowed_from_a_tool_call() {
    let w = World::new();
    let r = doctor_with(&w, &tool_env(), &tool_chain);
    assert_eq!(r.rows.len(), 7);
}

#[test]
fn text_output_is_one_line_per_check_and_the_exit_code_follows_the_failures() {
    let w = World::new();
    put_settings(&w, json!({ "hooks": hooks_object(&[]) }));
    let text = match w.run(&["doctor"]) {
        Ok(t) => t,
        Err(f) => {
            assert_eq!(f.code, 1);
            f.stdout
        }
    };
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 7, "{text}");
    for line in lines {
        let (status, rest) = line.split_once(' ').unwrap();
        assert!(["ok", "warn", "fail"].contains(&status), "{line}");
        assert!(rest.contains(": "), "{line}");
    }
}

#[test]
fn doctor_takes_only_json_and_is_listed_in_the_usage() {
    assert!(moira::cli::USAGE.contains("moira doctor [--json]"));
    let w = World::new();
    let f = w.run(&["doctor", "--all"]).unwrap_err();
    assert_eq!(f.code, 2);
}
