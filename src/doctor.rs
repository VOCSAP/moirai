//! `moira doctor`: checks the wiring of moira on this machine and reports it.
//! It reads and never writes: databases open read-only, a missing folder stays
//! missing, and one failing check is a line of the report, not an error.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode};
use serde_json::{json, Value};

use crate::cli::{Context, Failure};
use crate::config;
use crate::error::{escape, MoiraError};
use crate::hooks;
use crate::identity::{self, Identity};
use crate::observe::EVENTS;
use crate::path;
use crate::paths::Dirs;
use crate::plugin_hooks::{expected_matcher, hook_problems};
use crate::registry::{self, Registry};
use crate::ui::{self, PageServer};
use crate::windows;

const READ_LIMIT: u64 = 4 * 1024 * 1024;
const PLUGIN: &str = "moira@moirai";
const DB_BUSY: Duration = Duration::from_millis(1500);
const RESERVED: [&str; 8] = [
    "grant",
    "forget",
    "config accept",
    "db init",
    "clock reset",
    "trash restore",
    "trash adopt",
    "hook",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

fn shown(p: &Path) -> String {
    escape(&p.display().to_string())
}

pub fn run(ctx: &Context, json: bool) -> Result<String, Failure> {
    let checks = checks(ctx);
    let failed = checks.iter().any(|c| c.status == Status::Fail);
    let out = if json {
        let rows: Vec<Value> = checks
            .iter()
            .map(|c| json!({ "check": c.name, "status": c.status.as_str(), "detail": c.detail }))
            .collect();
        format!("{}\n", Value::Array(rows))
    } else {
        checks
            .iter()
            .map(|c| format!("{} {}: {}\n", c.status.as_str(), c.name, c.detail))
            .collect()
    };
    if failed {
        return Err(Failure {
            code: 1,
            stdout: out,
            stderr: String::new(),
        });
    }
    Ok(out)
}

pub fn checks(ctx: &Context) -> Vec<Check> {
    let dirs = ctx.dirs();
    let settings = load_settings(ctx);
    vec![
        binary(),
        on_path(ctx),
        data(&dirs),
        configuration(ctx, dirs.as_ref().ok()),
        hooks_wiring(&settings),
        deny_layer(&settings),
        page_server(dirs.as_ref().ok()),
    ]
}

fn binary() -> Check {
    let commit = option_env!("MOIRAI_BUILD_COMMIT").unwrap_or("unknown");
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return check("binary", Status::Fail, format!("cannot locate the running executable: {e}")),
    };
    if hooks::BUILD != "default" {
        return check(
            "binary",
            Status::Fail,
            format!(
                "{} is a {} build, which redirects the data folder, the clock and the trash and must never be installed",
                shown(&exe),
                hooks::BUILD
            ),
        );
    }
    check("binary", Status::Ok, format!("{} (build {}, commit {commit})", shown(&exe), hooks::BUILD))
}

fn identity_of(p: &Path) -> Option<Identity> {
    let wp = path::normalize(p.to_str()?, Path::new(r"C:\")).ok()?;
    identity::open_following(&wp).ok().map(|r| r.identity)
}

fn on_path(ctx: &Context) -> Check {
    let Ok(exe) = std::env::current_exe() else {
        return check("path", Status::Fail, "cannot locate the running executable");
    };
    let Some(me) = identity_of(&exe) else {
        return check("path", Status::Fail, format!("cannot identify {}", shown(&exe)));
    };
    let mut found: Vec<(PathBuf, Option<Identity>)> = Vec::new();
    for dir in ctx.env.get("PATH").unwrap_or_default().split(';') {
        let dir = dir.trim().trim_matches('"');
        if dir.is_empty() {
            continue;
        }
        let candidate = ctx.cwd.join(dir).join("moira.exe");
        if candidate.is_file() {
            let id = identity_of(&candidate);
            if !found.iter().any(|(_, other)| id.is_some() && *other == id) {
                found.push((candidate, id));
            }
        }
    }
    let list = |from: usize| found[from..].iter().map(|(p, _)| shown(p)).collect::<Vec<_>>().join(", ");
    match found.first() {
        None => check("path", Status::Fail, "no moira.exe on PATH: the hooks would not find the binary"),
        Some((first, id)) if *id == Some(me) => {
            if found.len() > 1 {
                check(
                    "path",
                    Status::Warn,
                    format!("{} is first on PATH and is this executable; other copies later on PATH: {}", shown(first), list(1)),
                )
            } else {
                check("path", Status::Ok, format!("{} is first on PATH and is this executable", shown(first)))
            }
        }
        Some((first, _)) => check(
            "path",
            Status::Fail,
            format!(
                "the first moira.exe on PATH is {}, not this executable {}; all copies on PATH: {}",
                shown(first),
                shown(&exe),
                list(0)
            ),
        ),
    }
}

fn read_only(file: &Path) -> rusqlite::Result<Connection> {
    let conn = registry::open_untouched(file)?;
    conn.busy_timeout(DB_BUSY)?;
    Ok(conn)
}

fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(e.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
}

fn data(dirs: &Result<Dirs, MoiraError>) -> Check {
    let dirs = match dirs {
        Ok(d) => d,
        Err(e) => return check("data", Status::Fail, format!("the data folders cannot be resolved: {e}")),
    };
    let folders = format!("configuration {}, database {}", shown(&dirs.config_dir), shown(&dirs.db_dir));
    let db = dirs.db_file();
    let mut worst = Status::Ok;
    let mut notes = vec![folders];
    let mut note = |status: Status, text: String| {
        worst = worst.max(status);
        notes.push(text);
    };

    if !db.is_file() {
        note(
            Status::Fail,
            format!("{} is missing: run `moira db init` at a console, doctor creates nothing", shown(&db)),
        );
    } else {
        match read_only(&db).and_then(|c| c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))) {
            Ok(v) if v == Registry::latest_schema() => note(Status::Ok, format!("moira.db opens read-only at schema {v}")),
            Ok(0) => note(
                Status::Fail,
                "moira.db holds no schema: the operator deletes it and runs `moira db init` at a console".to_string(),
            ),
            Ok(v) => note(
                Status::Warn,
                format!(
                    "moira.db is at schema {v}, this binary expects {}; `moira db migrate` upgrades an older one, a newer one needs a newer moira",
                    Registry::latest_schema()
                ),
            ),
            Err(e) if is_busy(&e) => note(Status::Warn, "moira.db is busy, try again".to_string()),
            Err(e) => note(Status::Fail, format!("moira.db cannot be read: {e}")),
        }
    }

    let windows_db = windows::file_in(&dirs.db_dir);
    if !windows_db.is_file() {
        note(Status::Warn, "windows.db is absent: the first hook call creates it".to_string());
    } else {
        match read_only(&windows_db).and_then(|c| c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))) {
            Ok(_) => note(Status::Ok, "windows.db opens read-only".to_string()),
            Err(e) if is_busy(&e) => note(Status::Warn, "windows.db is busy, try again".to_string()),
            Err(e) => note(Status::Warn, format!("windows.db cannot be read: {e}; the next hook call replaces it")),
        }
    }
    check("data", worst, notes.join("; "))
}

fn configuration(ctx: &Context, dirs: Option<&Dirs>) -> Check {
    let Some(dirs) = dirs else {
        return check("config", Status::Fail, "cannot be checked: the data folders are not resolved");
    };
    let registry = match Registry::open_untouched(&dirs.db_dir) {
        Ok(r) => r,
        Err(e) => return check("config", Status::Fail, format!("cannot be checked: {e}")),
    };
    let report = match config::check(ctx.folders, dirs, &registry) {
        Ok(r) => r,
        Err(e) => return check("config", Status::Fail, format!("invalid: {e}")),
    };
    if report.any_changed() {
        return check("config", Status::Fail, format!("not accepted: {}", report.refusal()));
    }
    let source = match report.source {
        config::Source::BuiltIn => "built-in table",
        config::Source::File => "config.toml",
    };
    if report.temp_mismatch {
        return check("config", Status::Warn, format!("{source} is valid and accepted, but TEMP differs from the user TEMP"));
    }
    check("config", Status::Ok, format!("{source} is valid, content {}, temp ok", report.content.as_str()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let name = shown(path);
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {name}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(READ_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {name}: {e}"))?;
    if bytes.len() as u64 > READ_LIMIT {
        return Err(format!("{name} is larger than {} MiB", READ_LIMIT / 1024 / 1024));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{name} is not valid UTF-8"))?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| format!("{name} is not valid JSON: {e}"))
}

struct Settings {
    claude_dir: PathBuf,
    value: Value,
}

fn load_settings(ctx: &Context) -> Result<Settings, String> {
    let profile = ctx
        .folders
        .profile()
        .map_err(|e| format!("cannot resolve the user profile: {e}"))?;
    let claude_dir = profile.join(".claude");
    let value = read_json(&claude_dir.join("settings.json"))?;
    Ok(Settings { claude_dir, value })
}

enum Plugin {
    NotEnabled,
    Unusable(String),
    Installed { version: String, problems: Vec<String> },
}

fn plugin_state(s: &Settings) -> Plugin {
    let enabled = s.value.pointer("/enabledPlugins").and_then(|p| p.get(PLUGIN)) == Some(&Value::Bool(true));
    if !enabled {
        return Plugin::NotEnabled;
    }
    let installed = match read_json(&s.claude_dir.join("plugins").join("installed_plugins.json")) {
        Ok(v) => v,
        Err(e) => return Plugin::Unusable(e),
    };
    let entry = installed
        .get("plugins")
        .and_then(|p| p.get(PLUGIN))
        .and_then(Value::as_array)
        .and_then(|list| list.iter().find(|e| e.get("installPath").and_then(Value::as_str).is_some()));
    let Some(entry) = entry else {
        return Plugin::Unusable(format!("{PLUGIN} is enabled but not listed in installed_plugins.json"));
    };
    let install = Path::new(entry["installPath"].as_str().unwrap_or_default());
    let version = entry.get("version").and_then(Value::as_str).unwrap_or("unknown");
    let problems = match read_json(&install.join("hooks").join("hooks.json")) {
        Ok(doc) => hook_problems(&doc),
        Err(e) => vec![e],
    };
    Plugin::Installed {
        version: escape(version),
        problems,
    }
}

/// The `moira hook <event>` an entry of settings.json runs, in exec or string form.
fn moira_event(hook: &Value) -> Option<&'static str> {
    let command = hook.get("command")?.as_str()?;
    let mut words: Vec<String> = match hook.get("args").and_then(Value::as_array) {
        Some(args) => std::iter::once(command.to_string())
            .chain(args.iter().filter_map(|a| a.as_str().map(str::to_string)))
            .collect(),
        None => command.split_whitespace().map(str::to_string).collect(),
    };
    words.truncate(3);
    let [program, sub, event] = words.as_slice() else { return None };
    let stem = Path::new(program).file_stem()?.to_str()?;
    if !stem.eq_ignore_ascii_case("moira") || sub != "hook" {
        return None;
    }
    EVENTS.iter().copied().find(|e| e == event)
}

struct Manual {
    found: usize,
    problems: Vec<String>,
    pre_not_blocking: bool,
}

fn scan_manual(settings: &Value) -> Manual {
    let mut seen: Vec<(&'static str, bool, String, &str)> = Vec::new();
    if let Some(hooks) = settings.get("hooks").and_then(Value::as_object) {
        for (declared, entries) in hooks {
            for entry in entries.as_array().into_iter().flatten() {
                let matcher = entry.get("matcher").and_then(Value::as_str).unwrap_or("").to_string();
                for hook in entry.get("hooks").and_then(Value::as_array).into_iter().flatten() {
                    if let Some(event) = moira_event(hook) {
                        let blocks = hook.get("onFailure") == Some(&json!("block"));
                        seen.push((event, blocks, matcher.clone(), declared));
                    }
                }
            }
        }
    }
    let mut problems = Vec::new();
    let mut missing = Vec::new();
    let mut pre_not_blocking = false;
    for event in EVENTS {
        let own: Vec<_> = seen.iter().filter(|s| s.0 == event).collect();
        match own.as_slice() {
            [] => missing.push(event),
            [(_, blocks, matcher, declared)] => {
                if *declared != event {
                    problems.push(format!("{event} is declared under {}", escape(declared)));
                }
                if matcher != expected_matcher(event) {
                    problems.push(format!("{event}: matcher must be {:?}", expected_matcher(event)));
                }
                if event == "PreToolUse" && !blocks {
                    pre_not_blocking = true;
                }
            }
            many => problems.push(format!("{event} is declared {} times", many.len())),
        }
    }
    if !missing.is_empty() && !seen.is_empty() {
        problems.insert(0, format!("missing events: {}", missing.join(", ")));
    }
    Manual {
        found: seen.len(),
        problems,
        pre_not_blocking,
    }
}

fn hooks_wiring(settings: &Result<Settings, String>) -> Check {
    let s = match settings {
        Ok(s) => s,
        Err(why) => return check("hooks", Status::Fail, why.clone()),
    };
    let manual = scan_manual(&s.value);
    let plugin = plugin_state(s);
    match (plugin, manual.found > 0) {
        (Plugin::Installed { .. }, true) => check(
            "hooks",
            Status::Fail,
            format!("moira hooks are declared in settings.json and by the plugin {PLUGIN}: each hook runs twice; keep one of the two"),
        ),
        (Plugin::Installed { version, problems }, false) if problems.is_empty() => check(
            "hooks",
            Status::Ok,
            format!("plugin {PLUGIN} {version} is enabled and covers the {} events; none in settings.json", EVENTS.len()),
        ),
        (Plugin::Installed { problems, .. }, false) => {
            check("hooks", Status::Fail, format!("plugin {PLUGIN} is enabled but: {}", problems.join("; ")))
        }
        (_, true) => {
            if !manual.problems.is_empty() {
                check("hooks", Status::Fail, format!("settings.json: {}", manual.problems.join("; ")))
            } else if manual.pre_not_blocking {
                check(
                    "hooks",
                    Status::Warn,
                    "settings.json declares the events, but PreToolUse lacks \"onFailure\": \"block\": a broken moira.exe would not stop the calls",
                )
            } else {
                check("hooks", Status::Ok, format!("settings.json declares the {} events; the plugin is not in use", EVENTS.len()))
            }
        }
        (other, false) => {
            let why = match other {
                Plugin::Unusable(why) => format!(" ({why})"),
                _ => String::new(),
            };
            check(
                "hooks",
                Status::Fail,
                format!("no moira hook is wired: enable the plugin {PLUGIN} or declare {} in settings.json{why}", EVENTS.join(", ")),
            )
        }
    }
}

fn deny_layer(settings: &Result<Settings, String>) -> Check {
    let s = match settings {
        Ok(s) => s,
        Err(why) => return check("deny", Status::Warn, format!("cannot be checked: {why}")),
    };
    let rules: Vec<&str> = s
        .value
        .pointer("/permissions/deny")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let missing: Vec<&str> = RESERVED
        .iter()
        .copied()
        .filter(|sub| {
            let needle = format!("moira {sub}");
            !rules.iter().any(|r| r.starts_with("Bash(") && r.contains(&needle))
        })
        .collect();
    if missing.is_empty() {
        check("deny", Status::Ok, "permissions.deny covers the operator-only subcommands for Bash")
    } else {
        check(
            "deny",
            Status::Warn,
            format!(
                "optional: no Bash deny rule for `moira {}`; the hook refuses them anyway",
                missing.join("`, `moira ")
            ),
        )
    }
}

fn page_server(dirs: Option<&Dirs>) -> Check {
    let Some(dirs) = dirs else {
        return check("page", Status::Warn, "cannot be checked: the data folders are not resolved");
    };
    match ui::page_server(&dirs.db_dir) {
        PageServer::NotRunning => check("page", Status::Ok, "the configuration page server is not running"),
        PageServer::Running { port, this_exe: true } => {
            check("page", Status::Ok, format!("the configuration page server runs on port {port} with this executable"))
        }
        PageServer::Running { port, this_exe: false } => check(
            "page",
            Status::Warn,
            format!(
                "the configuration page server on port {port} holds an older moira.exe: it blocks `cargo install` and runs old code; stop it with `moira config ui --stop`"
            ),
        ),
    }
}
