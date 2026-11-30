//! Test-only redirections. Without the `test-hooks` feature none of the
//! `MOIRA_*` variables is read, their names are not compiled in, and every
//! fault check made through `fault_is!` or `fault_arg!` expands to a constant
//! (`false`, `None`): the fault names and the code they guard are absent from
//! the binary. With the feature the variables are read only when `MOIRA_TEST=1`
//! is also set, and the binary refuses to start with any of them set otherwise.

use std::path::PathBuf;

/// Whether `$name` is one of the injected faults (a comma-separated list);
/// `false` without the feature.
#[cfg(feature = "test-hooks")]
#[macro_export]
macro_rules! fault_is {
    ($fault:expr, $name:literal) => {
        $fault.is_some_and(|f| f.split(',').any(|p| p == $name))
    };
}

#[cfg(not(feature = "test-hooks"))]
#[macro_export]
macro_rules! fault_is {
    ($fault:expr, $name:literal) => {{
        let _ = $fault;
        false
    }};
}

/// The payload after `$prefix` of the first injected fault that carries it;
/// `None` without the feature. A payload holds no comma.
#[cfg(feature = "test-hooks")]
#[macro_export]
macro_rules! fault_arg {
    ($fault:expr, $prefix:literal) => {
        $fault.and_then(|f| f.split(',').find_map(|p| p.strip_prefix($prefix)))
    };
}

#[cfg(not(feature = "test-hooks"))]
#[macro_export]
macro_rules! fault_arg {
    ($fault:expr, $prefix:literal) => {{
        let _ = $fault;
        None::<&str>
    }};
}

pub const BUILD: &str = if cfg!(feature = "test-hooks") { "test-hooks" } else { "default" };

/// How a redirection reads the environment; tests hand in their own.
#[cfg(feature = "test-hooks")]
type Get<'a> = &'a dyn Fn(&str) -> Option<String>;

#[cfg(feature = "test-hooks")]
fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[cfg(feature = "test-hooks")]
fn var_in(get: Get, name: &str) -> Option<String> {
    if get("MOIRA_TEST").is_some_and(|v| v == "1") {
        get(name).filter(|v| !v.is_empty())
    } else {
        None
    }
}

#[cfg(feature = "test-hooks")]
fn var(name: &str) -> Option<String> {
    var_in(&process_env, name)
}

/// First line of the text output of the listing commands; empty without the feature.
pub fn banner() -> &'static str {
    if cfg!(feature = "test-hooks") {
        "moira: test hooks are compiled into this binary\n"
    } else {
        ""
    }
}

/// Leading field of the JSON output of the listing commands; empty without the feature.
pub fn json_banner() -> &'static str {
    if cfg!(feature = "test-hooks") {
        "\"test_hooks\":true,"
    } else {
        ""
    }
}

/// Names of the redirections currently in force, `none` when there is none.
pub fn active() -> String {
    let on = [
        ("home", home().is_some()),
        ("now", now_override().is_some()),
        ("trash_root", trash_root().is_some()),
        ("fault", fault().is_some()),
        ("fake_chain", fake_chain().is_some()),
        ("fake_confirm", fake_confirm().is_some()),
        ("fake_hello", fake_hello().is_some()),
        ("confirm_timeout", confirm_timeout().is_some()),
    ];
    let names: Vec<&str> = on.iter().filter(|(_, v)| *v).map(|(n, _)| *n).collect();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(",")
    }
}

/// Checked before anything else runs.
#[cfg(feature = "test-hooks")]
pub fn startup_check() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate the executable: {e}"))?;
    if !exe_in_target(&exe) {
        return Err(format!(
            "this build has test hooks and runs only from a cargo `target` folder, not from {}",
            exe.display()
        ));
    }
    check_vars(std::env::vars())?;
    check_isolation(std::env::vars(), &home_under_user_temp)
}

/// Any redirection other than the arming variable must come with a data
/// folder under the user's TEMP: a test binary never reaches the real database.
#[cfg(feature = "test-hooks")]
fn check_isolation(
    vars: impl Iterator<Item = (String, String)>,
    under_temp: &dyn Fn(&std::path::Path) -> bool,
) -> Result<(), String> {
    let vars: Vec<(String, String)> = vars
        .map(|(k, v)| (k.to_ascii_uppercase(), v))
        .filter(|(k, _)| k.starts_with("MOIRA_"))
        .collect();
    if vars.iter().all(|(k, _)| k == "MOIRA_TEST") {
        return Ok(());
    }
    match vars.iter().find(|(k, v)| k == "MOIRA_HOME" && !v.is_empty()) {
        None => Err("this build has test hooks; MOIRA_* redirections need MOIRA_HOME, so it refuses to start".into()),
        Some((_, home)) if !under_temp(std::path::Path::new(home)) => {
            Err("this build has test hooks; MOIRA_HOME must be under the user's TEMP, so it refuses to start".into())
        }
        Some(_) => match vars.iter().find(|(k, v)| k == "MOIRA_TRASH_ROOT" && !v.is_empty()) {
            Some((_, root)) if !under_temp(std::path::Path::new(root)) => {
                Err("this build has test hooks; MOIRA_TRASH_ROOT must be under the user's TEMP, so it refuses to start".into())
            }
            _ => Ok(()),
        },
    }
}

#[cfg(feature = "test-hooks")]
fn home_under_user_temp(home: &std::path::Path) -> bool {
    use crate::folders::{FolderSource, SystemFolders};
    SystemFolders
        .user_temp()
        .ok()
        .is_some_and(|temp| crate::paths::is_under(home, &temp).unwrap_or(false))
}

#[cfg(feature = "test-hooks")]
fn exe_in_target(exe: &std::path::Path) -> bool {
    exe.components().any(|c| c.as_os_str().eq_ignore_ascii_case("target"))
}

#[cfg(not(feature = "test-hooks"))]
pub fn startup_check() -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "test-hooks")]
fn check_vars(vars: impl Iterator<Item = (String, String)>) -> Result<(), String> {
    let mut vars = vars.map(|(k, v)| (k.to_ascii_uppercase(), v)).collect::<Vec<_>>();
    vars.retain(|(k, _)| k.starts_with("MOIRA_"));
    let armed = vars.iter().any(|(k, v)| k == "MOIRA_TEST" && v == "1");
    if vars.is_empty() || armed {
        Ok(())
    } else {
        Err("this build has test hooks; MOIRA_* variables are set without MOIRA_TEST=1, so it refuses to start".into())
    }
}

#[cfg(feature = "test-hooks")]
pub fn home() -> Option<PathBuf> {
    var("MOIRA_HOME").map(PathBuf::from)
}

#[cfg(not(feature = "test-hooks"))]
pub fn home() -> Option<PathBuf> {
    None
}

#[cfg(feature = "test-hooks")]
pub fn trash_root() -> Option<PathBuf> {
    var("MOIRA_TRASH_ROOT").map(PathBuf::from)
}

#[cfg(not(feature = "test-hooks"))]
pub fn trash_root() -> Option<PathBuf> {
    None
}

#[cfg(feature = "test-hooks")]
pub fn fault() -> Option<String> {
    var("MOIRA_FAULT")
}

#[cfg(not(feature = "test-hooks"))]
pub fn fault() -> Option<String> {
    None
}

/// Image paths standing for the parents of the process, nearest first. Tests
/// run under a Claude Code session whose process is an ancestor of the
/// binary; this lets them play another caller.
#[cfg(feature = "test-hooks")]
pub fn fake_chain() -> Option<Vec<String>> {
    var("MOIRA_FAKE_CHAIN").map(|v| v.split(',').map(str::to_string).collect())
}

#[cfg(not(feature = "test-hooks"))]
pub fn fake_chain() -> Option<Vec<String>> {
    None
}

/// A file standing for the operator's console: the prompt is appended to
/// `<file>.prompt`, and the line typed is the first line of `<file>`.
#[cfg(feature = "test-hooks")]
pub fn fake_confirm() -> Option<PathBuf> {
    var("MOIRA_FAKE_CONFIRM").map(PathBuf::from)
}

#[cfg(not(feature = "test-hooks"))]
pub fn fake_confirm() -> Option<PathBuf> {
    None
}

/// The verdict standing for the Windows Hello prompt while `fake_confirm` is
/// in force; see `hello::fake::Fake` for the accepted words.
#[cfg(feature = "test-hooks")]
pub fn fake_hello() -> Option<String> {
    var("MOIRA_FAKE_HELLO")
}

#[cfg(not(feature = "test-hooks"))]
pub fn fake_hello() -> Option<String> {
    None
}

/// How long the operator has to type the code.
#[cfg(feature = "test-hooks")]
pub fn confirm_timeout() -> Option<std::time::Duration> {
    var("MOIRA_CONFIRM_TIMEOUT_MS")
        .and_then(|v| v.parse::<u64>().ok())
        .map(std::time::Duration::from_millis)
}

#[cfg(not(feature = "test-hooks"))]
pub fn confirm_timeout() -> Option<std::time::Duration> {
    None
}

/// Unix seconds.
pub fn now() -> i64 {
    now_override().unwrap_or_else(system_now)
}

#[cfg(feature = "test-hooks")]
fn now_override() -> Option<i64> {
    var("MOIRA_NOW").and_then(|v| v.parse().ok())
}

#[cfg(not(feature = "test-hooks"))]
fn now_override() -> Option<i64> {
    None
}

fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(all(test, feature = "test-hooks"))]
mod tests {
    use super::*;

    fn pairs(v: &[(&str, &str)]) -> impl Iterator<Item = (String, String)> {
        v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>().into_iter()
    }

    fn env(v: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| v.iter().find(|(k, _)| *k == name).map(|(_, val)| val.to_string())
    }

    #[test]
    fn variables_are_read_only_when_moira_test_is_one() {
        let unarmed = env(&[("MOIRA_NOW", "1234")]);
        assert_eq!(var_in(&unarmed, "MOIRA_NOW"), None);
        let armed = env(&[("MOIRA_TEST", "1"), ("MOIRA_NOW", "1234"), ("MOIRA_FAULT", "after_rename")]);
        assert_eq!(var_in(&armed, "MOIRA_NOW").as_deref(), Some("1234"));
        assert_eq!(var_in(&armed, "MOIRA_FAULT").as_deref(), Some("after_rename"));
        let zero = env(&[("MOIRA_TEST", "0"), ("MOIRA_FAULT", "after_rename")]);
        assert_eq!(var_in(&zero, "MOIRA_FAULT"), None);
        let empty = env(&[("MOIRA_TEST", "1"), ("MOIRA_FAULT", "")]);
        assert_eq!(var_in(&empty, "MOIRA_FAULT"), None);
    }

    #[test]
    fn a_fault_list_answers_for_each_of_its_faults() {
        let list = Some("hook_budget_spent:7,revoke_write_fails,hook_inventory_cap:400");
        assert!(crate::fault_is!(list, "revoke_write_fails"));
        assert!(!crate::fault_is!(list, "revoke_write"));
        assert!(!crate::fault_is!(None::<&str>, "revoke_write_fails"));
        assert_eq!(crate::fault_arg!(list, "hook_inventory_cap:"), Some("400"));
        assert_eq!(crate::fault_arg!(list, "hook_budget_spent:"), Some("7"));
        assert_eq!(crate::fault_arg!(list, "hook_slow_candidate:"), None);
    }

    #[test]
    fn startup_refuses_moira_variables_without_moira_test() {
        assert!(check_vars(pairs(&[("PATH", "x")])).is_ok());
        assert!(check_vars(pairs(&[("MOIRA_HOME", "x")])).is_err());
        assert!(check_vars(pairs(&[("moira_now", "1")])).is_err());
        assert!(check_vars(pairs(&[("MOIRA_HOME", "x"), ("MOIRA_TEST", "0")])).is_err());
        assert!(check_vars(pairs(&[("MOIRA_TEST", "1")])).is_ok());
        assert!(check_vars(pairs(&[("MOIRA_HOME", "x"), ("MOIRA_TEST", "1")])).is_ok());
    }

    #[test]
    fn a_redirection_needs_a_home_under_temp_whether_or_not_claude_is_around() {
        let under = |p: &std::path::Path| p.starts_with(r"C:\t");
        assert!(check_isolation(pairs(&[("MOIRA_TEST", "1")]), &under).is_ok());
        assert!(check_isolation(pairs(&[("PATH", "x")]), &under).is_ok());
        for without_home in [
            &[("MOIRA_TEST", "1"), ("MOIRA_FAKE_CHAIN", "x"), ("MOIRA_FAKE_CONFIRM", "y")][..],
            &[("MOIRA_TEST", "1"), ("MOIRA_NOW", "5")],
            &[("MOIRA_TEST", "1"), ("MOIRA_HOME", ""), ("MOIRA_NOW", "5")],
        ] {
            assert!(check_isolation(pairs(without_home), &under).is_err(), "{without_home:?}");
        }
        assert!(check_isolation(pairs(&[("MOIRA_TEST", "1"), ("MOIRA_HOME", r"C:\elsewhere")]), &under).is_err());
        assert!(check_isolation(pairs(&[("moira_test", "1"), ("moira_home", r"C:\t\h"), ("MOIRA_NOW", "5")]), &under).is_ok());
        let home = ("MOIRA_HOME", r"C:\t\h");
        assert!(check_isolation(pairs(&[("MOIRA_TEST", "1"), home, ("MOIRA_TRASH_ROOT", r"C:\t\trash")]), &under).is_ok());
        assert!(check_isolation(pairs(&[("MOIRA_TEST", "1"), home, ("MOIRA_TRASH_ROOT", r"C:\.moira-trash")]), &under).is_err());
    }

    #[test]
    fn only_a_path_with_a_target_component_counts_as_a_cargo_build() {
        use std::path::Path;
        assert!(exe_in_target(Path::new(r"C:\work\moirai\target\debug\moira.exe")));
        assert!(exe_in_target(Path::new(r"C:\work\Target\release\moira.exe")));
        assert!(!exe_in_target(Path::new(r"C:\Program Files\moira\moira.exe")));
        assert!(!exe_in_target(Path::new(r"C:\work\targets\moira.exe")));
        assert!(!exe_in_target(Path::new(r"C:\work\moira-target.exe")));
    }

    #[test]
    fn build_is_reported() {
        assert_eq!(BUILD, "test-hooks");
    }
}

#[cfg(all(test, not(feature = "test-hooks")))]
mod tests {
    use super::*;

    #[test]
    fn redirections_are_absent_when_the_feature_is_off() {
        assert_eq!(home(), None);
        assert_eq!(trash_root(), None);
        assert_eq!(fault(), None);
        assert_eq!(fake_chain(), None);
        assert_eq!(fake_confirm(), None);
        assert!(startup_check().is_ok());
        assert_eq!(BUILD, "default");
        assert_eq!(active(), "none");
    }
}
