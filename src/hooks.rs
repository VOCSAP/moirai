//! Test-only redirections. Without the `test-hooks` feature none of the
//! `MOIRA_*` variables is read, and their names are not even compiled in. With
//! it they are read only when `MOIRA_TEST=1` is also set, and the binary
//! refuses to start with any of them set otherwise.

use std::path::PathBuf;

pub const BUILD: &str = if cfg!(feature = "test-hooks") { "test-hooks" } else { "default" };

#[cfg(feature = "test-hooks")]
fn armed() -> bool {
    std::env::var("MOIRA_TEST").is_ok_and(|v| v == "1")
}

#[cfg(feature = "test-hooks")]
fn var(name: &str) -> Option<String> {
    if armed() {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    } else {
        None
    }
}

/// Names of the redirections currently in force, `none` when there is none.
pub fn active() -> String {
    let on = [
        ("home", home().is_some()),
        ("now", now_override().is_some()),
        ("trash_root", trash_root().is_some()),
        ("fault", fault().is_some()),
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
    check_vars(std::env::vars())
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

    #[test]
    fn variables_are_read_only_when_moira_test_is_one() {
        std::env::remove_var("MOIRA_TEST");
        std::env::set_var("MOIRA_NOW", "1234");
        assert_ne!(now(), 1234);
        std::env::set_var("MOIRA_TEST", "1");
        assert_eq!(now(), 1234);
        std::env::set_var("MOIRA_FAULT", "after_rename");
        assert_eq!(fault().as_deref(), Some("after_rename"));
        std::env::set_var("MOIRA_TEST", "0");
        assert_eq!(fault(), None);
        for k in ["MOIRA_TEST", "MOIRA_NOW", "MOIRA_FAULT"] {
            std::env::remove_var(k);
        }
        assert!(now() > 1_600_000_000);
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
    fn variables_are_ignored_when_the_feature_is_off() {
        std::env::set_var("MOIRA_TEST", "1");
        std::env::set_var("MOIRA_NOW", "1234");
        std::env::set_var("MOIRA_HOME", "C:\\ignored");
        assert_ne!(now(), 1234);
        assert_eq!(home(), None);
        assert_eq!(trash_root(), None);
        assert_eq!(fault(), None);
        assert!(startup_check().is_ok());
        assert_eq!(BUILD, "default");
        for k in ["MOIRA_TEST", "MOIRA_NOW", "MOIRA_HOME"] {
            std::env::remove_var(k);
        }
    }
}
