//! The installed binary must not honour any MOIRA_* redirection, and must
//! refuse a profile variable that points elsewhere. With the `test-hooks`
//! feature on, the tests build a second copy of the binary without it, in its
//! own target folder, and run that one.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MOIRA_VARS: [&str; 8] =
    ["MOIRA_HOME", "MOIRA_NOW", "MOIRA_TRASH_ROOT", "MOIRA_FAULT", "MOIRA_TEST", "MOIRA_FAKE_CHAIN", "MOIRA_FAKE_CONFIRM", "MOIRA_CONFIRM_TIMEOUT_MS"];

#[cfg(not(feature = "test-hooks"))]
fn default_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_moira"))
}

#[cfg(feature = "test-hooks")]
fn default_binary() -> PathBuf {
    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("default-build");
    let status = Command::new(env!("CARGO"))
        .args(["build", "--bin", "moira", "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        .status()
        .unwrap();
    assert!(status.success(), "building the binary without the feature failed");
    target.join("debug").join("moira.exe")
}

fn clean(bin: &Path) -> Command {
    let mut c = Command::new(bin);
    c.arg("paths");
    for v in MOIRA_VARS {
        c.env_remove(v);
    }
    c
}

fn text(o: &Output) -> (String, String) {
    (String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

fn fresh_home() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap()
}

#[test]
fn version_flag_and_command_print_the_crate_version() {
    let bin = default_binary();
    for arg in ["--version", "version"] {
        let out = Command::new(&bin).arg(arg).output().unwrap();
        let (stdout, stderr) = text(&out);
        assert!(out.status.success(), "{arg}: {stderr}");
        assert_eq!(stdout, concat!("moira ", env!("CARGO_PKG_VERSION"), "\n"), "{arg}");
    }
}

#[test]
fn binary_built_without_the_feature_ignores_every_moira_variable() {
    let home = fresh_home();
    let bin = default_binary();
    let out = clean(&bin)
        .env("MOIRA_TEST", "1")
        .env("MOIRA_HOME", home.path())
        .env("MOIRA_NOW", "1")
        .env("MOIRA_TRASH_ROOT", home.path())
        .env("MOIRA_FAULT", "after_rename")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("build=default"), "{stdout}");
    assert!(stdout.contains("hooks=none"), "{stdout}");
    assert!(!stdout.to_lowercase().contains(&home.path().display().to_string().to_lowercase()), "{stdout}");
    assert!(stdout.contains(r"moira\config.toml") && stdout.contains(r"moira\moira.db"), "{stdout}");
}

#[test]
fn default_binary_does_not_even_contain_the_variable_names() {
    let bytes = std::fs::read(default_binary()).unwrap();
    for name in MOIRA_VARS {
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name} is compiled into the default binary"
        );
    }
}

const FAULTS: [&str; 19] = [
    "rm_replace_target",
    "rm_vanish_target",
    "rm_replace_trash",
    "rm_replace_trash_late",
    "rm_after_detach",
    "rm_after_deleting",
    "rm_after_trash_move",
    "rm_fixed_id",
    "rm_wait_for_go",
    "rm_wait_before_deleting",
    "rm_wait_before_recheck",
    "restore_after_claim",
    "trash_raced",
    "trash_register_fails",
    "purge_after_claim",
    "purge_wait_for_go",
    "incremental_unbounded",
    "mktemp_stale",
    "mktemp_record",
];

#[test]
fn default_binary_does_not_contain_the_fault_names() {
    let bytes = std::fs::read(default_binary()).unwrap();
    for name in FAULTS {
        assert!(
            !bytes.windows(name.len()).any(|w| w == name.as_bytes()),
            "{name} is compiled into the default binary"
        );
    }
}

#[test]
fn profile_variable_pointing_elsewhere_is_refused_by_the_default_binary() {
    let bin = default_binary();
    let other = fresh_home();

    let out = clean(&bin).env("USERPROFILE", other.path()).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("MOIRA-E-CONFIG"), "{stderr}");
    assert!(stderr.contains("USERPROFILE does not designate the real profile"), "{stderr}");
    assert!(!stdout.contains("config="), "{stdout}");

    let out = clean(&bin).env_remove("USERPROFILE").output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out).1);

    let ok = clean(&bin).output().unwrap();
    assert!(ok.status.success(), "{}", text(&ok).1);
}

#[cfg(feature = "test-hooks")]
mod with_hooks {
    use super::*;

    fn hooked() -> Command {
        clean(Path::new(env!("CARGO_BIN_EXE_moira")))
    }

    #[test]
    fn variables_without_moira_test_stop_the_start_with_code_2() {
        let home = fresh_home();
        let out = hooked().env("MOIRA_HOME", home.path()).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(text(&out).1.contains("MOIRA_TEST=1"), "{}", text(&out).1);
    }

    #[test]
    fn moira_test_arms_the_redirection_and_the_build_says_so() {
        let home = fresh_home();
        let out = hooked().env("MOIRA_TEST", "1").env("MOIRA_HOME", home.path()).output().unwrap();
        let (stdout, stderr) = text(&out);
        assert!(out.status.success(), "{stderr}");
        assert!(stdout.contains("build=test-hooks"), "{stdout}");
        assert!(stdout.to_lowercase().contains(&home.path().display().to_string().to_lowercase()), "{stdout}");
    }

    #[test]
    fn hooked_binary_copied_outside_a_target_folder_refuses_to_start() {
        let dir = fresh_home();
        let copy = dir.path().join("moira.exe");
        std::fs::copy(env!("CARGO_BIN_EXE_moira"), &copy).unwrap();
        let out = clean(&copy).env("MOIRA_TEST", "1").output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{}", text(&out).0);
        assert!(text(&out).1.contains("target"), "{}", text(&out).1);
        // A freshly run executable can stay locked for a moment (scanners), and
        // the folder cannot be removed with it inside.
        for _ in 0..100 {
            if std::fs::remove_file(&copy).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!copy.exists(), "the copied executable could not be removed");
    }

    #[test]
    fn all_four_redirections_are_active_once_armed() {
        let home = fresh_home();
        let out = hooked()
            .env("MOIRA_TEST", "1")
            .env("MOIRA_HOME", home.path())
            .env("MOIRA_NOW", "5")
            .env("MOIRA_TRASH_ROOT", home.path())
            .env("MOIRA_FAULT", "after_rename")
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert!(out.status.success(), "{stderr}");
        assert!(stdout.contains("hooks=home,now,trash_root,fault"), "{stdout}");
    }

    #[test]
    fn without_any_variable_the_hooked_binary_uses_the_real_folders() {
        let out = hooked().output().unwrap();
        let (stdout, stderr) = text(&out);
        assert!(out.status.success(), "{stderr}");
        assert!(stdout.contains("build=test-hooks") && stdout.contains(r"moira\config.toml"), "{stdout}");
    }

    #[test]
    fn redirection_inside_a_tool_call_is_refused_unless_it_is_under_temp() {
        let inside = fresh_home();
        let ok = hooked()
            .env("MOIRA_TEST", "1")
            .env("CLAUDECODE", "1")
            .env("MOIRA_HOME", inside.path().join("sub"))
            .output()
            .unwrap();
        assert!(ok.status.success(), "{}", text(&ok).1);

        let drive = &env!("CARGO_MANIFEST_DIR")[..2];
        let outside = format!(r"{drive}\moira-guard-probe-never-created");
        let refused = hooked()
            .env("MOIRA_TEST", "1")
            .env("CLAUDECODE", "1")
            .env("MOIRA_HOME", &outside)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(2), "{}", text(&refused).0);
        assert!(text(&refused).1.contains("TEMP"), "{}", text(&refused).1);
        assert!(!Path::new(&outside).exists());

        // Outside a tool call the data folder must be under TEMP all the same.
        let free = hooked()
            .env("MOIRA_TEST", "1")
            .env_remove("CLAUDECODE")
            .env("MOIRA_HOME", &outside)
            .output()
            .unwrap();
        assert_eq!(free.status.code(), Some(2), "{}", text(&free).0);
        assert!(text(&free).1.contains("TEMP"), "{}", text(&free).1);
        assert!(!Path::new(&outside).exists());
    }
}
