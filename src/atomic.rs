//! Replacing a small file so that a reader sees the old or the new content,
//! never half of it, and two writers never share a temporary file.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// The step that failed and the system error, for the caller to word.
#[derive(Debug)]
pub struct WriteFailure {
    pub action: &'static str,
    pub error: std::io::Error,
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Nothing is written when the content is already there. Otherwise the new
/// content goes through a temporary file next to `name` and a rename; the
/// temporary file is removed when a step fails.
pub fn write_file(dir: &Path, name: &str, content: &str) -> Result<(), WriteFailure> {
    write_with(dir, name, content, &|path, text| std::fs::write(path, text), &|from, to| std::fs::rename(from, to))
}

pub fn write_with(
    dir: &Path,
    name: &str,
    content: &str,
    put: &dyn Fn(&Path, &str) -> std::io::Result<()>,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<(), WriteFailure> {
    let target = dir.join(name);
    if std::fs::read_to_string(&target).is_ok_and(|current| current == content) {
        return Ok(());
    }
    let fail = |action, error| WriteFailure { action, error };
    std::fs::create_dir_all(dir).map_err(|e| fail("create the folder of", e))?;
    let tmp = dir.join(format!("{name}.{}.{}.tmp", std::process::id(), TMP_COUNTER.fetch_add(1, Ordering::Relaxed)));
    put(&tmp, content).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail("write", e)
    })?;
    rename_with(&tmp, &target, rename).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail("replace", e)
    })
}

const ERROR_ACCESS_DENIED: i32 = 5;
const RENAME_ATTEMPTS: u32 = 4;

/// A rename over a file another process is reading at that instant fails with
/// access denied; that error alone is retried, three more times at 50 ms.
pub fn rename_with(
    from: &Path,
    to: &Path,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut attempt = 1;
    loop {
        match rename(from, to) {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) && attempt < RENAME_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap()
    }

    fn flaky(
        fail_times: u32,
        code: i32,
    ) -> (std::rc::Rc<std::cell::Cell<u32>>, impl Fn(&Path, &Path) -> std::io::Result<()>) {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = calls.clone();
        let f = move |_: &Path, _: &Path| {
            seen.set(seen.get() + 1);
            if seen.get() <= fail_times {
                Err(std::io::Error::from_raw_os_error(code))
            } else {
                Ok(())
            }
        };
        (calls, f)
    }

    #[test]
    fn rename_denied_up_to_three_times_succeeds_on_the_fourth_try() {
        let (calls, f) = flaky(3, 5);
        rename_with(Path::new("a"), Path::new("b"), &f).unwrap();
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn rename_denied_four_times_fails_after_four_tries() {
        let (calls, f) = flaky(10, 5);
        assert!(rename_with(Path::new("a"), Path::new("b"), &f).is_err());
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn rename_failing_for_another_reason_is_not_retried() {
        let (calls, f) = flaky(10, 32);
        assert!(rename_with(Path::new("a"), Path::new("b"), &f).is_err());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn a_failed_write_keeps_the_previous_file_and_leaves_no_temporary_file() {
        let d = dir();
        write_file(d.path(), "f.txt", "old").unwrap();
        let half = |path: &Path, text: &str| -> std::io::Result<()> {
            std::fs::write(path, &text[..1])?;
            Err(std::io::Error::other("disk full"))
        };
        let e = write_with(d.path(), "f.txt", "new", &half, &|a, b| std::fs::rename(a, b)).unwrap_err();
        assert_eq!(e.action, "write");
        assert_eq!(std::fs::read_to_string(d.path().join("f.txt")).unwrap(), "old");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_rename_keeps_the_previous_file_and_leaves_no_temporary_file() {
        let d = dir();
        write_file(d.path(), "f.txt", "old").unwrap();
        let denied = |_: &Path, _: &Path| -> std::io::Result<()> { Err(std::io::Error::from_raw_os_error(5)) };
        let e = write_with(d.path(), "f.txt", "new", &|p, t| std::fs::write(p, t), &denied).unwrap_err();
        assert_eq!(e.action, "replace");
        assert_eq!(e.error.raw_os_error(), Some(5));
        assert_eq!(std::fs::read_to_string(d.path().join("f.txt")).unwrap(), "old");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn identical_content_is_not_written_again() {
        let d = dir();
        write_file(d.path(), "f.txt", "same").unwrap();
        let before = std::fs::metadata(d.path().join("f.txt")).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        write_file(d.path(), "f.txt", "same").unwrap();
        assert_eq!(std::fs::metadata(d.path().join("f.txt")).unwrap().modified().unwrap(), before);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }
}
