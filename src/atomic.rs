//! Replacing a small file so that a reader sees the old or the new content,
//! never half of it, and two writers never share a temporary file.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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

// Windows answers ERROR_ACCESS_DENIED (5), not ERROR_SHARING_VIOLATION (32),
// while a file is being replaced: another rename over the same file fails
// (both MoveFileExW and the POSIX-semantics fallback of std::fs::rename), and
// so, at that instant, does an open for reading. Writers that retry in step
// keep colliding: under load one stayed denied for seconds behind the others,
// so the pause doubles and is jittered. That error alone is retried; any other
// fails at once, and a lasting denial still fails closed.
const ERROR_ACCESS_DENIED: i32 = 5;
const FIRST_PAUSE: Duration = Duration::from_millis(10);
const LONGEST_PAUSE: Duration = Duration::from_millis(250);
/// Replacing the state file is an operator command or a first start.
const RENAME_PATIENCE: Duration = Duration::from_secs(5);
/// Every call reads the state file, hooks included.
const READ_PATIENCE: Duration = Duration::from_millis(150);

/// `pause` scaled by a factor between 0.5 and 1.5 taken from the clock.
fn jittered(pause: Duration) -> Duration {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    pause * (50 + nanos % 101) / 100
}

fn retry_denied<T>(patience: Duration, mut op: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let started = std::time::Instant::now();
    let mut pause = FIRST_PAUSE;
    loop {
        match op() {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) && started.elapsed() < patience => {
                std::thread::sleep(jittered(pause).min(patience.saturating_sub(started.elapsed())));
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
            other => return other,
        }
    }
}

/// `std::fs::read_to_string`, with a read denied while the file is being replaced retried.
pub fn read_to_string(path: &Path) -> std::io::Result<String> {
    retry_denied(READ_PATIENCE, || std::fs::read_to_string(path))
}

pub fn rename_with(
    from: &Path,
    to: &Path,
    rename: &dyn Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    retry_denied(RENAME_PATIENCE, || rename(from, to))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap()
    }

    /// Fails `fail_times` times with `code`, then succeeds; counts the calls.
    fn flaky(fail_times: u32, code: i32) -> (std::rc::Rc<std::cell::Cell<u32>>, impl FnMut() -> std::io::Result<()>) {
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = calls.clone();
        let f = move || {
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
    fn a_denial_is_retried_until_it_clears() {
        let (calls, f) = flaky(3, ERROR_ACCESS_DENIED);
        retry_denied(Duration::from_secs(5), f).unwrap();
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn a_lasting_denial_fails_once_the_patience_is_spent() {
        let patience = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let (calls, f) = flaky(u32::MAX, ERROR_ACCESS_DENIED);
        let e = retry_denied(patience, f).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED));
        assert!(started.elapsed() >= patience);
        assert!(calls.get() > 2, "{}", calls.get());
    }

    #[test]
    fn a_failure_for_another_reason_is_not_retried() {
        let (calls, f) = flaky(u32::MAX, 32);
        assert!(retry_denied(RENAME_PATIENCE, f).is_err());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn the_pause_stays_within_half_and_one_and_a_half_of_its_value() {
        for _ in 0..100 {
            let p = jittered(LONGEST_PAUSE);
            assert!(p >= LONGEST_PAUSE / 2 && p <= LONGEST_PAUSE * 3 / 2, "{p:?}");
        }
    }

    #[test]
    fn a_rename_denied_a_few_times_succeeds() {
        let calls = std::cell::Cell::new(0);
        let denied_thrice = |_: &Path, _: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() <= 3 { Err(std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED)) } else { Ok(()) }
        };
        rename_with(Path::new("a"), Path::new("b"), &denied_thrice).unwrap();
        assert_eq!(calls.get(), 4);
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
