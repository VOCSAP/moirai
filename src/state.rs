//! A small file in the configuration folder that records what the database
//! also records: that a database was created, that a configuration was
//! accepted, and which objects the locations resolved to. Falling back to the
//! built-in defaults needs both copies gone.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{escape, Code, MoiraError};

pub const STATE_FILE: &str = "state";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub db_created: bool,
    pub config_seen: Option<String>,
    /// `<key>=<identities>,...`, see `config`.
    pub locations: Option<String>,
}

fn err(msg: impl Into<String>) -> MoiraError {
    MoiraError::new(Code::Config, msg)
}

impl State {
    fn render(&self) -> String {
        let mut s = String::new();
        if self.db_created {
            s.push_str("db_created=1\n");
        }
        if let Some(c) = &self.config_seen {
            s.push_str(&format!("config_seen={c}\n"));
        }
        if let Some(l) = &self.locations {
            s.push_str(&format!("locations={l}\n"));
        }
        s
    }

    fn parse(text: &str) -> Result<State, MoiraError> {
        let mut st = State::default();
        for line in text.lines().filter(|l| !l.is_empty()) {
            match line.split_once('=') {
                Some(("db_created", "1")) => st.db_created = true,
                Some(("config_seen", v)) if !v.is_empty() => st.config_seen = Some(v.to_string()),
                Some(("locations", v)) => st.locations = Some(v.to_string()),
                _ => return Err(err(format!("the state file has an unreadable line: {}", escape(line)))),
            }
        }
        Ok(st)
    }
}

/// `None` when the file does not exist; an unreadable file is an error.
pub fn read(config_dir: &Path) -> Result<Option<State>, MoiraError> {
    let file = config_dir.join(STATE_FILE);
    match std::fs::read_to_string(&file) {
        Ok(text) => State::parse(&text).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(format!("cannot read the state file {}: {e}", escape(&file.display().to_string())))),
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Nothing is written when the content is already there. Otherwise the new
/// content goes through a temporary file with a name of its own and a rename,
/// so a reader sees the old or the new content, never half of it, and two
/// writers never share a temporary file.
pub fn write(config_dir: &Path, state: &State) -> Result<(), MoiraError> {
    write_with(config_dir, state, &|path, content| std::fs::write(path, content))
}

fn write_with(
    config_dir: &Path,
    state: &State,
    put: &dyn Fn(&Path, &str) -> std::io::Result<()>,
) -> Result<(), MoiraError> {
    let io = |what: &str, e: std::io::Error| {
        err(format!("cannot {what} the state file in {}: {e}", escape(&config_dir.display().to_string())))
    };
    let content = state.render();
    let target = config_dir.join(STATE_FILE);
    if std::fs::read_to_string(&target).is_ok_and(|current| current == content) {
        return Ok(());
    }
    std::fs::create_dir_all(config_dir).map_err(|e| io("create the folder of", e))?;
    let tmp = config_dir.join(format!(
        "{STATE_FILE}.{}.{}.tmp",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    put(&tmp, &content).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io("write", e)
    })?;
    rename_with(&tmp, &target, &|from, to| std::fs::rename(from, to)).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io("replace", e)
    })
}

const ERROR_ACCESS_DENIED: i32 = 5;
const RENAME_ATTEMPTS: u32 = 4;

/// A rename over a file another process is reading at that instant fails with
/// access denied; that error alone is retried, three more times at 50 ms.
fn rename_with(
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
    fn state_round_trips_and_a_missing_file_is_none() {
        let d = dir();
        assert_eq!(read(d.path()).unwrap(), None);
        let s = State {
            db_created: true,
            config_seen: Some("ab".into()),
            locations: Some("k=v,k2=v2".into()),
        };
        write(d.path(), &s).unwrap();
        assert_eq!(read(d.path()).unwrap(), Some(s));
        write(d.path(), &State::default()).unwrap();
        assert_eq!(read(d.path()).unwrap(), Some(State::default()));
        let empty = State { locations: Some(String::new()), ..State::default() };
        write(d.path(), &empty).unwrap();
        assert_eq!(read(d.path()).unwrap(), Some(empty));
    }

    #[test]
    fn unparsable_state_is_a_config_error() {
        let d = dir();
        for bad in ["junk\n", "db_created=2\n", "config_seen=\n", "other=1\n"] {
            std::fs::write(d.path().join(STATE_FILE), bad).unwrap();
            assert_eq!(read(d.path()).unwrap_err().code(), Code::Config, "{bad:?}");
        }
    }

    #[test]
    fn state_that_cannot_be_read_is_a_config_error_not_an_absence() {
        let d = dir();
        std::fs::create_dir(d.path().join(STATE_FILE)).unwrap();
        let e = read(d.path()).unwrap_err();
        assert_eq!(e.code(), Code::Config, "{e}");
        assert!(e.message().contains("cannot read"), "{e}");
    }

    #[test]
    fn failed_write_leaves_no_temporary_file() {
        let d = dir();
        let half_write = |path: &Path, content: &str| -> std::io::Result<()> {
            std::fs::write(path, &content[..3])?;
            Err(std::io::Error::other("disk full"))
        };
        let s = State { db_created: true, ..State::default() };
        let e = write_with(d.path(), &s, &half_write).unwrap_err();
        assert_eq!(e.code(), Code::Config, "{e}");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }

    #[test]
    fn identical_content_is_not_written_again() {
        let d = dir();
        let s = State { db_created: true, ..State::default() };
        write(d.path(), &s).unwrap();
        let before = std::fs::metadata(d.path().join(STATE_FILE)).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        write(d.path(), &s).unwrap();
        assert_eq!(std::fs::metadata(d.path().join(STATE_FILE)).unwrap().modified().unwrap(), before);
        let leftovers = std::fs::read_dir(d.path()).unwrap().count();
        assert_eq!(leftovers, 1);
    }

    #[test]
    fn concurrent_writers_and_readers_never_fail() {
        let d = dir();
        write(d.path(), &State { db_created: true, ..State::default() }).unwrap();
        let path = d.path().to_path_buf();
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let p = path.clone();
                std::thread::spawn(move || {
                    let mut failures = Vec::new();
                    for i in 0..150 {
                        let s = State {
                            db_created: true,
                            config_seen: Some(format!("w{t}-{}", i % 3)),
                            locations: None,
                        };
                        if let Err(e) = write(&p, &s) {
                            failures.push(e.to_string());
                        }
                        if let Err(e) = read(&p) {
                            failures.push(e.to_string());
                        }
                    }
                    failures
                })
            })
            .collect();
        let failures: Vec<String> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
        assert!(failures.is_empty(), "{} failures, first: {:?}", failures.len(), failures.first());
        assert!(read(&path).unwrap().is_some());
        let stray = std::fs::read_dir(&path).unwrap().count();
        assert_eq!(stray, 1, "temporary files were left behind");
    }
}
