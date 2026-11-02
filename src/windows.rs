//! The windows database: one row per observed tool call, keyed by
//! `(session_id, tool_use_id)`. It lives beside the main database and is opened
//! only by `moira hook`. `synchronous=OFF` loses data only if the operating
//! system fails, and a lost or corrupt file costs nothing but the windows it
//! held: a Post without a Pre never grants.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};

use crate::error::{escape, Code, MoiraError};

pub const WINDOWS_FILE: &str = "windows.db";
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// An open window older than this is uncertain: the longest tool timeout
/// (600 s) plus a minute.
pub const TTL: i64 = 660;
/// Rows older than this are deleted when a window opens; no decision looks back that far.
const RETENTION: i64 = 86_400;

/// Append-only: entry `i` takes the database from version `i` to `i + 1`.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE windows (
  session_id  TEXT    NOT NULL,
  tool_use_id TEXT    NOT NULL,
  tool_name   TEXT    NOT NULL,
  agent_id    TEXT,
  cwd         TEXT    NOT NULL,
  opened_at   INTEGER NOT NULL,
  state       TEXT    NOT NULL CHECK (state IN ('open', 'closed', 'failed', 'uncertain')),
  closed_at   INTEGER,
  PRIMARY KEY (session_id, tool_use_id)
);
"#, r#"
ALTER TABLE windows ADD COLUMN snapshot TEXT;
"#];

fn db(e: rusqlite::Error) -> MoiraError {
    MoiraError::new(Code::Db, format!("windows database error: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Open,
    /// The Post reported a success.
    Closed,
    /// The Post reported an error: the call changed nothing that can be trusted.
    Failed,
    Uncertain,
}

impl State {
    fn parse(s: &str) -> Option<State> {
        match s {
            "open" => Some(State::Open),
            "closed" => Some(State::Closed),
            "failed" => Some(State::Failed),
            "uncertain" => Some(State::Uncertain),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewWindow<'a> {
    pub session_id: &'a str,
    pub tool_use_id: &'a str,
    pub tool_name: &'a str,
    pub agent_id: Option<&'a str>,
    pub cwd: &'a str,
    /// What the Pre measured on the disk, as the acquisition rule reads it back.
    pub snapshot: Option<&'a str>,
}

/// What a Post says about the call it closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post<'a> {
    pub session_id: &'a str,
    pub tool_use_id: &'a str,
    pub tool_name: &'a str,
    pub agent_id: Option<&'a str>,
    pub failed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub session_id: String,
    pub tool_use_id: String,
    pub tool_name: String,
    pub agent_id: Option<String>,
    pub cwd: String,
    pub opened_at: i64,
    pub state: State,
    pub snapshot: Option<String>,
}

pub struct WindowStore {
    conn: Connection,
}

pub fn file_in(db_dir: &Path) -> PathBuf {
    db_dir.join(WINDOWS_FILE)
}

impl WindowStore {
    /// Opens the database in `db_dir`, which must exist, and creates the file
    /// when it is missing. A file that is not a database is replaced by a fresh one.
    pub fn open(db_dir: &Path) -> Result<WindowStore, MoiraError> {
        let file = file_in(db_dir);
        match WindowStore::try_open(&file) {
            Ok(store) => Ok(store),
            Err(e) if is_corrupt(&e) => {
                for suffix in ["", "-wal", "-shm"] {
                    let mut name = file.clone().into_os_string();
                    name.push(suffix);
                    match std::fs::remove_file(&name) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(MoiraError::new(
                                Code::Db,
                                format!("cannot replace the corrupt windows database: {}", escape(&e.to_string())),
                            ))
                        }
                    }
                }
                WindowStore::try_open(&file).map_err(db)
            }
            Err(e) => Err(db(e)),
        }
    }

    fn try_open(file: &Path) -> rusqlite::Result<WindowStore> {
        let mut conn = Connection::open(file)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get::<_, String>(0))?;
        conn.pragma_update(None, "synchronous", "OFF")?;
        migrate(&mut conn)?;
        Ok(WindowStore { conn })
    }

    /// Opens a window. A key already present is left as it is: a replayed Pre
    /// reopens nothing.
    pub fn open_window(&mut self, w: &NewWindow, now: i64) -> Result<(), MoiraError> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
        tx.execute("DELETE FROM windows WHERE opened_at < ?1", [now - RETENTION]).map_err(db)?;
        tx.execute(
            "INSERT OR IGNORE INTO windows (session_id, tool_use_id, tool_name, agent_id, cwd, opened_at, state, snapshot)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7)",
            params![w.session_id, w.tool_use_id, w.tool_name, w.agent_id, w.cwd, now, w.snapshot],
        )
        .map_err(db)?;
        tx.commit().map_err(db)
    }

    /// Closes an open window as `closed`, or as `failed` when the Post reports an
    /// error; true when this call closed it. A Post that does not match its Pre
    /// (another tool or another agent) changes nothing and is an error. A window
    /// past its TTL, or whose Post carries an earlier time than its opening,
    /// becomes uncertain instead. Anything else stays as it is.
    pub fn close_window(&mut self, p: &Post, now: i64) -> Result<bool, MoiraError> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
        let outcome = if p.failed { "failed" } else { "closed" };
        let closed = tx
            .execute(
                "UPDATE windows SET state = ?1, closed_at = ?2
                 WHERE session_id = ?3 AND tool_use_id = ?4 AND state = 'open'
                   AND tool_name = ?5 AND agent_id IS ?6
                   AND ?2 >= opened_at AND ?2 - opened_at <= ?7",
                params![outcome, now, p.session_id, p.tool_use_id, p.tool_name, p.agent_id, TTL],
            )
            .map_err(db)?;
        if closed == 0 {
            let stale = tx
                .execute(
                    "UPDATE windows SET state = 'uncertain', closed_at = ?1
                     WHERE session_id = ?2 AND tool_use_id = ?3 AND state = 'open'
                       AND tool_name = ?4 AND agent_id IS ?5",
                    params![now, p.session_id, p.tool_use_id, p.tool_name, p.agent_id],
                )
                .map_err(db)?;
            if stale == 0 {
                let open: i64 = tx
                    .query_row(
                        "SELECT count(*) FROM windows WHERE session_id = ?1 AND tool_use_id = ?2 AND state = 'open'",
                        params![p.session_id, p.tool_use_id],
                        |r| r.get(0),
                    )
                    .map_err(db)?;
                if open > 0 {
                    return Err(MoiraError::new(Code::Db, "the Post does not match the tool or the agent of its Pre; the window stays open"));
                }
            }
        }
        tx.commit().map_err(db)?;
        Ok(closed == 1)
    }

    /// The still-open windows among `tool_use_ids`.
    pub fn mark_uncertain_batch(&mut self, session_id: &str, tool_use_ids: &[&str], now: i64) -> Result<usize, MoiraError> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db)?;
        let mut total = 0;
        {
            let mut stmt = tx
                .prepare(
                    "UPDATE windows SET state = 'uncertain', closed_at = ?1
                     WHERE session_id = ?2 AND tool_use_id = ?3 AND state = 'open'",
                )
                .map_err(db)?;
            for id in tool_use_ids {
                total += stmt.execute(params![now, session_id, id]).map_err(db)?;
            }
        }
        tx.commit().map_err(db)?;
        Ok(total)
    }

    /// The still-open windows of the main agent of a session: those without an `agent_id`.
    pub fn mark_uncertain_main(&mut self, session_id: &str, now: i64) -> Result<usize, MoiraError> {
        self.conn
            .execute(
                "UPDATE windows SET state = 'uncertain', closed_at = ?1
                 WHERE session_id = ?2 AND agent_id IS NULL AND state = 'open'",
                params![now, session_id],
            )
            .map_err(db)
    }

    /// The still-open windows of one sub-agent.
    pub fn mark_uncertain_agent(&mut self, session_id: &str, agent_id: &str, now: i64) -> Result<usize, MoiraError> {
        self.conn
            .execute(
                "UPDATE windows SET state = 'uncertain', closed_at = ?1
                 WHERE session_id = ?2 AND agent_id = ?3 AND state = 'open'",
                params![now, session_id, agent_id],
            )
            .map_err(db)
    }

    /// Every still-open window of a session, whoever opened it.
    pub fn mark_uncertain_session(&mut self, session_id: &str, now: i64) -> Result<usize, MoiraError> {
        self.conn
            .execute(
                "UPDATE windows SET state = 'uncertain', closed_at = ?1 WHERE session_id = ?2 AND state = 'open'",
                params![now, session_id],
            )
            .map_err(db)
    }

    /// The window with its state as of `now`: an open one past [`TTL`] reads as uncertain.
    pub fn window(&self, session_id: &str, tool_use_id: &str, now: i64) -> Result<Option<Window>, MoiraError> {
        let row = self
            .conn
            .query_row(
                "SELECT tool_name, agent_id, cwd, opened_at, state, snapshot FROM windows WHERE session_id = ?1 AND tool_use_id = ?2",
                params![session_id, tool_use_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?;
        row.map(|(tool_name, agent_id, cwd, opened_at, state, snapshot)| {
            let state = State::parse(&state).ok_or_else(|| MoiraError::new(Code::Db, "a window has an unknown state"))?;
            let state = if state == State::Open && now - opened_at > TTL { State::Uncertain } else { state };
            Ok(Window {
                session_id: session_id.to_string(),
                tool_use_id: tool_use_id.to_string(),
                tool_name,
                agent_id,
                cwd,
                opened_at,
                state,
                snapshot,
            })
        })
        .transpose()
    }
}

fn is_corrupt(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _) if matches!(f.code, ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
    )
}

/// The version is re-read inside the write transaction so two processes
/// opening a fresh file at once apply each migration once.
fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    let latest = MIGRATIONS.len() as i64;
    let known: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if known == latest {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let Some(pending) = usize::try_from(current).ok().and_then(|c| MIGRATIONS.get(c..)) else {
        return Err(rusqlite::Error::ToSqlConversionFailure(
            format!("the windows database is at schema version {current}, not understood by this moira").into(),
        ));
    };
    for body in pending {
        tx.execute_batch(body)?;
    }
    tx.pragma_update(None, "user_version", latest)?;
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "11111111-1111-4111-8111-111111111111";
    const T: &str = "22222222-2222-4222-8222-222222222222";

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap()
    }

    fn new<'a>(session: &'a str, id: &'a str, agent: Option<&'a str>) -> NewWindow<'a> {
        NewWindow {
            session_id: session,
            tool_use_id: id,
            tool_name: "Write",
            agent_id: agent,
            cwd: r"C:\work",
            snapshot: None,
        }
    }

    fn state(s: &WindowStore, session: &str, id: &str, now: i64) -> Option<State> {
        s.window(session, id, now).unwrap().map(|w| w.state)
    }

    fn post<'a>(session: &'a str, id: &'a str, tool: &'a str, agent: Option<&'a str>, failed: bool) -> Post<'a> {
        Post {
            session_id: session,
            tool_use_id: id,
            tool_name: tool,
            agent_id: agent,
            failed,
        }
    }

    fn close(s: &mut WindowStore, session: &str, id: &str, now: i64) -> Result<bool, MoiraError> {
        s.close_window(&post(session, id, "Write", None, false), now)
    }

    #[test]
    fn an_error_post_closes_the_window_as_failed_and_a_late_one_leaves_it_uncertain() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 100).unwrap();
        s.open_window(&new(S, "b", None), 100).unwrap();
        assert!(s.close_window(&post(S, "a", "Write", None, true), 101).unwrap());
        assert_eq!(state(&s, S, "a", 101), Some(State::Failed));
        assert!(!close(&mut s, S, "a", 102).unwrap());
        assert_eq!(state(&s, S, "a", 102), Some(State::Failed));
        s.mark_uncertain_session(S, 103).unwrap();
        assert!(!s.close_window(&post(S, "b", "Write", None, true), 104).unwrap());
        assert_eq!(state(&s, S, "b", 104), Some(State::Uncertain));
    }

    #[test]
    fn a_post_of_another_tool_or_agent_changes_nothing_and_is_an_error() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 100).unwrap();
        s.open_window(&new(S, "b", Some("agent-1")), 100).unwrap();
        for p in [
            post(S, "a", "Edit", None, false),
            post(S, "a", "Write", Some("agent-1"), false),
            post(S, "b", "Write", None, false),
            post(S, "b", "Write", Some("agent-2"), false),
            post(S, "b", "Edit", Some("agent-1"), true),
        ] {
            assert!(s.close_window(&p, 101).is_err(), "{p:?}");
        }
        assert_eq!(state(&s, S, "a", 101), Some(State::Open));
        assert_eq!(state(&s, S, "b", 101), Some(State::Open));
        assert!(s.close_window(&post(S, "b", "Write", Some("agent-1"), false), 102).unwrap());
    }

    #[test]
    fn a_post_dated_before_its_opening_makes_the_window_uncertain() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 1000).unwrap();
        assert!(!close(&mut s, S, "a", 999).unwrap());
        assert_eq!(state(&s, S, "a", 1000), Some(State::Uncertain));
        s.open_window(&new(S, "b", None), 1000).unwrap();
        assert!(close(&mut s, S, "b", 1000).unwrap());
    }

    #[test]
    fn a_window_opens_then_closes_once() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 100).unwrap();
        let w = s.window(S, "a", 100).unwrap().unwrap();
        assert_eq!((w.tool_name.as_str(), w.agent_id, w.cwd.as_str(), w.opened_at, w.state), ("Write", None, r"C:\work", 100, State::Open));
        assert!(close(&mut s, S, "a", 105).unwrap());
        assert_eq!(state(&s, S, "a", 105), Some(State::Closed));
        assert!(!close(&mut s, S, "a", 106).unwrap());
        let closed_at: i64 = s.conn.query_row("SELECT closed_at FROM windows", [], |r| r.get(0)).unwrap();
        assert_eq!(closed_at, 105);
    }

    #[test]
    fn a_close_without_an_open_creates_no_row() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        assert!(!close(&mut s, S, "ghost", 1).unwrap());
        assert_eq!(state(&s, S, "ghost", 1), None);
        let n: i64 = s.conn.query_row("SELECT count(*) FROM windows", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn a_replayed_open_leaves_the_first_window_alone() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 100).unwrap();
        assert!(close(&mut s, S, "a", 101).unwrap());
        s.open_window(&new(S, "a", Some("x")), 102).unwrap();
        let w = s.window(S, "a", 102).unwrap().unwrap();
        assert_eq!((w.state, w.agent_id, w.opened_at), (State::Closed, None, 100));
    }

    #[test]
    fn an_open_window_past_the_ttl_reads_as_uncertain_and_never_closes() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 1000).unwrap();
        assert_eq!(state(&s, S, "a", 1000 + TTL), Some(State::Open));
        assert_eq!(state(&s, S, "a", 1000 + TTL + 1), Some(State::Uncertain));
        assert!(!close(&mut s, S, "a", 1000 + TTL + 1).unwrap());
        assert_eq!(state(&s, S, "a", 1000 + TTL + 1), Some(State::Uncertain));
        assert_eq!(state(&s, S, "a", 1001), Some(State::Uncertain));
    }

    #[test]
    fn an_uncertain_window_stays_uncertain_when_its_post_arrives() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 100).unwrap();
        assert_eq!(s.mark_uncertain_session(S, 101).unwrap(), 1);
        assert!(!close(&mut s, S, "a", 102).unwrap());
        assert_eq!(state(&s, S, "a", 102), Some(State::Uncertain));
    }

    #[test]
    fn the_batch_marks_only_the_listed_open_windows_of_the_session() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        for id in ["a", "b", "c"] {
            s.open_window(&new(S, id, None), 100).unwrap();
        }
        s.open_window(&new(T, "a", None), 100).unwrap();
        assert!(close(&mut s, S, "c", 101).unwrap());
        assert_eq!(s.mark_uncertain_batch(S, &["a", "c", "nope"], 102).unwrap(), 1);
        assert_eq!(state(&s, S, "a", 102), Some(State::Uncertain));
        assert_eq!(state(&s, S, "b", 102), Some(State::Open));
        assert_eq!(state(&s, S, "c", 102), Some(State::Closed));
        assert_eq!(state(&s, T, "a", 102), Some(State::Open));
        assert_eq!(state(&s, S, "nope", 102), None);
    }

    #[test]
    fn main_agent_agent_and_session_marks_touch_their_own_windows() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "main", None), 100).unwrap();
        s.open_window(&new(S, "sub1", Some("A")), 100).unwrap();
        s.open_window(&new(S, "sub2", Some("B")), 100).unwrap();
        assert_eq!(s.mark_uncertain_main(S, 101).unwrap(), 1);
        assert_eq!(state(&s, S, "main", 101), Some(State::Uncertain));
        assert_eq!(state(&s, S, "sub1", 101), Some(State::Open));
        assert_eq!(s.mark_uncertain_agent(S, "A", 102).unwrap(), 1);
        assert_eq!(state(&s, S, "sub1", 102), Some(State::Uncertain));
        assert_eq!(state(&s, S, "sub2", 102), Some(State::Open));
        assert_eq!(s.mark_uncertain_session(S, 103).unwrap(), 1);
        assert_eq!(state(&s, S, "sub2", 103), Some(State::Uncertain));
    }

    #[test]
    fn the_database_runs_with_synchronous_off_and_a_busy_timeout() {
        let d = dir();
        let s = WindowStore::open(d.path()).unwrap();
        let sync: i64 = s.conn.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap();
        let busy: i64 = s.conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap();
        assert_eq!((sync, busy), (0, 2000));
    }

    #[test]
    fn the_snapshot_of_a_window_comes_back_as_stored_and_a_first_schema_database_keeps_its_rows() {
        let d = dir();
        {
            let c = Connection::open(file_in(d.path())).unwrap();
            c.execute_batch(MIGRATIONS[0]).unwrap();
            c.pragma_update(None, "user_version", 1).unwrap();
            c.execute(
                "INSERT INTO windows (session_id, tool_use_id, tool_name, cwd, opened_at, state) VALUES (?1, 'old', 'Write', 'C:\\w', 5, 'open')",
                [S],
            )
            .unwrap();
        }
        let mut s = WindowStore::open(d.path()).unwrap();
        assert_eq!(s.window(S, "old", 5).unwrap().unwrap().snapshot, None);
        let w = NewWindow { snapshot: Some(r#"{"k":1}"#), ..new(S, "a", None) };
        s.open_window(&w, 100).unwrap();
        assert_eq!(s.window(S, "a", 100).unwrap().unwrap().snapshot.as_deref(), Some(r#"{"k":1}"#));
    }

    #[test]
    fn a_file_of_garbage_is_replaced_by_a_fresh_database() {
        let d = dir();
        std::fs::write(file_in(d.path()), vec![0x5a; 4096]).unwrap();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "a", None), 1).unwrap();
        assert_eq!(state(&s, S, "a", 1), Some(State::Open));
    }

    #[test]
    fn rows_older_than_the_retention_are_deleted_when_a_window_opens() {
        let d = dir();
        let mut s = WindowStore::open(d.path()).unwrap();
        s.open_window(&new(S, "old", None), 100).unwrap();
        s.open_window(&new(S, "new", None), 100 + RETENTION + 1).unwrap();
        assert_eq!(state(&s, S, "old", 100 + RETENTION + 1), None);
        assert!(state(&s, S, "new", 100 + RETENTION + 1).is_some());
    }
}
