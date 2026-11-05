use std::path::Path;
use std::time::Duration;

use rusqlite::types::Type;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

use crate::error::{escape, Code, MoiraError};
use crate::guards;
use crate::identity::Identity;

pub const DB_FILE: &str = "moira.db";
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// A recorded write of the clock is skipped unless it moves forward by more than this.
const CLOCK_WRITE_STEP: i64 = 60;
/// A clock this far behind the recorded maximum is refused.
const CLOCK_BACKWARD_LIMIT: i64 = 300;

/// Append-only: entry `i` takes the database from version `i` to `i + 1`.
/// An existing entry is never edited; a change goes in a new entry.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE rights (
  id           INTEGER PRIMARY KEY,
  identity     BLOB    NOT NULL CHECK (length(identity) = 24),
  path         TEXT    NOT NULL,
  scope        TEXT    NOT NULL,
  origin       TEXT    NOT NULL CHECK (origin IN ('mktemp', 'grant')),
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  UNIQUE (identity, scope)
);
CREATE TABLE revocations (
  id         INTEGER PRIMARY KEY,
  identity   BLOB    NOT NULL CHECK (length(identity) = 24),
  path       TEXT    NOT NULL,
  scope      TEXT    NOT NULL,
  reason     TEXT    NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (identity, scope)
);
CREATE TABLE scopes (
  scope               TEXT PRIMARY KEY,
  main_root_identity  BLOB CHECK (main_root_identity IS NULL OR length(main_root_identity) = 24),
  main_root_path      TEXT,
  common_dir_identity BLOB CHECK (common_dir_identity IS NULL OR length(common_dir_identity) = 24),
  common_dir_path     TEXT,
  last_seen_at        INTEGER NOT NULL
);
CREATE TABLE sessions (
  session_id  TEXT PRIMARY KEY,
  scope       TEXT    NOT NULL,
  resolved_at INTEGER NOT NULL
);
CREATE TABLE trash (
  id                 TEXT PRIMARY KEY,
  trash_dir_identity BLOB    NOT NULL CHECK (length(trash_dir_identity) = 24),
  object_identity    BLOB    NOT NULL CHECK (length(object_identity) = 24),
  original_path      TEXT    NOT NULL,
  parent_identity    BLOB    NOT NULL CHECK (length(parent_identity) = 24),
  scope              TEXT    NOT NULL,
  state              TEXT    NOT NULL CHECK (state IN ('intent', 'staged', 'moved', 'purging')),
  created_at         INTEGER NOT NULL,
  purge_after        INTEGER NOT NULL,
  owner_pid          INTEGER,
  owner_start        INTEGER,
  entry_count        INTEGER
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#, r#"
CREATE TABLE trash_next (
  id                 TEXT PRIMARY KEY,
  trash_dir_identity BLOB    NOT NULL CHECK (length(trash_dir_identity) = 24),
  object_identity    BLOB    NOT NULL CHECK (length(object_identity) = 24),
  original_path      TEXT    NOT NULL,
  parent_identity    BLOB    NOT NULL CHECK (length(parent_identity) = 24),
  scope              TEXT    NOT NULL,
  state              TEXT    NOT NULL CHECK (state IN ('intent', 'staged', 'deleting', 'moved', 'purging')),
  created_at         INTEGER NOT NULL,
  purge_after        INTEGER NOT NULL,
  owner_pid          INTEGER,
  owner_start        INTEGER,
  entry_count        INTEGER
);
INSERT INTO trash_next SELECT * FROM trash;
DROP TABLE trash;
ALTER TABLE trash_next RENAME TO trash;
"#, r#"
CREATE TABLE trash_entries (
  trash_id TEXT NOT NULL,
  identity BLOB NOT NULL CHECK (length(identity) = 24),
  PRIMARY KEY (trash_id, identity)
);
"#, r#"
ALTER TABLE trash ADD COLUMN note TEXT;
"#, r#"
CREATE TABLE rights_next (
  id           INTEGER PRIMARY KEY,
  identity     BLOB    NOT NULL CHECK (length(identity) = 24),
  path         TEXT    NOT NULL,
  scope        TEXT    NOT NULL,
  origin       TEXT    NOT NULL CHECK (origin IN ('mktemp', 'grant', 'hook')),
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  UNIQUE (identity, scope)
);
INSERT INTO rights_next SELECT * FROM rights;
DROP TABLE rights;
ALTER TABLE rights_next RENAME TO rights;
"#, r#"
ALTER TABLE rights ADD COLUMN moved_in_floor INTEGER;
"#, r#"
CREATE TABLE rights_journal (
  id         INTEGER PRIMARY KEY,
  session_id TEXT    NOT NULL,
  identity   BLOB    NOT NULL CHECK (length(identity) = 24),
  scope      TEXT    NOT NULL,
  folder     TEXT    NOT NULL,
  file       TEXT    NOT NULL,
  origin     TEXT    NOT NULL CHECK (origin IN ('mktemp', 'grant', 'hook')),
  first_at   INTEGER NOT NULL,
  last_at    INTEGER NOT NULL,
  count      INTEGER NOT NULL,
  UNIQUE (session_id, identity, scope, file, origin)
);
CREATE INDEX rights_journal_last_at ON rights_journal (last_at);
"#, r#"
CREATE TABLE rm_refusals (
  id         INTEGER PRIMARY KEY,
  at         INTEGER NOT NULL,
  session_id TEXT    NOT NULL,
  scope      TEXT    NOT NULL,
  operand    TEXT    NOT NULL,
  path       TEXT    NOT NULL,
  code       TEXT    NOT NULL
);
CREATE INDEX rm_refusals_at ON rm_refusals (at);
"#];

/// A journal row older than this, by its last write, is deleted on the next
/// journal write. Refusals of `moira rm` follow the same retention.
pub const JOURNAL_RETENTION: i64 = 30 * 86_400;

/// The refusal journal keeps, and the page shows, at most this many rows, the
/// newest first.
pub const REFUSAL_ROWS: usize = 5_000;

/// UTF-16 units: the longest path Windows accepts.
const MAX_JOURNAL_PATH: usize = 32_767;

/// The page shows at most this many journal rows, the newest first.
pub const JOURNAL_VIEW_ROWS: usize = 5_000;

const TRASH_KEY_PREFIX: &str = "trash_dir:";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn registered_identity(value: &str) -> Result<Identity, MoiraError> {
    parse_hex(value).and_then(|b| Identity::from_slice(&b)).ok_or_else(|| {
        MoiraError::new(Code::Db, format!("a registered trash identity is malformed: {}", escape(value)))
    })
}

/// Opens a database file read-only without creating anything beside it. A WAL
/// database opened read-only still creates its `-wal` and `-shm` files, so when
/// neither exists (no connection is open and nothing is in flight) the file is
/// opened immutable, which takes no lock and creates no file.
pub fn open_untouched(file: &Path) -> rusqlite::Result<Connection> {
    use rusqlite::OpenFlags;
    let name = file.to_string_lossy();
    let beside = |suffix: &str| std::path::PathBuf::from(format!("{name}{suffix}")).exists();
    if beside("-wal") || beside("-shm") {
        return Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY);
    }
    let mut uri = String::from("file:///");
    for b in name.replace('\\', "/").bytes() {
        if b.is_ascii_alphanumeric() || b"/:.-_~".contains(&b) {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    Connection::open_with_flags(uri, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI)
}

fn db(e: rusqlite::Error) -> MoiraError {
    MoiraError::new(Code::Db, format!("database error: {e}"))
}

fn disappeared(file: &Path) -> MoiraError {
    MoiraError::new(
        Code::Db,
        format!(
            "the database {} disappeared; it is not recreated automatically, ask the operator to recreate it",
            escape(&file.display().to_string())
        ),
    )
}

fn ident(row: &Row, idx: usize) -> rusqlite::Result<Identity> {
    let b: Vec<u8> = row.get(idx)?;
    Identity::from_slice(&b).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(idx, Type::Blob, "identity is not 24 bytes".into())
    })
}

fn opt_ident(row: &Row, idx: usize) -> rusqlite::Result<Option<Identity>> {
    let b: Option<Vec<u8>> = row.get(idx)?;
    b.map(|b| {
        Identity::from_slice(&b).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(idx, Type::Blob, "identity is not 24 bytes".into())
        })
    })
    .transpose()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Mktemp,
    Grant,
    Hook,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Mktemp => "mktemp",
            Origin::Grant => "grant",
            Origin::Hook => "hook",
        }
    }

    fn parse(s: &str) -> Option<Origin> {
        match s {
            "mktemp" => Some(Origin::Mktemp),
            "grant" => Some(Origin::Grant),
            "hook" => Some(Origin::Hook),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Right {
    pub identity: Identity,
    pub path: String,
    pub scope: String,
    pub origin: Origin,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub expires_at: i64,
    /// File system ticks. `rm` refuses a tree that holds an object created
    /// before it. `None` for a right born of something other than a creation.
    pub moved_in_floor: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub identity: Identity,
    pub path: String,
    pub scope: String,
    pub reason: String,
    pub created_at: i64,
}

/// What a Post observed: the folder holding the written file, with the
/// identities of that folder and of its physical ancestors.
pub struct Renewal<'a> {
    pub scope: &'a str,
    pub identities: &'a [Identity],
    pub path: &'a str,
    pub now: i64,
    pub duration: i64,
    /// Whether a right of origin `grant` is extended too.
    pub renew_grant: bool,
}

/// One observation of a Post: the right it earns, the renewal it causes and
/// the journal line both carry.
pub struct Observation<'a> {
    pub grant: Option<(&'a Right, &'a [Identity])>,
    pub renewal: Option<&'a Renewal<'a>>,
    pub journal: Option<&'a Journal<'a>>,
}

/// What the journal records of a right granted or renewed: who declared
/// the session, and the file whose observed write is the cause.
pub struct Journal<'a> {
    /// `None` for the operator, or for a caller that declared no session.
    pub session: Option<&'a str>,
    pub origin: Origin,
    pub file: &'a str,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    pub session: Option<String>,
    pub identity: Identity,
    pub scope: String,
    pub folder: String,
    pub file: String,
    pub origin: Origin,
    pub first_at: i64,
    pub last_at: i64,
    pub count: i64,
}

pub struct JournalView {
    pub rows: Vec<JournalRow>,
    pub rights: Vec<Right>,
    pub unjournaled: Vec<Right>,
    /// More rows matched than [`JOURNAL_VIEW_ROWS`]; the oldest are left out.
    pub truncated: bool,
}

/// One target `moira rm` refused: the operand as typed, the path it resolved
/// to (empty when it did not resolve) and the refusal code.
pub struct RefusedTarget<'a> {
    pub operand: &'a str,
    pub path: &'a str,
    pub code: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalRow {
    pub at: i64,
    /// `None` when the caller declared no session.
    pub session: Option<String>,
    pub scope: String,
    pub operand: String,
    pub path: String,
    pub code: String,
}

pub struct RefusalView {
    pub rows: Vec<RefusalRow>,
    /// More rows matched than [`REFUSAL_ROWS`]; the oldest are left out.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeRow {
    pub scope: String,
    pub main_root: Option<(Identity, String)>,
    pub common_dir: Option<(Identity, String)>,
    pub last_seen_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub session_id: String,
    pub scope: String,
    pub resolved_at: i64,
}

/// What the registry holds for one scope key, outside the journal and the
/// trash rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeHoldings {
    pub scope_rows: usize,
    pub sessions: usize,
    pub rights: usize,
    pub revocations: usize,
}

impl ScopeHoldings {
    pub fn is_empty(&self) -> bool {
        self.scope_rows + self.sessions + self.rights + self.revocations == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrashState {
    Intent,
    Staged,
    /// Detached by `rm` and committed to removal; its rights are already gone.
    Deleting,
    Moved,
    Purging,
}

impl TrashState {
    pub fn as_str(self) -> &'static str {
        match self {
            TrashState::Intent => "intent",
            TrashState::Staged => "staged",
            TrashState::Deleting => "deleting",
            TrashState::Moved => "moved",
            TrashState::Purging => "purging",
        }
    }

    fn parse(s: &str) -> Option<TrashState> {
        match s {
            "intent" => Some(TrashState::Intent),
            "staged" => Some(TrashState::Staged),
            "deleting" => Some(TrashState::Deleting),
            "moved" => Some(TrashState::Moved),
            "purging" => Some(TrashState::Purging),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashRow {
    pub id: String,
    pub trash_dir: Identity,
    pub object: Identity,
    pub original_path: String,
    pub parent: Identity,
    pub scope: String,
    pub state: TrashState,
    pub created_at: i64,
    pub purge_after: i64,
    pub owner_pid: Option<i64>,
    pub owner_start: Option<i64>,
    pub entry_count: Option<i64>,
}

/// One target switched to removal by [`Registry::start_deleting`].
pub struct Deleting<'a> {
    pub id: &'a str,
    /// The target and every entry of its tree.
    pub tree: Vec<Identity>,
    pub ancestors: &'a [Identity],
    /// The target's original final path.
    pub path: &'a str,
}

/// Every write is its own short `BEGIN IMMEDIATE` transaction opened and closed
/// inside the method: no transaction outlives a call, so none can span a
/// filesystem operation.
pub struct Registry {
    conn: Connection,
}

impl Registry {
    /// Opens the database in `db_dir`. A missing file is `MOIRA-E-DB`: it is
    /// never recreated behind the operator's back.
    pub fn open(db_dir: &Path) -> Result<Registry, MoiraError> {
        Registry::open_with(db_dir, BUSY_TIMEOUT, false)
    }

    /// Opens the database, making the folder and an empty database when they
    /// are missing. For the first run and for an explicit operator request only.
    pub fn create(db_dir: &Path) -> Result<Registry, MoiraError> {
        Registry::open_with(db_dir, BUSY_TIMEOUT, true)
    }

    fn open_with(db_dir: &Path, busy: Duration, create: bool) -> Result<Registry, MoiraError> {
        let file = db_dir.join(DB_FILE);
        if create {
            std::fs::create_dir_all(db_dir).map_err(|e| {
                MoiraError::new(
                    Code::Db,
                    format!("cannot create the database folder {}: {e}", escape(&db_dir.display().to_string())),
                )
            })?;
        } else if !file.is_file() {
            return Err(disappeared(&file));
        }
        let existing = file.is_file();
        let mut conn = Connection::open(file).map_err(db)?;
        if existing {
            refuse_schemaless_file(&conn)?;
        }
        setup_connection(&conn, busy)?;
        migrate(&mut conn)?;
        Ok(Registry { conn })
    }

    /// For commands that must not write: the connection cannot, and a database
    /// that would need a migration is refused instead of migrated.
    pub fn open_read_only(db_dir: &Path) -> Result<Registry, MoiraError> {
        Registry::open_read_only_with(db_dir, false)
    }

    /// Like [`Registry::open_read_only`], and leaves the folder as it is: see [`open_untouched`].
    pub fn open_untouched(db_dir: &Path) -> Result<Registry, MoiraError> {
        Registry::open_read_only_with(db_dir, true)
    }

    fn open_read_only_with(db_dir: &Path, untouched: bool) -> Result<Registry, MoiraError> {
        let file = db_dir.join(DB_FILE);
        if !file.is_file() {
            return Err(disappeared(&file));
        }
        let conn = if untouched {
            open_untouched(&file)
        } else {
            Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        }
        .map_err(db)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(db)?;
        let latest = MIGRATIONS.len() as i64;
        let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db)?;
        if current == 0 {
            return Err(MoiraError::new(
                Code::Db,
                "the database is at schema version 0: the file holds no schema; only the operator recreates it, by deleting the file and running `moira db init`",
            ));
        }
        if (1..latest).contains(&current) {
            return Err(MoiraError::new(
                Code::Db,
                format!("the database is at schema version {current}, older than the {latest} this moira reads; run `moira db migrate`"),
            )
            .older_schema());
        }
        if current != latest {
            return Err(MoiraError::new(
                Code::Db,
                format!("the database is at schema version {current}, not the {latest} this moira reads; upgrade moira"),
            ));
        }
        Ok(Registry { conn })
    }

    /// The schema version this binary reads and writes.
    pub fn latest_schema() -> i64 {
        MIGRATIONS.len() as i64
    }

    pub fn user_version(&self) -> Result<i64, MoiraError> {
        self.conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db)
    }

    fn write<T>(&mut self, f: impl FnOnce(&Transaction) -> rusqlite::Result<T>) -> Result<T, MoiraError> {
        let tx = begin_write(&mut self.conn).map_err(db)?;
        let v = f(&tx).map_err(db)?;
        tx.commit().map_err(db)?;
        Ok(v)
    }

    pub fn meta_get(&self, key: &str) -> Result<Option<String>, MoiraError> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .map_err(db)
    }

    pub fn meta_set(&mut self, key: &str, value: &str) -> Result<(), MoiraError> {
        self.write(|tx| set_meta(tx, key, value))
    }

    /// 0 when never written; an unreadable value is `MOIRA-E-DB`, never 0, so a
    /// damaged guard cannot switch the clock check off.
    pub fn max_now(&self) -> Result<i64, MoiraError> {
        match self.meta_get("max_now")? {
            None => Ok(0),
            Some(v) => v.parse().map_err(|_| unreadable_max_now()),
        }
    }

    /// `MOIRA-E-CLOCK` when `now` is more than 300 s behind the recorded maximum.
    pub fn check_clock(&self, now: i64) -> Result<(), MoiraError> {
        let max = self.max_now()?;
        if now < max - CLOCK_BACKWARD_LIMIT {
            return Err(MoiraError::new(
                Code::Clock,
                format!(
                    "the clock reads {now}, more than {CLOCK_BACKWARD_LIMIT} s behind the recorded {max}; rights are suspended until the operator runs `moira clock reset`"
                ),
            ));
        }
        Ok(())
    }

    /// Records `now` as the new maximum only when it is more than 60 s ahead of
    /// the old one, so most calls cost no write. Returns whether it wrote.
    pub fn advance_clock(&mut self, now: i64) -> Result<bool, MoiraError> {
        if now <= self.max_now()? + CLOCK_WRITE_STEP {
            return Ok(false);
        }
        self.write(|tx| {
            let max: i64 = match get_meta(tx, "max_now")? {
                None => 0,
                Some(v) => v.parse().map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(0, Type::Text, "max_now is not an integer".into())
                })?,
            };
            if now > max + CLOCK_WRITE_STEP {
                set_meta(tx, "max_now", &now.to_string())?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    /// Operator action: the recorded maximum becomes `now`, forward or backward.
    /// No right stays valid for longer than `duration` from `now`: an expiry
    /// dated by a clock that ran ahead does not outlive the reset.
    pub fn reset_clock(&mut self, now: i64, duration: i64) -> Result<(), MoiraError> {
        self.write(|tx| {
            set_meta(tx, "max_now", &now.to_string())?;
            tx.execute("UPDATE rights SET expires_at = ?1 WHERE expires_at > ?1", [now + duration]).map(|_| ())
        })
    }

    pub fn config_seen(&self) -> Result<Option<String>, MoiraError> {
        self.meta_get("config_seen")
    }

    /// Notes that a configuration file loaded successfully. A no-op when the
    /// same fingerprint is already recorded.
    pub fn record_config_seen(&mut self, fingerprint: &str, now: i64) -> Result<(), MoiraError> {
        if self.config_seen()?.as_deref() == Some(fingerprint) {
            return Ok(());
        }
        self.write(|tx| {
            set_meta(tx, "config_seen", fingerprint)?;
            set_meta(tx, "config_seen_at", &now.to_string())
        })
    }

    pub fn locations_seen(&self) -> Result<Option<String>, MoiraError> {
        self.meta_get("locations_seen")
    }

    /// A no-op when the same entries are already recorded.
    pub fn record_locations(&mut self, entries: &str) -> Result<(), MoiraError> {
        if self.locations_seen()?.as_deref() == Some(entries) {
            return Ok(());
        }
        self.meta_set("locations_seen", entries)
    }

    /// A value that is not text (a BLOB survives the column's TEXT affinity) comes
    /// back as a marker no policy line can equal: it refuses like garbage text
    /// with `MOIRA-E-CONFIG`, and an acceptance can still overwrite it.
    pub fn policy_seen(&self) -> Result<Option<String>, MoiraError> {
        let value: Option<rusqlite::types::Value> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", ["policy_seen"], |r| r.get(0))
            .optional()
            .map_err(db)?;
        Ok(value.map(|v| match v {
            rusqlite::types::Value::Text(s) => s,
            other => format!("unreadable:{:?}", other.data_type()),
        }))
    }

    /// A no-op when the same policy is already recorded.
    pub fn record_policy(&mut self, policy: &str) -> Result<(), MoiraError> {
        if self.policy_seen()?.as_deref() == Some(policy) {
            return Ok(());
        }
        self.meta_set("policy_seen", policy)
    }

    /// Wrong, empty or expired codes typed on the configuration page since the
    /// last acceptance. An unreadable value counts as the largest number: it
    /// closes the page's acceptance until an acceptance clears it.
    pub fn accept_failures(&self) -> Result<u32, MoiraError> {
        Ok(self.meta_get("accept_failures")?.map_or(0, |v| v.parse().unwrap_or(u32::MAX)))
    }

    pub fn record_accept_failure(&mut self) -> Result<(), MoiraError> {
        self.write(|tx| {
            let n: u32 = get_meta(tx, "accept_failures")?.map_or(0, |v| v.parse().unwrap_or(u32::MAX));
            set_meta(tx, "accept_failures", &n.saturating_add(1).to_string())
        })
    }

    /// Called by every successful acceptance, whichever way it was made.
    pub fn clear_accept_failures(&mut self) -> Result<(), MoiraError> {
        if self.meta_get("accept_failures")?.is_none() {
            return Ok(());
        }
        self.write(|tx| tx.execute("DELETE FROM meta WHERE key = 'accept_failures'", []).map(|_| ()))
    }

    /// Unix milliseconds of the last acceptance started from the page; an
    /// unreadable value reads as the far future, so the minimum delay holds.
    pub fn accept_last_start(&self) -> Result<Option<i64>, MoiraError> {
        Ok(self.meta_get("accept_last_start")?.map(|v| v.parse().unwrap_or(i64::MAX)))
    }

    pub fn record_accept_start(&mut self, unix_ms: i64) -> Result<(), MoiraError> {
        self.meta_set("accept_last_start", &unix_ms.to_string())
    }

    pub fn put_right(&mut self, r: &Right) -> Result<(), MoiraError> {
        self.put_right_journaled(r, None)
    }

    /// Writes the right and, in the same transaction, the journal row of the
    /// write that caused it.
    pub fn put_right_journaled(&mut self, r: &Right, journal: Option<&Journal>) -> Result<(), MoiraError> {
        self.write(|tx| {
            upsert_right(tx, r)?;
            if let Some(j) = journal {
                journal_write(tx, j, &r.identity, &r.scope, &r.path)?;
            }
            Ok(())
        })
    }

    /// Inserts the right unless a row exists for its identity and scope, whatever
    /// that row's state; returns whether it inserted.
    pub fn put_right_if_absent(&mut self, r: &Right) -> Result<bool, MoiraError> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (identity, scope) DO NOTHING",
                params![
                    r.identity.to_bytes().as_slice(),
                    r.path,
                    r.scope,
                    r.origin.as_str(),
                    r.created_at,
                    r.last_seen_at,
                    r.expires_at,
                    r.moved_in_floor
                ],
            )
            .map(|n| n == 1)
        })
    }

    /// Writes the right and lifts, in the same short transaction, the
    /// revocations of the right's scope on its identity or on its path (case
    /// ignored). Returns the lifted ones.
    pub fn put_right_lifting(&mut self, r: &Right, journal: &Journal) -> Result<Vec<Revocation>, MoiraError> {
        self.write(|tx| {
            upsert_right(tx, r)?;
            journal_write(tx, journal, &r.identity, &r.scope, &r.path)?;
            let mut lifted = Vec::new();
            {
                let mut st = tx.prepare(
                    "SELECT id, identity, path, scope, reason, created_at FROM revocations WHERE scope = ?1",
                )?;
                let rows = st.query_map([&r.scope], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        Revocation {
                            identity: ident(row, 1)?,
                            path: row.get(2)?,
                            scope: row.get(3)?,
                            reason: row.get(4)?,
                            created_at: row.get(5)?,
                        },
                    ))
                })?;
                for row in rows {
                    let (id, v) = row?;
                    if v.identity == r.identity || v.path.eq_ignore_ascii_case(&r.path) {
                        lifted.push((id, v));
                    }
                }
            }
            for (id, _) in &lifted {
                tx.execute("DELETE FROM revocations WHERE id = ?1", [id])?;
            }
            Ok(lifted.into_iter().map(|(_, v)| v).collect())
        })
    }

    /// Inserts the session unless one is already recorded, and returns the
    /// recorded one: the first call of a session decides its scope.
    pub fn adopt_session(&mut self, s: &Session) -> Result<Session, MoiraError> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO sessions (session_id, scope, resolved_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (session_id) DO NOTHING",
                params![s.session_id, s.scope, s.resolved_at],
            )?;
            tx.query_row(
                "SELECT session_id, scope, resolved_at FROM sessions WHERE session_id = ?1",
                [&s.session_id],
                |r| {
                    Ok(Session {
                        session_id: r.get(0)?,
                        scope: r.get(1)?,
                        resolved_at: r.get(2)?,
                    })
                },
            )
        })
    }

    pub fn rights(&self) -> Result<Vec<Right>, MoiraError> {
        let mut st = self
            .conn
            .prepare(
                "SELECT identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor
                 FROM rights ORDER BY id",
            )
            .map_err(db)?;
        let rows = st.query_map([], right_of_row).map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    pub fn rights_of(&self, identity: &Identity) -> Result<Vec<Right>, MoiraError> {
        let mut st = self
            .conn
            .prepare(
                "SELECT identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor
                 FROM rights WHERE identity = ?1 ORDER BY id",
            )
            .map_err(db)?;
        let rows = st
            .query_map([identity.to_bytes().as_slice()], right_of_row)
            .map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    pub fn put_revocation(&mut self, v: &Revocation) -> Result<(), MoiraError> {
        self.put_revocations(std::slice::from_ref(v))
    }

    /// Every mark in one transaction: all land or none does.
    pub fn put_revocations(&mut self, marks: &[Revocation]) -> Result<(), MoiraError> {
        self.write(|tx| {
            for v in marks {
                tx.execute(
                    "INSERT INTO revocations (identity, path, scope, reason, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (identity, scope) DO UPDATE SET
                       path = excluded.path, reason = excluded.reason, created_at = excluded.created_at",
                    params![v.identity.to_bytes().as_slice(), v.path, v.scope, v.reason, v.created_at],
                )?;
            }
            Ok(())
        })
    }

    pub fn revocations(&self) -> Result<Vec<Revocation>, MoiraError> {
        revocations_in(&self.conn).map_err(db)
    }

    /// One short transaction for what a Post observed: the right it earns,
    /// inserted unless a row exists for its identity and scope, and the renewal.
    /// `grant` carries the right with the identities of its folder and of that
    /// folder's ancestors; a revocation of any scope covering them, read in this
    /// transaction, stops the insertion.
    /// Renewal extends to `now + duration` every right of `scope` that is still
    /// valid (`expires_at > now`, the bound excluded) on one of `identities`, the
    /// folder of the observed file and its physical ancestors; a right of origin
    /// `grant` only when the renewal says so. It never inserts,
    /// never shortens, never touches `created_at`, and does nothing when a
    /// revocation of any scope covers the observed folder or when `now` is
    /// behind the recorded clock maximum: a clock that stepped back must not
    /// bring a right that has expired in real time back to life.
    pub fn put_and_renew(
        &mut self,
        grant: Option<(&Right, &[Identity])>,
        renewal: Option<&Renewal>,
        journal: Option<&Journal>,
    ) -> Result<(), MoiraError> {
        self.put_and_renew_many(&[Observation { grant, renewal, journal }])
    }

    /// [`Registry::put_and_renew`] for several observations of one Post, in one
    /// transaction. Every renewal runs before any insertion, so a right born in
    /// this transaction is not renewed (and journaled) by a later observation.
    pub fn put_and_renew_many(&mut self, items: &[Observation]) -> Result<(), MoiraError> {
        self.write(|tx| {
            let revocations = revocations_in(tx)?;
            for item in items {
                let (Some(r), journal) = (item.renewal, item.journal) else { continue };
                let max_now: i64 = match get_meta(tx, "max_now")? {
                    None => 0,
                    Some(v) => v.parse().map_err(|_| {
                        rusqlite::Error::FromSqlConversionFailure(0, Type::Text, "max_now is not an integer".into())
                    })?,
                };
                if r.now >= max_now && guards::covering_revocation(&revocations, r.identities, r.path, &|_| false).is_none()
                {
                    for id in r.identities {
                        let renewed: Option<String> = tx
                            .query_row(
                                "UPDATE rights SET last_seen_at = max(last_seen_at, ?3), expires_at = max(expires_at, ?4)
                                 WHERE scope = ?1 AND identity = ?2 AND expires_at > ?3 AND (?5 OR origin <> 'grant')
                                 RETURNING path",
                                params![r.scope, id.to_bytes().as_slice(), r.now, r.now + r.duration, r.renew_grant],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if let (Some(folder), Some(j)) = (renewed, journal) {
                            journal_write(tx, j, id, r.scope, &folder)?;
                        }
                    }
                }
            }
            for item in items {
                let grant = item
                    .grant
                    .filter(|(g, chain)| guards::covering_revocation(&revocations, chain, &g.path, &|_| false).is_none())
                    .map(|(g, _)| g);
                if let Some(g) = grant {
                    let inserted = tx.execute(
                        "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                         ON CONFLICT (identity, scope) DO NOTHING",
                        params![
                            g.identity.to_bytes().as_slice(),
                            g.path,
                            g.scope,
                            g.origin.as_str(),
                            g.created_at,
                            g.last_seen_at,
                            g.expires_at,
                            g.moved_in_floor
                        ],
                    )?;
                    if let (1, Some(j)) = (inserted, item.journal) {
                        journal_write(tx, j, &g.identity, &g.scope, &g.path)?;
                    }
                }
            }
            Ok(())
        })
    }

    /// What the page shows, read in one snapshot: the newest journal rows (at
    /// most [`JOURNAL_VIEW_ROWS`], none untouched since before the retention as
    /// of `now`, though they stay stored until the next journal write), every
    /// right, and the rights no row accounts for at all.
    pub fn journal_view(&self, now: i64) -> Result<JournalView, MoiraError> {
        let tx = self.conn.unchecked_transaction().map_err(db)?;
        let mut st = tx
            .prepare(
                "SELECT session_id, identity, scope, folder, file, origin, first_at, last_at, count
                 FROM rights_journal WHERE last_at >= ?1 ORDER BY last_at DESC, id DESC LIMIT ?2",
            )
            .map_err(db)?;
        let mut rows = st
            .query_map(params![now - JOURNAL_RETENTION, JOURNAL_VIEW_ROWS as i64 + 1], |r| {
                let session: String = r.get(0)?;
                let origin: String = r.get(5)?;
                Ok(JournalRow {
                    session: (!session.is_empty()).then_some(session),
                    identity: ident(r, 1)?,
                    scope: r.get(2)?,
                    folder: r.get(3)?,
                    file: r.get(4)?,
                    origin: Origin::parse(&origin).ok_or_else(|| {
                        rusqlite::Error::FromSqlConversionFailure(5, Type::Text, "unknown origin".into())
                    })?,
                    first_at: r.get(6)?,
                    last_at: r.get(7)?,
                    count: r.get(8)?,
                })
            })
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        let mut st = tx
            .prepare(
                "SELECT identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor
                 FROM rights ORDER BY id",
            )
            .map_err(db)?;
        let rights = st.query_map([], right_of_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
        let mut st = tx
            .prepare(
                "SELECT identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor
                 FROM rights r WHERE NOT EXISTS
                   (SELECT 1 FROM rights_journal j WHERE j.identity = r.identity AND j.scope = r.scope)
                 ORDER BY id",
            )
            .map_err(db)?;
        let unjournaled = st.query_map([], right_of_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
        let truncated = rows.len() > JOURNAL_VIEW_ROWS;
        rows.truncate(JOURNAL_VIEW_ROWS);
        Ok(JournalView { rows, rights, unjournaled, truncated })
    }

    /// Keeps one row per refused target, in one transaction, and drops the rows
    /// past the retention and past [`REFUSAL_ROWS`]. Best effort: a failed
    /// write leaves the refusal exactly as it was, so the error is dropped here.
    pub fn record_refusals(&mut self, session: Option<&str>, scope: &str, now: i64, targets: &[RefusedTarget]) {
        let clip = |s: &str| escape(&s.chars().take(MAX_JOURNAL_PATH).collect::<String>());
        let _ = self.write(|tx| {
            for t in targets {
                tx.execute(
                    "INSERT INTO rm_refusals (at, session_id, scope, operand, path, code) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![now, session.unwrap_or(""), scope, clip(t.operand), clip(t.path), t.code],
                )?;
            }
            tx.execute("DELETE FROM rm_refusals WHERE at < ?1", [now - JOURNAL_RETENTION])?;
            tx.execute(
                "DELETE FROM rm_refusals WHERE id <= (SELECT max(id) FROM rm_refusals) - ?1",
                [REFUSAL_ROWS as i64],
            )?;
            Ok(())
        });
    }

    /// The newest refusals, at most [`REFUSAL_ROWS`], none older than the
    /// retention as of `now`.
    pub fn refusals_view(&self, now: i64) -> Result<RefusalView, MoiraError> {
        let mut st = self
            .conn
            .prepare(
                "SELECT at, session_id, scope, operand, path, code
                 FROM rm_refusals WHERE at >= ?1 ORDER BY at DESC, id DESC LIMIT ?2",
            )
            .map_err(db)?;
        let mut rows = st
            .query_map(params![now - JOURNAL_RETENTION, REFUSAL_ROWS as i64 + 1], |r| {
                let session: String = r.get(1)?;
                Ok(RefusalRow {
                    at: r.get(0)?,
                    session: (!session.is_empty()).then_some(session),
                    scope: r.get(2)?,
                    operand: r.get(3)?,
                    path: r.get(4)?,
                    code: r.get(5)?,
                })
            })
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        let truncated = rows.len() > REFUSAL_ROWS;
        rows.truncate(REFUSAL_ROWS);
        Ok(RefusalView { rows, truncated })
    }

    pub fn put_scope(&mut self, s: &ScopeRow) -> Result<(), MoiraError> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO scopes (scope, main_root_identity, main_root_path, common_dir_identity, common_dir_path, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (scope) DO UPDATE SET
                   main_root_identity = excluded.main_root_identity, main_root_path = excluded.main_root_path,
                   common_dir_identity = excluded.common_dir_identity, common_dir_path = excluded.common_dir_path,
                   last_seen_at = excluded.last_seen_at",
                params![
                    s.scope,
                    s.main_root.as_ref().map(|(i, _)| i.to_bytes().to_vec()),
                    s.main_root.as_ref().map(|(_, p)| p.as_str()),
                    s.common_dir.as_ref().map(|(i, _)| i.to_bytes().to_vec()),
                    s.common_dir.as_ref().map(|(_, p)| p.as_str()),
                    s.last_seen_at
                ],
            )
            .map(|_| ())
        })
    }

    pub fn scopes(&self) -> Result<Vec<ScopeRow>, MoiraError> {
        let mut st = self
            .conn
            .prepare(
                "SELECT scope, main_root_identity, main_root_path, common_dir_identity, common_dir_path, last_seen_at
                 FROM scopes ORDER BY scope",
            )
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                let main_path: Option<String> = r.get(2)?;
                let common_path: Option<String> = r.get(4)?;
                Ok(ScopeRow {
                    scope: r.get(0)?,
                    main_root: opt_ident(r, 1)?.map(|i| (i, main_path.unwrap_or_default())),
                    common_dir: opt_ident(r, 3)?.map(|i| (i, common_path.unwrap_or_default())),
                    last_seen_at: r.get(5)?,
                })
            })
            .map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    pub fn scope_holdings(&self, key: &str) -> Result<ScopeHoldings, MoiraError> {
        let count = |table: &str| -> rusqlite::Result<usize> {
            let n: i64 =
                self.conn.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE scope = ?1"), [key], |r| r.get(0))?;
            Ok(n as usize)
        };
        let held: rusqlite::Result<ScopeHoldings> = (|| {
            Ok(ScopeHoldings {
                scope_rows: count("scopes")?,
                sessions: count("sessions")?,
                rights: count("rights")?,
                revocations: count("revocations")?,
            })
        })();
        held.map_err(db)
    }

    /// Deletes the scope row, its sessions, its rights and its revocation
    /// marks in one transaction; journal rows stay until their retention ends.
    /// A key that holds nothing is `MOIRA-E-SCOPE` and nothing is written.
    pub fn forget_scope(&mut self, key: &str) -> Result<ScopeHoldings, MoiraError> {
        let gone = self.write(|tx| {
            let delete = |table: &str| tx.execute(&format!("DELETE FROM {table} WHERE scope = ?1"), [key]);
            Ok(ScopeHoldings {
                scope_rows: delete("scopes")?,
                sessions: delete("sessions")?,
                rights: delete("rights")?,
                revocations: delete("revocations")?,
            })
        })?;
        if gone.is_empty() {
            return Err(MoiraError::new(Code::Scope, format!("{} is not a scope the registry holds", escape(key))));
        }
        Ok(gone)
    }

    pub fn put_session(&mut self, s: &Session) -> Result<(), MoiraError> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO sessions (session_id, scope, resolved_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT (session_id) DO UPDATE SET scope = excluded.scope, resolved_at = excluded.resolved_at",
                params![s.session_id, s.scope, s.resolved_at],
            )
            .map(|_| ())
        })
    }

    pub fn session(&self, session_id: &str) -> Result<Option<Session>, MoiraError> {
        self.conn
            .query_row(
                "SELECT session_id, scope, resolved_at FROM sessions WHERE session_id = ?1",
                [session_id],
                |r| {
                    Ok(Session {
                        session_id: r.get(0)?,
                        scope: r.get(1)?,
                        resolved_at: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(db)
    }

    pub fn insert_trash(&mut self, t: &TrashRow) -> Result<(), MoiraError> {
        self.write(|tx| {
            tx.execute(
                "INSERT INTO trash (id, trash_dir_identity, object_identity, original_path, parent_identity, scope,
                                    state, created_at, purge_after, owner_pid, owner_start, entry_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    t.id,
                    t.trash_dir.to_bytes().as_slice(),
                    t.object.to_bytes().as_slice(),
                    t.original_path,
                    t.parent.to_bytes().as_slice(),
                    t.scope,
                    t.state.as_str(),
                    t.created_at,
                    t.purge_after,
                    t.owner_pid,
                    t.owner_start,
                    t.entry_count
                ],
            )
            .map(|_| ())
        })
    }

    pub fn trash_rows(&self) -> Result<Vec<TrashRow>, MoiraError> {
        let mut st = self
            .conn
            .prepare(
                "SELECT id, trash_dir_identity, object_identity, original_path, parent_identity, scope, state,
                        created_at, purge_after, owner_pid, owner_start, entry_count
                 FROM trash ORDER BY created_at, id",
            )
            .map_err(db)?;
        let rows = st
            .query_map([], |r| {
                let state: String = r.get(6)?;
                Ok(TrashRow {
                    id: r.get(0)?,
                    trash_dir: ident(r, 1)?,
                    object: ident(r, 2)?,
                    original_path: r.get(3)?,
                    parent: ident(r, 4)?,
                    scope: r.get(5)?,
                    state: TrashState::parse(&state).ok_or_else(|| {
                        rusqlite::Error::FromSqlConversionFailure(6, Type::Text, "unknown state".into())
                    })?,
                    created_at: r.get(7)?,
                    purge_after: r.get(8)?,
                    owner_pid: r.get(9)?,
                    owner_start: r.get(10)?,
                    entry_count: r.get(11)?,
                })
            })
            .map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    /// Moves one trash row between states. Anything other than exactly one
    /// updated row (another process got there first) is `MOIRA-E-DB`.
    pub fn set_trash_state(&mut self, id: &str, from: TrashState, to: TrashState) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET state = ?3 WHERE id = ?1 AND state = ?2",
                params![id, from.as_str(), to.as_str()],
            )
        })?;
        if n != 1 {
            return Err(MoiraError::new(
                Code::Db,
                format!("trash entry {} was not in state {}; another moira process changed it", escape(id), from.as_str()),
            ));
        }
        Ok(())
    }

    /// Commits staged entries to removal in one transaction: each row becomes
    /// `Deleting`, its tree's identities are recorded as the only objects
    /// that may be deleted under it, and the rights of those identities are
    /// dropped. Once a row is `Deleting` nothing is put back, so no right
    /// outlives its object. A row that is not staged, or missing, cancels all
    /// of it (`MOIRA-E-PARTIAL`), and so does a revocation, of any scope, on
    /// an identity of the tree or of an ancestor, or on a path above or below
    /// the target (`MOIRA-E-REVOKED`).
    pub fn start_deleting(&mut self, items: &[Deleting]) -> Result<(), MoiraError> {
        self.commit_removals(items, &[])
    }

    /// The one commit of a whole `rm` call: `deleting` rows go `staged` to
    /// `deleting`, `moving` rows go `intent` to `moved` with their owner
    /// cleared, and the rest is as in [`Registry::start_deleting`].
    pub fn commit_removals(&mut self, deleting: &[Deleting], moving: &[Deleting]) -> Result<(), MoiraError> {
        const TO_DELETING: &str = "UPDATE trash SET state = 'deleting' WHERE id = ?1 AND state = 'staged'";
        const TO_MOVED: &str =
            "UPDATE trash SET state = 'moved', owner_pid = NULL, owner_start = NULL WHERE id = ?1 AND state = 'intent'";
        let steps: Vec<(&Deleting, &str)> =
            deleting.iter().map(|d| (d, TO_DELETING)).chain(moving.iter().map(|d| (d, TO_MOVED))).collect();
        let items: Vec<&Deleting> = steps.iter().map(|(d, _)| *d).collect();
        let mut cancel: Option<MoiraError> = None;
        let outcome = self.write(|tx| {
            for (item, update) in &steps {
                let n = tx.execute(update, params![item.id])?;
                if n != 1 {
                    cancel = Some(MoiraError::new(
                        Code::Partial,
                        format!("trash entry {} was not in the expected state; another moira process changed it", escape(item.id)),
                    ));
                    return Err(rusqlite::Error::StatementChangedRows(n));
                }
                let mut ins = tx.prepare("INSERT OR IGNORE INTO trash_entries (trash_id, identity) VALUES (?1, ?2)")?;
                for t in &item.tree {
                    ins.execute(params![item.id, t.to_bytes().as_slice()])?;
                }
            }
            // Read after the rows are recorded: a revocation written since the
            // authorization is seen, and the commit then carries nothing.
            let mut st = tx.prepare("SELECT identity, path FROM revocations")?;
            let revoked: Vec<(Identity, String)> =
                st.query_map([], |r| Ok((ident(r, 0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
            for item in &items {
                let hit = revoked.iter().find(|(id, path)| {
                    item.tree.contains(id)
                        || item.ancestors.contains(id)
                        || guards::path_within(item.path, path)
                        || guards::path_within(path, item.path)
                });
                if let Some((_, path)) = hit {
                    cancel = Some(MoiraError::new(
                        Code::Revoked,
                        format!("{} is covered by the revocation of {}, recorded while it was being removed", escape(item.path), escape(path)),
                    ));
                    return Err(rusqlite::Error::StatementChangedRows(0));
                }
            }
            for item in &items {
                tx.execute(
                    "DELETE FROM rights WHERE identity IN (SELECT identity FROM trash_entries WHERE trash_id = ?1)",
                    params![item.id],
                )?;
            }
            Ok(())
        });
        match (outcome, cancel) {
            (_, Some(e)) => Err(e),
            (r, None) => r,
        }
    }

    /// Identities that may be deleted under the trash row `id`.
    pub fn trash_entries(&self, id: &str) -> Result<Vec<Identity>, MoiraError> {
        let mut st = self.conn.prepare("SELECT identity FROM trash_entries WHERE trash_id = ?1").map_err(db)?;
        let rows = st.query_map(params![id], |r| ident(r, 0)).map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    /// Deletes the row and its recorded entries. `MOIRA-E-PARTIAL` when no
    /// such row exists.
    pub fn delete_trash(&mut self, id: &str) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute("DELETE FROM trash_entries WHERE trash_id = ?1", params![id])?;
            tx.execute("DELETE FROM trash WHERE id = ?1", params![id])
        })?;
        if n != 1 {
            return Err(MoiraError::new(
                Code::Partial,
                format!("trash entry {} does not exist; another moira process removed it", escape(id)),
            ));
        }
        Ok(())
    }

    /// Every trash directory the database knows: the registered ones, even
    /// when no row refers to them, and the identity of each row.
    pub fn trash_dirs(&self) -> Result<Vec<Identity>, MoiraError> {
        let mut st = self
            .conn
            .prepare("SELECT DISTINCT trash_dir_identity FROM trash")
            .map_err(db)?;
        let rows = st.query_map([], |r| ident(r, 0)).map_err(db)?;
        let mut all: Vec<Identity> = rows.collect::<Result<_, _>>().map_err(db)?;
        for (_, id) in self.registered_trashes()? {
            if !all.contains(&id) {
                all.push(id);
            }
        }
        Ok(all)
    }

    /// `(volume serial, identity)` of the trash registered for each volume.
    pub fn registered_trashes(&self) -> Result<Vec<(u64, Identity)>, MoiraError> {
        let mut st = self.conn.prepare("SELECT key, value FROM meta WHERE key LIKE 'trash_dir:%'").map_err(db)?;
        let rows: Vec<(String, String)> =
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db)?.collect::<Result<_, _>>().map_err(db)?;
        rows.into_iter()
            .map(|(key, value)| {
                let serial = key
                    .strip_prefix(TRASH_KEY_PREFIX)
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                    .ok_or_else(|| MoiraError::new(Code::Db, format!("a trash registration key is malformed: {}", escape(&key))))?;
                Ok((serial, registered_identity(&value)?))
            })
            .collect()
    }

    /// Records the trash of the volume `id` lies on, in one short transaction.
    /// `replacing` is the registration expected to be there now; anything else
    /// means another process registered first.
    pub fn register_trash(&mut self, id: &Identity, replacing: Option<&Identity>) -> Result<(), MoiraError> {
        let key = format!("{TRASH_KEY_PREFIX}{:016x}", id.volume_serial());
        let expected = replacing.map(|i| hex(&i.to_bytes()));
        let mut changed = false;
        self.write(|tx| {
            if get_meta(tx, &key)? != expected {
                changed = true;
                return Ok(());
            }
            set_meta(tx, &key, &hex(&id.to_bytes()))
        })?;
        if changed {
            return Err(MoiraError::new(Code::Db, "another moira process registered a trash for this volume first"));
        }
        Ok(())
    }

    /// Reason recorded for each row that has one.
    pub fn trash_notes(&self) -> Result<std::collections::HashMap<String, String>, MoiraError> {
        let mut st = self.conn.prepare("SELECT id, note FROM trash WHERE note IS NOT NULL").map_err(db)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db)?;
        rows.collect::<Result<_, _>>().map_err(db)
    }

    fn one_row(n: usize, id: &str, what: &str) -> Result<(), MoiraError> {
        if n == 1 {
            return Ok(());
        }
        Err(MoiraError::new(
            Code::Db,
            format!("trash entry {} {what}; another moira process changed it", escape(id)),
        ))
    }

    /// Keeps the state and records why recovery cannot put the row back.
    pub fn mark_stuck(&mut self, row: &TrashRow, reason: &str) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET note = ?3 WHERE id = ?1 AND state = ?2 AND note IS NULL",
                params![row.id, row.state.as_str(), reason],
            )
        })?;
        Registry::one_row(n, &row.id, "was not in the state recovery read")
    }

    /// `moved` or stuck to `staged`, owned by `(pid, start)`, only if the row
    /// still has the state, owner and note it was read with.
    pub fn claim_for_restore(&mut self, row: &TrashRow, note: Option<&str>, pid: i64, start: i64) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET state = 'staged', owner_pid = ?6, owner_start = ?7, note = NULL
                 WHERE id = ?1 AND state = ?2 AND owner_pid IS ?3 AND owner_start IS ?4 AND note IS ?5",
                params![row.id, row.state.as_str(), row.owner_pid, row.owner_start, note, pid, start],
            )
        })?;
        Registry::one_row(n, &row.id, "was not in the state the restore read")
    }

    /// Undoes [`Registry::claim_for_restore`] while `(pid, start)` still owns the row.
    pub fn release_claim(&mut self, row: &TrashRow, note: Option<&str>, pid: i64, start: i64) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET state = ?2, owner_pid = ?3, owner_start = ?4, note = ?5
                 WHERE id = ?1 AND state = 'staged' AND owner_pid = ?6 AND owner_start = ?7",
                params![row.id, row.state.as_str(), row.owner_pid, row.owner_start, note, pid, start],
            )
        })?;
        Registry::one_row(n, &row.id, "was not claimed by this restore")
    }

    /// `moved`, or `purging` with a dead owner, to `purging` owned by `(pid, start)`,
    /// only if the row still has the state and owner it was read with.
    pub fn claim_for_purge(&mut self, row: &TrashRow, pid: i64, start: i64) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET state = 'purging', owner_pid = ?5, owner_start = ?6
                 WHERE id = ?1 AND state = ?2 AND owner_pid IS ?3 AND owner_start IS ?4",
                params![row.id, row.state.as_str(), row.owner_pid, row.owner_start, pid, start],
            )
        })?;
        Registry::one_row(n, &row.id, "was not in the state the purge read")
    }

    /// A purge that stopped before deleting anything gives the row back as `moved`, with the reason.
    pub fn release_purge(&mut self, id: &str, pid: i64, start: i64, note: &str) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET state = 'moved', owner_pid = NULL, owner_start = NULL, note = ?4
                 WHERE id = ?1 AND state = 'purging' AND owner_pid = ?2 AND owner_start = ?3",
                params![id, pid, start, note],
            )
        })?;
        Registry::one_row(n, id, "was not claimed by this purge")
    }

    /// Records why a purge that had started deleting could not finish; the row stays `purging`.
    pub fn note_purging(&mut self, id: &str, pid: i64, start: i64, note: &str) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET note = ?4 WHERE id = ?1 AND state = 'purging' AND owner_pid = ?2 AND owner_start = ?3",
                params![id, pid, start, note],
            )
        })?;
        Registry::one_row(n, id, "was not claimed by this purge")
    }

    /// Records why a purge did not claim the row, which keeps the state and owner it was read with.
    pub fn note_unclaimed(&mut self, row: &TrashRow, note: &str) -> Result<(), MoiraError> {
        let n = self.write(|tx| {
            tx.execute(
                "UPDATE trash SET note = ?5 WHERE id = ?1 AND state = ?2 AND owner_pid IS ?3 AND owner_start IS ?4",
                params![row.id, row.state.as_str(), row.owner_pid, row.owner_start, note],
            )
        })?;
        Registry::one_row(n, &row.id, "was not in the state the purge read")
    }
}

fn right_of_row(r: &Row) -> rusqlite::Result<Right> {
    let origin: String = r.get(3)?;
    Ok(Right {
        identity: ident(r, 0)?,
        path: r.get(1)?,
        scope: r.get(2)?,
        origin: Origin::parse(&origin).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(3, Type::Text, "unknown origin".into())
        })?,
        created_at: r.get(4)?,
        last_seen_at: r.get(5)?,
        expires_at: r.get(6)?,
        moved_in_floor: r.get(7)?,
    })
}

fn upsert_right(tx: &Transaction, r: &Right) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at, moved_in_floor)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (identity, scope) DO UPDATE SET
           path = excluded.path, origin = excluded.origin, created_at = excluded.created_at,
           last_seen_at = excluded.last_seen_at, expires_at = excluded.expires_at,
           moved_in_floor = excluded.moved_in_floor",
        params![
            r.identity.to_bytes().as_slice(),
            r.path,
            r.scope,
            r.origin.as_str(),
            r.created_at,
            r.last_seen_at,
            r.expires_at,
            r.moved_in_floor
        ],
    )
    .map(|_| ())
}

/// Counts one more write of `j.file` for the right, and drops the rows past
/// the retention. No session is stored as the empty string, which a UNIQUE
/// key treats as a value where NULL would never conflict.
fn journal_write(tx: &Transaction, j: &Journal, identity: &Identity, scope: &str, folder: &str) -> rusqlite::Result<()> {
    if [folder, j.file].iter().any(|p| p.encode_utf16().count() > MAX_JOURNAL_PATH) {
        return Err(rusqlite::Error::ToSqlConversionFailure("a journal path is longer than any Windows path".into()));
    }
    tx.execute(
        "INSERT INTO rights_journal (session_id, identity, scope, folder, file, origin, first_at, last_at, count)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1)
         ON CONFLICT (session_id, identity, scope, file, origin) DO UPDATE SET
           folder = excluded.folder, last_at = max(last_at, excluded.last_at), count = count + 1",
        params![j.session.unwrap_or(""), identity.to_bytes().as_slice(), scope, folder, j.file, j.origin.as_str(), j.now],
    )?;
    tx.execute("DELETE FROM rights_journal WHERE last_at < ?1", [j.now - JOURNAL_RETENTION])?;
    Ok(())
}

fn revocations_in(conn: &Connection) -> rusqlite::Result<Vec<Revocation>> {
    let mut st = conn.prepare("SELECT identity, path, scope, reason, created_at FROM revocations ORDER BY id")?;
    let rows = st.query_map([], |r| {
        Ok(Revocation {
            identity: ident(r, 0)?,
            path: r.get(1)?,
            scope: r.get(2)?,
            reason: r.get(3)?,
            created_at: r.get(4)?,
        })
    })?;
    rows.collect()
}

fn get_meta(tx: &Transaction, key: &str) -> rusqlite::Result<Option<String>> {
    tx.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()
}

fn set_meta(tx: &Transaction, key: &str, value: &str) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map(|_| ())
}

fn unreadable_max_now() -> MoiraError {
    MoiraError::new(Code::Db, "the recorded clock maximum is unreadable; the operator must run `moira clock reset`")
}

/// The one place a write transaction starts. IMMEDIATE takes the write lock up
/// front: a deferred transaction would read first and could fail midway with
/// a stale snapshot instead of waiting out the busy timeout.
fn begin_write(conn: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
}

/// An existing file at schema version 0 with no table is never built from
/// scratch here: that is `db init`, the operator's. Runs before any pragma, so a
/// 0-byte file stays 0 bytes.
fn refuse_schemaless_file(conn: &Connection) -> Result<(), MoiraError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db)?;
    let tables: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0)).map_err(db)?;
    if version == 0 && tables == 0 {
        return Err(MoiraError::new(
            Code::Db,
            "the database is at schema version 0: the file holds no schema; only the operator recreates it, by deleting the file and running `moira db init`",
        ));
    }
    Ok(())
}

/// Pragmas every connection needs. WAL must actually be granted: SQLite
/// answers with the mode it kept when it cannot switch.
fn setup_connection(conn: &Connection, busy: Duration) -> Result<(), MoiraError> {
    conn.busy_timeout(busy).map_err(db)?;
    conn.pragma_update(None, "foreign_keys", true).map_err(db)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(db)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(MoiraError::new(
            Code::Db,
            format!("the database refused WAL mode (journal_mode is {}); is it on a network or unusual file system?", escape(&mode)),
        ));
    }
    conn.pragma_update(None, "synchronous", "NORMAL").map_err(db)
}

/// The version is re-read inside the write transaction so two processes
/// opening a fresh database at once apply each migration once.
fn migrate(conn: &mut Connection) -> Result<(), MoiraError> {
    let latest = MIGRATIONS.len() as i64;
    let known: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db)?;
    if known == latest {
        return Ok(());
    }
    let tx = begin_write(conn).map_err(db)?;
    let current: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(db)?;
    if current > latest {
        return Err(MoiraError::new(
            Code::Db,
            format!("the database is at schema version {current}, newer than the {latest} this moira understands; upgrade moira"),
        ));
    }
    let start = usize::try_from(current).map_err(|_| {
        MoiraError::new(Code::Db, format!("the database reports an invalid schema version {current}"))
    })?;
    for body in &MIGRATIONS[start..] {
        tx.execute_batch(body).map_err(db)?;
    }
    tx.pragma_update(None, "user_version", latest).map_err(db)?;
    tx.commit().map_err(db)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RIGHT_SECS: i64 = 86_400;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap()
    }

    fn big() -> Identity {
        Identity::new(0xC0C4_D9BF_C4D9_B7BC, [0xFF; 16])
    }

    fn fnv1a(s: &str) -> u64 {
        s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
    }

    /// Frozen fingerprints of the published migration bodies. Editing a body
    /// changes its hash; the fix is a new migration, never a new constant here.
    const FROZEN: &[u64] = &[0x718b_b685_a01e_d8e9, 0xea15_73e2_1395_367d, 0x44c0_f83a_8818_281d,
        0x0762_0039_1322_899e,
        0xc8be_0298_bc56_ae45,
        0x31e4_1e4d_27d7_b306,
        0xe2ab_63fe_a0d7_4124,
        0x5972_40b7_2f59_466b,
    ];

    #[test]
    fn published_migration_bodies_are_unchanged() {
        let got: Vec<u64> = MIGRATIONS.iter().map(|m| fnv1a(m)).collect();
        assert!(got.len() >= FROZEN.len(), "a published migration was removed");
        assert_eq!(&got[..FROZEN.len()], FROZEN, "a published migration body changed: actual {got:x?}");
    }

    #[test]
    fn fresh_database_is_at_the_latest_version_with_every_table() {
        let d = dir();
        let r = Registry::create(d.path()).unwrap();
        assert_eq!(r.user_version().unwrap(), MIGRATIONS.len() as i64);
        for t in ["rights", "revocations", "scopes", "sessions", "trash", "meta"] {
            let n: i64 = r
                .conn
                .query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", [t], |x| x.get(0))
                .unwrap();
            assert_eq!(n, 1, "{t}");
        }
    }

    #[test]
    fn reopening_keeps_the_version_and_the_data() {
        let d = dir();
        {
            let mut r = Registry::create(d.path()).unwrap();
            r.meta_set("k", "v").unwrap();
        }
        let r = Registry::create(d.path()).unwrap();
        assert_eq!(r.user_version().unwrap(), MIGRATIONS.len() as i64);
        assert_eq!(r.meta_get("k").unwrap().as_deref(), Some("v"));
    }

    #[test]
    fn an_existing_file_without_a_schema_is_refused_by_open_and_by_create_and_not_written() {
        let d = dir();
        std::fs::write(d.path().join(DB_FILE), b"").unwrap();
        for e in [Registry::open(d.path()).err().unwrap(), Registry::create(d.path()).err().unwrap()] {
            assert_eq!(e.code(), Code::Db);
            assert!(e.message().contains("`moira db init`"), "{}", e.message());
        }
        assert_eq!(std::fs::metadata(d.path().join(DB_FILE)).unwrap().len(), 0);
    }

    #[test]
    fn a_version_0_file_that_holds_a_table_is_still_migrated() {
        let d = dir();
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);").unwrap();
        }
        if let Err(e) = Registry::open(d.path()) {
            assert!(!e.message().contains("`moira db init`"), "{}", e.message());
        }
    }

    #[test]
    fn newer_schema_is_refused_with_the_db_code() {
        let d = dir();
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.pragma_update(None, "user_version", MIGRATIONS.len() as i64 + 1).unwrap();
        }
        let e = Registry::create(d.path()).err().unwrap();
        assert_eq!(e.code(), Code::Db, "{e}");
        assert!(e.message().contains("newer"), "{e}");
    }

    #[test]
    fn connection_uses_wal_normal_sync_foreign_keys_and_a_five_second_timeout() {
        let d = dir();
        let r = Registry::create(d.path()).unwrap();
        let mode: String = r.conn.query_row("PRAGMA journal_mode", [], |x| x.get(0)).unwrap();
        let sync: i64 = r.conn.query_row("PRAGMA synchronous", [], |x| x.get(0)).unwrap();
        let fk: i64 = r.conn.query_row("PRAGMA foreign_keys", [], |x| x.get(0)).unwrap();
        let busy: i64 = r.conn.query_row("PRAGMA busy_timeout", [], |x| x.get(0)).unwrap();
        assert_eq!((mode.as_str(), sync, fk, busy), ("wal", 1, 1, 5000));
    }

    #[test]
    fn identities_above_i64_max_come_back_unchanged_from_every_table() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let id = big();
        let right = Right {
            identity: id,
            path: r"C:\x".into(),
            scope: "session:s".into(),
            origin: Origin::Mktemp,
            created_at: 1,
            last_seen_at: 2,
            expires_at: 3,
            moved_in_floor: None,
        };
        r.put_right(&right).unwrap();
        assert_eq!(r.rights_of(&id).unwrap(), vec![right]);

        let rev = Revocation { identity: id, path: r"C:\x".into(), scope: "session:s".into(), reason: "moved".into(), created_at: 4 };
        r.put_revocation(&rev).unwrap();
        assert_eq!(r.revocations().unwrap(), vec![rev]);

        let scope = ScopeRow {
            scope: "repo:x".into(),
            main_root: Some((id, r"C:\repo".into())),
            common_dir: Some((Identity::new(u64::MAX, [1; 16]), r"C:\repo\.git".into())),
            last_seen_at: 5,
        };
        r.put_scope(&scope).unwrap();
        assert_eq!(r.scopes().unwrap(), vec![scope]);

        let trash = TrashRow {
            id: "ABCDEFGHIJKLMNOP".into(),
            trash_dir: id,
            object: Identity::new(i64::MAX as u64 + 1, [9; 16]),
            original_path: r"C:\x".into(),
            parent: id,
            scope: "session:s".into(),
            state: TrashState::Intent,
            created_at: 6,
            purge_after: 7,
            owner_pid: Some(42),
            owner_start: Some(99),
            entry_count: None,
        };
        r.insert_trash(&trash).unwrap();
        assert_eq!(r.trash_rows().unwrap(), vec![trash]);
        assert_eq!(r.trash_dirs().unwrap(), vec![id]);
    }

    #[test]
    fn put_right_replaces_the_row_for_the_same_identity_and_scope() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let mut right = Right {
            identity: big(),
            path: "a".into(),
            scope: "s".into(),
            origin: Origin::Mktemp,
            created_at: 1,
            last_seen_at: 1,
            expires_at: 10,
            moved_in_floor: None,
        };
        r.put_right(&right).unwrap();
        right.origin = Origin::Grant;
        right.expires_at = 99;
        r.put_right(&right).unwrap();
        assert_eq!(r.rights_of(&big()).unwrap(), vec![right]);
    }

    #[test]
    fn the_floor_of_a_right_round_trips_and_a_replacing_right_without_one_clears_it() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let mut right = Right {
            identity: big(),
            path: r"C:\a".into(),
            scope: "s".into(),
            origin: Origin::Hook,
            created_at: 1,
            last_seen_at: 1,
            expires_at: 11,
            moved_in_floor: Some(133_000_000_000_000_000),
        };
        assert!(r.put_right_if_absent(&right).unwrap());
        assert_eq!(r.rights().unwrap(), [right.clone()]);
        assert_eq!(r.rights_of(&big()).unwrap(), [right.clone()]);
        right.origin = Origin::Grant;
        right.moved_in_floor = None;
        r.put_right(&right).unwrap();
        assert_eq!(r.rights().unwrap(), [right]);
    }

    #[test]
    fn put_right_if_absent_inserts_once_and_leaves_an_existing_row_untouched() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = |origin, at: i64| Right {
            identity: big(),
            path: r"C:\a".into(),
            scope: "s".into(),
            origin,
            created_at: at,
            last_seen_at: at,
            expires_at: at + 10,
            moved_in_floor: None,
        };
        assert!(r.put_right_if_absent(&right(Origin::Hook, 1)).unwrap());
        assert!(!r.put_right_if_absent(&right(Origin::Grant, 2)).unwrap());
        assert_eq!(r.rights().unwrap(), [right(Origin::Hook, 1)]);
    }

    #[test]
    fn session_round_trips_and_a_missing_one_is_none() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let s = Session { session_id: "abc".into(), scope: "repo:1".into(), resolved_at: 5 };
        r.put_session(&s).unwrap();
        assert_eq!(r.session("abc").unwrap(), Some(s));
        assert_eq!(r.session("nope").unwrap(), None);
    }

    #[test]
    fn identity_column_rejects_a_blob_that_is_not_24_bytes() {
        let d = dir();
        let r = Registry::create(d.path()).unwrap();
        let bad = r.conn.execute(
            "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at) VALUES (x'00', 'p', 's', 'grant', 1, 1, 1)",
            [],
        );
        assert!(bad.is_err());
    }

    #[test]
    fn trash_state_change_needs_exactly_one_matching_row() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let t = TrashRow {
            id: "T1".into(),
            trash_dir: big(),
            object: big(),
            original_path: "p".into(),
            parent: big(),
            scope: "s".into(),
            state: TrashState::Intent,
            created_at: 1,
            purge_after: 2,
            owner_pid: None,
            owner_start: None,
            entry_count: None,
        };
        r.insert_trash(&t).unwrap();
        r.set_trash_state("T1", TrashState::Intent, TrashState::Moved).unwrap();
        assert_eq!(r.trash_rows().unwrap()[0].state, TrashState::Moved);
        let e = r.set_trash_state("T1", TrashState::Intent, TrashState::Purging).unwrap_err();
        assert_eq!(e.code(), Code::Db);
        let e = r.set_trash_state("missing", TrashState::Intent, TrashState::Moved).unwrap_err();
        assert_eq!(e.code(), Code::Db);
    }

    #[test]
    fn clock_is_written_only_past_sixty_seconds_and_never_from_check() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        assert!(r.advance_clock(1000).unwrap());
        assert_eq!(r.max_now().unwrap(), 1000);
        assert!(!r.advance_clock(1060).unwrap());
        assert_eq!(r.max_now().unwrap(), 1000);
        assert!(r.advance_clock(1061).unwrap());
        assert_eq!(r.max_now().unwrap(), 1061);
        assert!(!r.advance_clock(500).unwrap());
        r.check_clock(1).unwrap_err();
        assert_eq!(r.max_now().unwrap(), 1061);
    }

    #[test]
    fn clock_behind_the_maximum_by_more_than_300_seconds_is_refused() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.advance_clock(10_000).unwrap();
        r.check_clock(9_700).unwrap();
        r.check_clock(10_500).unwrap();
        let e = r.check_clock(9_699).unwrap_err();
        assert_eq!(e.code(), Code::Clock, "{e}");
    }

    #[test]
    fn clock_reset_brings_the_maximum_back_to_now() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.advance_clock(10_000).unwrap();
        r.check_clock(100).unwrap_err();
        r.reset_clock(100, RIGHT_SECS).unwrap();
        assert_eq!(r.max_now().unwrap(), 100);
        r.check_clock(100).unwrap();
    }

    #[test]
    fn config_seen_is_recorded_once_per_fingerprint() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        assert_eq!(r.config_seen().unwrap(), None);
        r.record_config_seen("aa", 10).unwrap();
        r.record_config_seen("aa", 99).unwrap();
        assert_eq!(r.meta_get("config_seen_at").unwrap().as_deref(), Some("10"));
        r.record_config_seen("bb", 20).unwrap();
        assert_eq!(r.config_seen().unwrap().as_deref(), Some("bb"));
    }

    #[test]
    fn database_locked_beyond_the_timeout_is_refused_and_nothing_is_written() {
        let d = dir();
        let holder = Registry::create(d.path()).unwrap();
        let mut waiter = Registry::open_with(d.path(), Duration::from_millis(150), false).unwrap();

        holder.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let e = waiter.meta_set("k", "v").unwrap_err();
        assert_eq!(e.code(), Code::Db, "{e}");
        holder.conn.execute_batch("ROLLBACK").unwrap();

        assert_eq!(holder.meta_get("k").unwrap(), None);
        waiter.meta_set("k", "v").unwrap();
        assert_eq!(holder.meta_get("k").unwrap().as_deref(), Some("v"));
    }

    #[test]
    fn a_read_only_registry_cannot_write() {
        let d = dir();
        drop(Registry::create(d.path()).unwrap());
        let mut ro = Registry::open_read_only(d.path()).unwrap();
        assert!(ro.meta_set("k", "v").is_err());
        assert!(ro
            .put_right(&Right {
                identity: big(),
                path: "p".into(),
                scope: "s".into(),
                origin: Origin::Grant,
                created_at: 1,
                last_seen_at: 1,
                expires_at: 2,
                moved_in_floor: None,
            })
            .is_err());
        assert_eq!(ro.meta_get("k").unwrap(), None);
    }

    #[test]
    fn a_read_only_open_refuses_a_schema_that_is_not_the_current_one_without_migrating() {
        let d = dir();
        drop(Registry::create(d.path()).unwrap());
        let conn = Connection::open(d.path().join(DB_FILE)).unwrap();
        conn.pragma_update(None, "user_version", 0).unwrap();
        drop(conn);
        let err = Registry::open_read_only(d.path()).err().expect("must refuse");
        assert!(err.message().contains("schema version 0"), "{}", err.message());
        let conn = Connection::open(d.path().join(DB_FILE)).unwrap();
        let v: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(v, 0);
    }

    #[test]
    fn only_an_older_schema_is_marked_older_and_its_message_names_the_remedy() {
        let d = dir();
        drop(Registry::create(d.path()).unwrap());
        let latest = Registry::latest_schema();
        let refused_at = |version: i64| {
            let conn = Connection::open(d.path().join(DB_FILE)).unwrap();
            conn.pragma_update(None, "user_version", version).unwrap();
            drop(conn);
            Registry::open_read_only(d.path()).err().expect("must refuse")
        };
        let older = refused_at(latest - 1);
        assert!(older.is_older_schema());
        assert!(older.message().contains("`moira db migrate`"), "{}", older.message());
        for version in [latest + 1, 0, -1] {
            let err = refused_at(version);
            assert!(!err.is_older_schema(), "{version}");
            assert!(!err.message().contains("db migrate"), "{}", err.message());
        }
    }

    #[test]
    fn a_read_only_open_of_a_missing_database_is_the_db_error() {
        let d = dir();
        assert_eq!(Registry::open_read_only(d.path()).err().unwrap().code(), Code::Db);
    }

    #[test]
    fn open_refuses_a_missing_database_and_create_makes_one() {
        let d = dir();
        let e = Registry::open(d.path()).err().unwrap();
        assert_eq!(e.code(), Code::Db, "{e}");
        assert!(e.message().contains("disappeared"), "{e}");
        assert!(!d.path().join(DB_FILE).exists());

        drop(Registry::create(&d.path().join("sub")).unwrap());
        Registry::open(&d.path().join("sub")).unwrap();
    }

    #[test]
    fn unreadable_clock_maximum_is_a_db_error_never_zero() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.meta_set("max_now", "not a number").unwrap();
        assert_eq!(r.max_now().unwrap_err().code(), Code::Db);
        assert_eq!(r.check_clock(5).unwrap_err().code(), Code::Db);
        assert_eq!(r.advance_clock(i64::MAX / 2).unwrap_err().code(), Code::Db);
    }

    #[test]
    fn negative_schema_version_is_a_db_error_not_a_panic() {
        let d = dir();
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.pragma_update(None, "user_version", -1).unwrap();
        }
        let e = Registry::create(d.path()).err().unwrap();
        assert_eq!(e.code(), Code::Db, "{e}");
    }

    #[test]
    fn connection_setup_fails_when_wal_is_not_granted() {
        let mem = Connection::open_in_memory().unwrap();
        let e = setup_connection(&mem, Duration::from_millis(10)).unwrap_err();
        assert_eq!(e.code(), Code::Db, "{e}");
        assert!(e.message().contains("WAL"), "{e}");
    }

    #[test]
    fn write_transactions_start_immediate() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let state = r
            .write(|tx| tx.transaction_state(None::<&str>))
            .unwrap();
        assert_eq!(state, rusqlite::TransactionState::Write);
        let mut c = Connection::open(d.path().join(DB_FILE)).unwrap();
        assert_eq!(
            begin_write(&mut c).unwrap().transaction_state(None::<&str>).unwrap(),
            rusqlite::TransactionState::Write
        );
    }

    #[test]
    fn no_api_call_leaves_a_transaction_open() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.meta_set("a", "1").unwrap();
        r.advance_clock(1000).unwrap();
        r.record_config_seen("f", 1).unwrap();
        assert!(r.conn.is_autocommit());
        let _ = r.set_trash_state("x", TrashState::Intent, TrashState::Moved);
        assert!(r.conn.is_autocommit());
        let _ = r.start_deleting(&[del("x", vec![])]);
        let _ = r.delete_trash("x");
        assert!(r.conn.is_autocommit());
    }

    fn del(id: &str, tree: Vec<Identity>) -> Deleting<'_> {
        Deleting {
            id,
            tree,
            ancestors: &[],
            path: r"C:\target",
        }
    }

    fn revocation(identity: Identity, path: &str) -> Revocation {
        Revocation {
            identity,
            path: path.into(),
            scope: "session:other".into(),
            reason: "t".into(),
            created_at: 1,
        }
    }

    #[test]
    fn a_revocation_on_the_tree_an_ancestor_or_a_path_cancels_the_switch_and_keeps_the_rights() {
        let anc = Identity::new(1, [5; 16]);
        let cases = [
            (revocation(big(), r"C:\elsewhere"), "tree"),
            (revocation(anc, r"C:\elsewhere"), "ancestor"),
            (revocation(Identity::new(1, [6; 16]), r"C:\target\inside"), "path below"),
            (revocation(Identity::new(1, [7; 16]), "C:"), "path above"),
        ];
        for (rev, what) in cases {
            let d = dir();
            let mut r = Registry::create(d.path()).unwrap();
            r.put_right(&Right {
                identity: big(),
                path: r"C:\target".into(),
                scope: "session:s".into(),
                origin: Origin::Grant,
                created_at: 1,
                last_seen_at: 1,
                expires_at: 9,
                moved_in_floor: None,
            })
            .unwrap();
            r.insert_trash(&trash_row("T1", TrashState::Staged)).unwrap();
            r.put_revocation(&rev).unwrap();
            let item = Deleting {
                id: "T1",
                tree: vec![big()],
                ancestors: &[anc],
                path: r"C:\target",
            };
            assert_eq!(r.start_deleting(&[item]).unwrap_err().code(), Code::Revoked, "{what}");
            assert_eq!(r.trash_rows().unwrap()[0].state, TrashState::Staged, "{what}");
            assert!(r.trash_entries("T1").unwrap().is_empty(), "{what}");
            assert_eq!(r.rights().unwrap().len(), 1, "{what}");
        }
    }

    fn trash_row(id: &str, state: TrashState) -> TrashRow {
        TrashRow {
            id: id.into(),
            trash_dir: big(),
            object: big(),
            original_path: r"C:\x".into(),
            parent: big(),
            scope: "session:s".into(),
            state,
            created_at: 1,
            purge_after: 2,
            owner_pid: Some(7),
            owner_start: Some(8),
            entry_count: Some(9),
        }
    }

    #[test]
    fn a_database_at_the_first_schema_upgrades_with_its_trash_rows_intact() {
        let d = dir();
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.pragma_update(None, "journal_mode", "wal").unwrap();
            c.execute_batch(MIGRATIONS[0]).unwrap();
            c.pragma_update(None, "user_version", 1).unwrap();
            c.execute(
                "INSERT INTO trash (id, trash_dir_identity, object_identity, original_path, parent_identity, scope,
                                    state, created_at, purge_after, owner_pid, owner_start, entry_count)
                 VALUES ('T1', ?1, ?1, 'C:\\x', ?1, 'session:s', 'staged', 1, 2, 7, 8, 9)",
                params![big().to_bytes().as_slice()],
            )
            .unwrap();
        }
        let r = Registry::open(d.path()).unwrap();
        assert_eq!(r.user_version().unwrap(), MIGRATIONS.len() as i64);
        assert_eq!(r.trash_rows().unwrap(), vec![trash_row("T1", TrashState::Staged)]);
    }

    #[test]
    fn a_database_at_version_three_with_a_row_in_every_a4_state_upgrades_with_the_rows_intact() {
        let d = dir();
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.pragma_update(None, "journal_mode", "wal").unwrap();
            for body in &MIGRATIONS[..3] {
                c.execute_batch(body).unwrap();
            }
            c.pragma_update(None, "user_version", 3).unwrap();
            for (id, state) in [("T1", "staged"), ("T2", "deleting")] {
                c.execute(
                    "INSERT INTO trash (id, trash_dir_identity, object_identity, original_path, parent_identity, scope,
                                        state, created_at, purge_after, owner_pid, owner_start, entry_count)
                     VALUES (?1, ?2, ?2, 'C:\\x', ?2, 'session:s', ?3, 1, 2, 7, 8, 9)",
                    params![id, big().to_bytes().as_slice(), state],
                )
                .unwrap();
            }
            c.execute("INSERT INTO trash_entries (trash_id, identity) VALUES ('T2', ?1)", params![big().to_bytes().as_slice()])
                .unwrap();
        }
        let mut r = Registry::open(d.path()).unwrap();
        assert_eq!(r.user_version().unwrap(), MIGRATIONS.len() as i64);
        let rows = r.trash_rows().unwrap();
        assert_eq!(rows, vec![trash_row("T1", TrashState::Staged), trash_row("T2", TrashState::Deleting)]);
        assert_eq!(r.trash_entries("T2").unwrap(), vec![big()]);
        assert!(r.trash_notes().unwrap().is_empty());
        r.mark_stuck(&rows[0], "why").unwrap();
        assert_eq!(r.trash_notes().unwrap().get("T1").map(String::as_str), Some("why"));
    }

    #[test]
    fn a_database_at_version_four_keeps_its_rights_and_then_accepts_only_the_known_origins() {
        let d = dir();
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.pragma_update(None, "journal_mode", "wal").unwrap();
            for body in &MIGRATIONS[..4] {
                c.execute_batch(body).unwrap();
            }
            c.pragma_update(None, "user_version", 4).unwrap();
            for (n, origin) in [(1, "mktemp"), (2, "grant")] {
                c.execute(
                    "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at)
                     VALUES (?1, ?2, 'session:s', ?3, 10, 20, 30)",
                    params![Identity::new(n, [7; 16]).to_bytes().as_slice(), format!(r"C:\x{n}"), origin],
                )
                .unwrap();
            }
        }
        let r = Registry::open(d.path()).unwrap();
        assert_eq!(r.user_version().unwrap(), MIGRATIONS.len() as i64);
        let rows: Vec<(String, String, i64, i64, i64)> = r
            .conn
            .prepare("SELECT path, origin, created_at, last_seen_at, expires_at FROM rights ORDER BY id")
            .unwrap()
            .query_map([], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![(r"C:\x1".into(), "mktemp".into(), 10, 20, 30), (r"C:\x2".into(), "grant".into(), 10, 20, 30)]
        );
        let insert = |origin: &str, n: u64| {
            r.conn.execute(
                "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at)
                 VALUES (?1, 'p', 's', ?2, 1, 1, 1)",
                params![Identity::new(n, [9; 16]).to_bytes().as_slice(), origin],
            )
        };
        assert!(insert("hook", 100).is_ok());
        assert!(insert("other", 101).is_err());
    }

    #[test]
    fn one_commit_switches_deleting_and_moving_rows_together_or_none() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.insert_trash(&trash_row("T1", TrashState::Staged)).unwrap();
        r.insert_trash(&trash_row("T2", TrashState::Intent)).unwrap();
        r.insert_trash(&trash_row("T3", TrashState::Intent)).unwrap();
        r.commit_removals(&[del("T1", vec![big()])], &[del("T2", vec![big()])]).unwrap();
        let rows = r.trash_rows().unwrap();
        assert_eq!((rows[0].state, rows[1].state, rows[2].state), (TrashState::Deleting, TrashState::Moved, TrashState::Intent));
        assert_eq!((rows[1].owner_pid, rows[1].owner_start), (None, None));
        assert_eq!((rows[0].owner_pid, rows[0].owner_start), (Some(7), Some(8)));

        let d2 = dir();
        let mut r2 = Registry::create(d2.path()).unwrap();
        r2.insert_trash(&trash_row("T1", TrashState::Staged)).unwrap();
        r2.insert_trash(&trash_row("T2", TrashState::Staged)).unwrap();
        let e = r2.commit_removals(&[del("T1", vec![big()])], &[del("T2", vec![big()])]).unwrap_err();
        assert_eq!(e.code(), Code::Partial);
        assert!(r2.trash_rows().unwrap().iter().all(|t| t.state == TrashState::Staged));
        assert!(r2.trash_entries("T1").unwrap().is_empty());
    }

    #[test]
    fn a_registered_trash_is_protected_with_no_row_and_a_registration_is_replaced_only_from_the_expected_one() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let (one, two) = (Identity::new(0xC0C4_D9BF_C4D9_B7BC, [1; 16]), Identity::new(0xC0C4_D9BF_C4D9_B7BC, [2; 16]));
        assert!(r.trash_dirs().unwrap().is_empty());
        r.register_trash(&one, None).unwrap();
        assert_eq!(r.meta_get("trash_dir:c0c4d9bfc4d9b7bc").unwrap().unwrap().len(), 48);
        assert_eq!(r.registered_trashes().unwrap(), vec![(0xC0C4_D9BF_C4D9_B7BC, one)]);
        assert_eq!(r.trash_dirs().unwrap(), vec![one]);
        assert_eq!(r.register_trash(&two, None).unwrap_err().code(), Code::Db);
        assert_eq!(r.register_trash(&two, Some(&two)).unwrap_err().code(), Code::Db);
        r.register_trash(&two, Some(&one)).unwrap();
        assert_eq!(r.registered_trashes().unwrap(), vec![(0xC0C4_D9BF_C4D9_B7BC, two)]);
        r.insert_trash(&trash_row("T1", TrashState::Moved)).unwrap();
        assert_eq!(r.trash_dirs().unwrap().len(), 2);
    }

    #[test]
    fn a_stuck_note_needs_the_state_it_was_read_in_and_a_claim_needs_the_owner_and_note_it_was_read_with() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let row = trash_row("T1", TrashState::Intent);
        r.insert_trash(&row).unwrap();
        assert_eq!(r.mark_stuck(&trash_row("T1", TrashState::Staged), "x").unwrap_err().code(), Code::Db);
        r.mark_stuck(&row, "reason").unwrap();
        assert_eq!(r.mark_stuck(&row, "again").unwrap_err().code(), Code::Db, "a stuck row keeps its first reason");
        assert_eq!(r.claim_for_restore(&row, None, 1, 2).unwrap_err().code(), Code::Db, "the note differs");
        r.claim_for_restore(&row, Some("reason"), 1, 2).unwrap();
        let claimed = r.trash_rows().unwrap().remove(0);
        assert_eq!((claimed.state, claimed.owner_pid, claimed.owner_start), (TrashState::Staged, Some(1), Some(2)));
        assert!(r.trash_notes().unwrap().is_empty());
        assert_eq!(r.claim_for_restore(&row, Some("reason"), 3, 4).unwrap_err().code(), Code::Db, "claimed once only");
        r.release_claim(&row, Some("reason"), 1, 2).unwrap();
        assert_eq!(r.trash_rows().unwrap(), vec![row]);
        assert!(r.trash_notes().unwrap().contains_key("T1"));
    }

    #[test]
    fn start_deleting_changes_the_state_and_drops_the_rights_together() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = Right {
            identity: big(),
            path: r"C:\x".into(),
            scope: "session:s".into(),
            origin: Origin::Mktemp,
            created_at: 1,
            last_seen_at: 1,
            expires_at: 9,
            moved_in_floor: None,
        };
        r.put_right(&right).unwrap();
        r.insert_trash(&trash_row("T1", TrashState::Staged)).unwrap();
        r.start_deleting(&[del("T1", vec![big(), Identity::new(1, [2; 16])])]).unwrap();
        assert_eq!(r.trash_rows().unwrap()[0].state, TrashState::Deleting);
        assert_eq!(r.trash_entries("T1").unwrap().len(), 2);
        assert!(r.rights().unwrap().is_empty());
    }

    #[test]
    fn start_deleting_on_a_row_that_is_not_staged_drops_no_right() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = Right {
            identity: big(),
            path: r"C:\x".into(),
            scope: "session:s".into(),
            origin: Origin::Mktemp,
            created_at: 1,
            last_seen_at: 1,
            expires_at: 9,
            moved_in_floor: None,
        };
        r.put_right(&right).unwrap();
        r.insert_trash(&trash_row("T1", TrashState::Moved)).unwrap();
        assert_eq!(r.start_deleting(&[del("T1", vec![big()])]).unwrap_err().code(), Code::Partial);
        assert_eq!(r.rights().unwrap().len(), 1);
        assert!(r.trash_entries("T1").unwrap().is_empty());
    }

    #[test]
    fn one_row_that_is_not_staged_cancels_the_whole_switch() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.insert_trash(&trash_row("T1", TrashState::Staged)).unwrap();
        r.insert_trash(&trash_row("T2", TrashState::Moved)).unwrap();
        let e = r.start_deleting(&[del("T1", vec![big()]), del("T2", vec![big()])]).unwrap_err();
        assert_eq!(e.code(), Code::Partial);
        assert!(r.trash_rows().unwrap().iter().all(|t| t.state != TrashState::Deleting));
        assert!(r.trash_entries("T1").unwrap().is_empty());
    }

    #[test]
    fn a_trash_row_is_deleted_by_id() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.insert_trash(&trash_row("T1", TrashState::Staged)).unwrap();
        r.start_deleting(&[del("T1", vec![big()])]).unwrap();
        r.delete_trash("T1").unwrap();
        assert!(r.trash_rows().unwrap().is_empty());
        assert!(r.trash_entries("T1").unwrap().is_empty());
    }

    #[test]
    fn deleting_a_row_that_does_not_exist_is_partial() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        assert_eq!(r.delete_trash("nope").unwrap_err().code(), Code::Partial);
    }

    fn held(n: u8, scope: &str, expires_at: i64) -> Right {
        Right {
            identity: Identity::new(1, [n; 16]),
            path: format!(r"C:\r{n}"),
            scope: scope.into(),
            origin: Origin::Grant,
            created_at: 10,
            last_seen_at: 10,
            expires_at,
            moved_in_floor: None,
        }
    }

    fn renew(r: &mut Registry, ids: &[u8], now: i64) {
        let identities: Vec<Identity> = ids.iter().map(|n| Identity::new(1, [*n; 16])).collect();
        renew_with(r, &identities, now, true);
    }

    fn renew_with(r: &mut Registry, identities: &[Identity], now: i64, renew_grant: bool) {
        let renewal = Renewal { scope: "s", identities, path: r"C:\r1\x", now, duration: RIGHT_SECS, renew_grant };
        r.put_and_renew(None, Some(&renewal), None).unwrap();
    }

    fn expiry(r: &Registry, n: u8, scope: &str) -> (i64, i64, i64) {
        let row = r.rights_of(&Identity::new(1, [n; 16])).unwrap().into_iter().find(|x| x.scope == scope).unwrap();
        (row.created_at, row.last_seen_at, row.expires_at)
    }

    #[test]
    fn a_renewal_extends_valid_rights_of_the_scope_on_the_chain_and_nothing_else() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        for right in [held(1, "s", 500), held(2, "s", 500), held(3, "s", 500), held(1, "other", 500)] {
            r.put_right(&right).unwrap();
        }
        renew(&mut r, &[1, 2], 100);
        assert_eq!(expiry(&r, 1, "s"), (10, 100, 100 + RIGHT_SECS));
        assert_eq!(expiry(&r, 2, "s"), (10, 100, 100 + RIGHT_SECS));
        assert_eq!(expiry(&r, 3, "s"), (10, 10, 500), "off the chain");
        assert_eq!(expiry(&r, 1, "other"), (10, 10, 500), "another scope");
        assert_eq!(r.rights().unwrap().len(), 4, "a renewal inserts nothing");
    }

    #[test]
    fn a_renewal_never_shortens_and_never_reaches_a_right_at_or_past_its_expiry() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        for right in [held(1, "s", 100 + RIGHT_SECS + 5), held(2, "s", 100), held(3, "s", 99)] {
            r.put_right(&right).unwrap();
        }
        renew(&mut r, &[1, 2, 3], 100);
        assert_eq!(expiry(&r, 1, "s"), (10, 100, 100 + RIGHT_SECS + 5));
        assert_eq!(expiry(&r, 2, "s"), (10, 10, 100), "expiry instant: the bound is excluded");
        assert_eq!(expiry(&r, 3, "s"), (10, 10, 99));
    }

    #[test]
    fn a_renewal_leaves_a_grant_alone_unless_it_is_told_to_renew_grants() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        for right in [held(1, "s", 500), Right { origin: Origin::Hook, ..held(2, "s", 500) }] {
            r.put_right(&right).unwrap();
        }
        let ids = [Identity::new(1, [1; 16]), Identity::new(1, [2; 16])];
        renew_with(&mut r, &ids, 100, false);
        assert_eq!(expiry(&r, 1, "s"), (10, 10, 500), "grant");
        assert_eq!(expiry(&r, 2, "s"), (10, 100, 100 + RIGHT_SECS), "hook");
        renew_with(&mut r, &ids, 100, true);
        assert_eq!(expiry(&r, 1, "s"), (10, 100, 100 + RIGHT_SECS));
    }

    #[test]
    fn a_revocation_of_any_scope_on_the_chain_or_above_the_path_stops_the_renewal() {
        for rev in [revocation(Identity::new(1, [2; 16]), r"C:\elsewhere"), revocation(Identity::new(1, [9; 16]), r"C:\r1")] {
            let d = dir();
            let mut r = Registry::create(d.path()).unwrap();
            r.put_right(&held(1, "s", 500)).unwrap();
            r.put_revocation(&rev).unwrap();
            renew(&mut r, &[1, 2], 100);
            assert_eq!(expiry(&r, 1, "s"), (10, 10, 500), "{rev:?}");
        }
    }

    #[test]
    fn a_grant_and_a_renewal_of_one_post_land_in_one_commit() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.put_right(&held(1, "s", 500)).unwrap();
        let ids = [Identity::new(1, [1; 16]), Identity::new(1, [4; 16])];
        let new = held(4, "s", 100 + RIGHT_SECS);
        let renewal = Renewal { scope: "s", identities: &ids, path: r"C:\r1\r4", now: 100, duration: RIGHT_SECS, renew_grant: true };
        r.put_and_renew(Some((&new, &ids[1..])), Some(&renewal), None).unwrap();
        assert_eq!(expiry(&r, 1, "s").2, 100 + RIGHT_SECS);
        assert_eq!(expiry(&r, 4, "s"), (10, 10, 100 + RIGHT_SECS));
    }

    #[test]
    fn a_renewal_behind_the_recorded_clock_extends_nothing_and_never_moves_last_seen_back() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.put_right(&held(1, "s", 500)).unwrap();
        r.put_right(&Right { last_seen_at: 90, ..held(2, "s", 500) }).unwrap();
        r.reset_clock(200, RIGHT_SECS).unwrap();
        renew(&mut r, &[1, 2], 150);
        assert_eq!(expiry(&r, 1, "s"), (10, 10, 500));
        r.reset_clock(100, RIGHT_SECS).unwrap();
        renew(&mut r, &[1, 2], 100);
        assert_eq!(expiry(&r, 1, "s"), (10, 100, 100 + RIGHT_SECS), "at the recorded maximum");
        r.put_right(&Right { last_seen_at: 400, ..held(3, "s", 500) }).unwrap();
        renew(&mut r, &[3], 100);
        assert_eq!(expiry(&r, 3, "s"), (10, 400, 100 + RIGHT_SECS));
    }

    #[test]
    fn a_revocation_written_before_the_commit_stops_the_insertion_of_the_right() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let ids = [Identity::new(1, [4; 16]), Identity::new(1, [1; 16])];
        let new = held(4, "s", 100 + RIGHT_SECS);
        r.put_revocation(&revocation(ids[1], r"C:\elsewhere")).unwrap();
        r.put_and_renew(Some((&new, &ids)), None, None).unwrap();
        assert!(r.rights().unwrap().is_empty(), "revoked ancestor");
        let d2 = dir();
        let mut r = Registry::create(d2.path()).unwrap();
        r.put_revocation(&revocation(Identity::new(1, [9; 16]), r"C:\r4")).unwrap();
        r.put_and_renew(Some((&new, &ids)), None, None).unwrap();
        assert!(r.rights().unwrap().is_empty(), "revoked path above");
        let d3 = dir();
        let mut r = Registry::create(d3.path()).unwrap();
        r.put_and_renew(Some((&new, &ids)), None, None).unwrap();
        assert_eq!(r.rights().unwrap().len(), 1, "control");
    }

    #[test]
    fn a_clock_reset_brings_back_every_expiry_dated_beyond_a_day_from_the_new_now() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        for right in [held(1, "s", 1_000 + 10 * RIGHT_SECS), held(2, "s", 1_000 + RIGHT_SECS), held(3, "s", 700)] {
            r.put_right(&right).unwrap();
        }
        r.reset_clock(1_000, RIGHT_SECS).unwrap();
        assert_eq!(expiry(&r, 1, "s").2, 1_000 + RIGHT_SECS);
        assert_eq!(expiry(&r, 2, "s").2, 1_000 + RIGHT_SECS);
        assert_eq!(expiry(&r, 3, "s").2, 700);
        assert_eq!(r.max_now().unwrap(), 1_000);
    }

    fn written<'a>(session: Option<&'a str>, file: &'a str, now: i64) -> Journal<'a> {
        Journal { session, origin: Origin::Hook, file, now }
    }

    fn journal_rows(r: &Registry) -> Vec<JournalRow> {
        r.journal_view(0).unwrap().rows
    }

    #[test]
    fn a_database_at_the_previous_version_upgrades_in_place_with_its_rights_and_an_empty_journal() {
        let d = dir();
        let previous = MIGRATIONS.len() - 1;
        {
            let c = Connection::open(d.path().join(DB_FILE)).unwrap();
            c.pragma_update(None, "journal_mode", "wal").unwrap();
            for body in &MIGRATIONS[..previous] {
                c.execute_batch(body).unwrap();
            }
            c.pragma_update(None, "user_version", previous as i64).unwrap();
            c.execute(
                "INSERT INTO rights (identity, path, scope, origin, created_at, last_seen_at, expires_at)
                 VALUES (?1, 'C:\\x', 'session:s', 'grant', 10, 20, 30)",
                params![Identity::new(1, [7; 16]).to_bytes().as_slice()],
            )
            .unwrap();
        }
        assert!(Registry::open_read_only(d.path()).is_err(), "a read-only open never migrates");
        let r = Registry::open(d.path()).unwrap();
        assert_eq!(r.user_version().unwrap(), MIGRATIONS.len() as i64);
        let view = r.journal_view(0).unwrap();
        assert!(view.rows.is_empty());
        assert_eq!(view.rights.len(), 1);
        assert_eq!(view.rights[0].path, r"C:\x");
        assert_eq!(view.unjournaled, view.rights);
    }

    #[test]
    fn the_view_is_newest_first_capped_flagged_and_leaves_out_rows_past_the_retention() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = held(1, "s", 500);
        let day = RIGHT_SECS;
        r.put_right(&right).unwrap();
        let total = JOURNAL_VIEW_ROWS + 2;
        r.conn
            .execute(
                "INSERT INTO rights_journal (session_id, identity, scope, folder, file, origin, first_at, last_at, count)
                 WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
                 SELECT 'a', ?1, 's', 'C:\\r1', 'f' || i, 'hook', ?3 + i, ?3 + i, 1 FROM n",
                params![right.identity.to_bytes().as_slice(), total as i64 - 1, 40 * day],
            )
            .unwrap();
        let view = r.journal_view(40 * day + 10_000).unwrap();
        assert!(view.truncated);
        assert_eq!(view.rows.len(), JOURNAL_VIEW_ROWS);
        assert_eq!(view.rows[0].file, format!("f{}", total - 1), "newest first");
        assert!(view.unjournaled.is_empty());

        let aged = r.journal_view(71 * day).unwrap();
        assert!(aged.rows.is_empty(), "rows older than the retention are not shown even though stored");
        assert!(!aged.truncated);
        assert!(aged.unjournaled.is_empty(), "a right with stored rows is not unknown");
    }

    #[test]
    fn a_journal_path_longer_than_any_windows_path_fails_the_transaction() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = held(1, "s", 500);
        let long = "x".repeat(32_768);
        let fits = "x".repeat(32_767);
        assert!(r.put_right_journaled(&right, Some(&written(Some("a"), &long, 100))).is_err());
        assert!(r.rights().unwrap().is_empty(), "no right without its journal row");
        let long_folder = Right { path: long.clone(), ..right.clone() };
        assert!(r.put_right_journaled(&long_folder, Some(&written(Some("a"), "f", 100))).is_err());
        assert!(r.put_right_journaled(&right, Some(&written(Some("a"), &fits, 100))).is_ok());
        let wide = "\u{1F600}".repeat(16_384);
        assert!(r.put_right_journaled(&right, Some(&written(Some("a"), &wide, 100))).is_err(), "counted in UTF-16 units");
    }

    #[test]
    fn the_same_file_written_again_by_the_same_session_counts_instead_of_inserting() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = held(1, "s", 500);
        r.put_right_journaled(&right, Some(&written(Some("a"), "f.txt", 100))).unwrap();
        r.put_right_journaled(&right, Some(&written(Some("a"), "f.txt", 160))).unwrap();
        r.put_right_journaled(&right, Some(&written(Some("b"), "f.txt", 170))).unwrap();
        r.put_right_journaled(&right, Some(&written(Some("a"), "g.txt", 180))).unwrap();
        let got: Vec<_> = journal_rows(&r)
            .into_iter()
            .map(|j| (j.session, j.file, j.first_at, j.last_at, j.count))
            .collect();
        assert_eq!(
            got,
            [
                (Some("a".into()), "g.txt".into(), 180, 180, 1),
                (Some("b".into()), "f.txt".into(), 170, 170, 1),
                (Some("a".into()), "f.txt".into(), 100, 160, 2),
            ]
        );
    }

    #[test]
    fn a_journal_write_drops_the_rows_untouched_for_thirty_days_and_keeps_the_younger_ones() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let right = held(1, "s", 500);
        let day = RIGHT_SECS;
        r.put_right_journaled(&right, Some(&written(Some("a"), "old.txt", 0))).unwrap();
        r.put_right_journaled(&right, Some(&written(Some("a"), "edge.txt", day))).unwrap();
        r.put_right_journaled(&right, Some(&written(Some("a"), "young.txt", 2 * day))).unwrap();
        assert_eq!(journal_rows(&r).len(), 3, "nothing is old enough yet");
        r.put_right_journaled(&right, Some(&written(Some("a"), "new.txt", 31 * day))).unwrap();
        let files: Vec<String> = journal_rows(&r).into_iter().map(|j| j.file).collect();
        assert_eq!(files, ["new.txt", "young.txt", "edge.txt"], "a row exactly 30 days old stays, an older one goes");
    }

    #[test]
    fn a_renewal_journals_exactly_the_rights_it_extended() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let hooked = Right { origin: Origin::Hook, ..held(1, "s", 500) };
        for right in [hooked, held(2, "s", 500), held(3, "s", 100), held(4, "other", 500)] {
            r.put_right(&right).unwrap();
        }
        let ids: Vec<Identity> = (1..=4).map(|n| Identity::new(1, [n; 16])).collect();
        let renewal = Renewal { scope: "s", identities: &ids, path: r"C:\r1\x", now: 100, duration: RIGHT_SECS, renew_grant: false };
        r.put_and_renew(None, Some(&renewal), Some(&written(Some("a"), "f.txt", 100))).unwrap();
        let got: Vec<_> = journal_rows(&r).into_iter().map(|j| (j.identity, j.scope, j.folder)).collect();
        assert_eq!(got, [(ids[0], "s".to_string(), r"C:\r1".to_string())], "a grant with renew_grant = false, an expired right and another scope leave no row");
    }

    #[test]
    fn a_journal_row_that_cannot_be_written_fails_the_whole_transaction() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.conn
            .execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON rights_journal BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .unwrap();
        let ids = [Identity::new(1, [1; 16])];
        let new = held(1, "s", 500);
        let j = written(Some("a"), "f.txt", 100);
        assert!(r.put_and_renew(Some((&new, &ids)), None, Some(&j)).is_err());
        assert!(r.put_right_journaled(&new, Some(&j)).is_err());
        assert!(r.rights().unwrap().is_empty(), "no right without its journal row");
    }

    fn refused<'a>(operand: &'a str, code: &'a str) -> RefusedTarget<'a> {
        RefusedTarget { operand, path: "", code }
    }

    #[test]
    fn a_refusal_write_keeps_one_row_per_target_newest_first_with_its_declared_session() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.record_refusals(Some("s"), "session:s", 100, &[refused("a", "MOIRA-E-EXPIRED"), refused("b", "MOIRA-E-PROTECTED")]);
        r.record_refusals(None, "repo:x", 200, &[refused("c", "MOIRA-E-NOT-GRANTED")]);
        let view = r.refusals_view(300).unwrap();
        let got: Vec<_> = view.rows.iter().map(|x| (x.operand.as_str(), x.session.as_deref(), x.at)).collect();
        assert_eq!(got, [("c", None, 200), ("b", Some("s"), 100), ("a", Some("s"), 100)]);
        assert!(!view.truncated);
    }

    #[test]
    fn a_refusal_write_drops_the_rows_past_the_retention_and_keeps_the_younger_ones() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.record_refusals(None, "s", 0, &[refused("old", "MOIRA-E-IO")]);
        r.record_refusals(None, "s", JOURNAL_RETENTION, &[refused("edge", "MOIRA-E-IO")]);
        assert_eq!(r.refusals_view(JOURNAL_RETENTION).unwrap().rows.len(), 2, "nothing is older than the retention yet");
        r.record_refusals(None, "s", JOURNAL_RETENTION + 1, &[refused("new", "MOIRA-E-IO")]);
        let names: Vec<String> = r.refusals_view(JOURNAL_RETENTION + 1).unwrap().rows.into_iter().map(|x| x.operand).collect();
        assert_eq!(names, ["new", "edge"]);
    }

    #[test]
    fn the_refusal_table_keeps_only_its_newest_rows_up_to_the_cap() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let names: Vec<String> = (0..REFUSAL_ROWS + 3).map(|i| format!("op{i}")).collect();
        let targets: Vec<RefusedTarget> = names.iter().map(|n| refused(n, "MOIRA-E-IO")).collect();
        r.record_refusals(None, "s", 100, &targets);
        let stored: i64 = r.conn.query_row("SELECT count(*) FROM rm_refusals", [], |x| x.get(0)).unwrap();
        assert_eq!(stored, REFUSAL_ROWS as i64);
        let view = r.refusals_view(100).unwrap();
        assert_eq!(view.rows[0].operand, format!("op{}", REFUSAL_ROWS + 2));
        assert!(view.rows.iter().all(|x| x.operand != "op0"), "the oldest rows are the ones dropped");
    }

    #[test]
    fn a_refusal_write_that_fails_returns_without_an_error_and_stores_nothing() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        r.conn
            .execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON rm_refusals BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
            .unwrap();
        r.record_refusals(None, "s", 100, &[refused("a", "MOIRA-E-IO")]);
        assert!(r.refusals_view(100).unwrap().rows.is_empty());
        r.conn.execute_batch("DROP TABLE rm_refusals").unwrap();
        r.record_refusals(None, "s", 100, &[refused("a", "MOIRA-E-IO")]);
    }

    #[test]
    fn control_characters_are_escaped_and_a_very_long_operand_is_clipped() {
        let d = dir();
        let mut r = Registry::create(d.path()).unwrap();
        let long = "x".repeat(MAX_JOURNAL_PATH + 10);
        r.record_refusals(None, "s", 100, &[refused("a\u{1b}[31m\n\u{e9}", "MOIRA-E-IO"), refused(&long, "MOIRA-E-IO")]);
        let rows = r.refusals_view(100).unwrap().rows;
        assert_eq!(rows[1].operand, "a\\x1b[31m\\x0a\u{e9}");
        assert_eq!(rows[0].operand.chars().count(), MAX_JOURNAL_PATH);
    }
}
