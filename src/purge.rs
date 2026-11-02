//! `moira purge` and the incremental purge that follows an `rm`. A purge
//! works from the rows of the database only: it never lists the trash, and it
//! deletes only the objects a row records.

use std::collections::HashSet;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::Duration;

use crate::cli::{started, Context, Failure};
use crate::detach;
use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Identity};
use crate::path;
use crate::paths::Dirs;
use crate::protect::ProtectSet;
use crate::registry::{Registry, TrashRow, TrashState};
use crate::rm;
use crate::startup::Started;
use crate::trash;
use crate::walk::{self, Limits};

const SUBJECT: &str = "purge";
/// A purge starts only if the age of the process, a fixed cost and a cost per
/// entry of the row stay within this limit.
const ADMISSION_LIMIT: Duration = Duration::from_millis(50);
const ADMISSION_BASE: Duration = Duration::from_millis(9);
const ADMISSION_PER_ENTRY: Duration = Duration::from_micros(55);
const INCREMENTAL_MAX_ENTRIES: i64 = 1000;

enum Outcome {
    Purged,
    /// The trash was found and the entry was not: the record is deleted.
    Gone,
    /// Another process changed the row first.
    Skipped,
    Kept(String),
}

/// A `moved` row, or a `purging` one whose owner has exited, past its date.
fn due(row: &TrashRow, now: i64) -> bool {
    row.purge_after <= now
        && match row.state {
            TrashState::Moved => true,
            TrashState::Purging => match (row.owner_pid, row.owner_start) {
                (Some(pid), Some(start)) => detach::process_gone(pid, start),
                _ => true,
            },
            _ => false,
        }
}

/// Notes why nothing was deleted for a row that was not claimed.
fn keep(reg: &mut Registry, row: &TrashRow, why: String) -> Outcome {
    let _ = reg.note_unclaimed(row, &why);
    Outcome::Kept(why)
}

/// The purge stopped before deleting anything. A row claimed from `moved` is
/// intact and goes back to `moved`; one claimed from `purging` may hold a
/// partial entry, so it stays `purging` and restore keeps refusing it.
fn release(reg: &mut Registry, row: &TrashRow, owner: (i64, i64), why: String) -> Outcome {
    let done = if row.state == TrashState::Purging {
        reg.note_purging(&row.id, owner.0, owner.1, &why)
    } else {
        reg.release_purge(&row.id, owner.0, owner.1, &why)
    };
    match done {
        Ok(()) => Outcome::Kept(why),
        Err(e) => Outcome::Kept(format!("{why}; the record could not be updated either: {}", e.message())),
    }
}

/// The entry is gone but the record could not be deleted: the row stays
/// `purging`, with the reason.
fn record_not_deleted(reg: &mut Registry, row: &TrashRow, owner: (i64, i64), cause: &MoiraError) -> Outcome {
    let why = format!("the record could not be deleted: {}", cause.message());
    let _ = reg.note_purging(&row.id, owner.0, owner.1, &why);
    Outcome::Kept(why)
}

fn purge_row(reg: &mut Registry, protect: &ProtectSet, row: &TrashRow, fault: Option<&str>) -> Outcome {
    let original = match path::normalize(&row.original_path, Path::new(r"C:\")) {
        Ok(p) => p,
        Err(e) => return keep(reg, row, e.to_string()),
    };
    let place = match trash::entry_place(row, &original) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return keep(reg, row, "the trash of this entry cannot be found by its identity; nothing was deleted".into())
        }
        Err(e) => return keep(reg, row, e.to_string()),
    };
    let absent = match std::fs::symlink_metadata(place.to_extended()) {
        Ok(_) => false,
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(e) => return keep(reg, row, format!("cannot examine {}: {e}", escape(place.as_str()))),
    };
    let pid = i64::from(std::process::id());
    let start = match detach::own_start() {
        Ok(s) => s,
        Err(e) => return keep(reg, row, e.to_string()),
    };
    let owner = (pid, start);
    if reg.claim_for_purge(row, pid, start).is_err() {
        return Outcome::Skipped;
    }
    if crate::fault_is!(fault, "purge_after_claim") {
        std::process::exit(75);
    }
    if absent {
        return match reg.delete_trash(&row.id) {
            Ok(()) => Outcome::Gone,
            Err(e) => record_not_deleted(reg, row, owner, &e),
        };
    }

    let found = match identity::open(&place) {
        Ok(f) => f,
        Err(e) => return release(reg, row, owner, e.to_string()),
    };
    if found.reparse_tag.is_some() {
        return release(reg, row, owner, format!("the entry {} is a junction or a link; nothing was deleted", escape(place.as_str())));
    }
    if found.identity != row.object {
        return release(reg, row, owner, "the entry holds another object than the one recorded; nothing was deleted".into());
    }
    if let Some(kind) = protect.kind_of(&found.identity) {
        return release(reg, row, owner, format!("the entry is a protected object ({kind:?}); nothing was deleted"));
    }
    let entries = match walk::walk(&found, &Limits::default()) {
        Ok(e) => e,
        Err(e) => return release(reg, row, owner, e.to_string()),
    };
    if let Some(e) = entries.iter().find(|e| e.reparse_tag.is_some()) {
        return release(reg, row, owner, format!("{} is a junction or a link; nothing was deleted", escape(e.path.as_str())));
    }
    if let Some(hit) = protect.contains_protected(&entries).first() {
        return release(
            reg,
            row,
            owner,
            format!("{} is a protected object ({:?}); nothing was deleted", escape(hit.path.as_str()), hit.kind),
        );
    }
    let mut allowed: HashSet<Identity> = match reg.trash_entries(&row.id) {
        Ok(v) => v.into_iter().collect(),
        Err(e) => return release(reg, row, owner, e.to_string()),
    };
    allowed.insert(row.object);
    if let Some(e) = entries.iter().find(|e| !allowed.contains(&e.identity)) {
        return release(
            reg,
            row,
            owner,
            format!("{} is not among the objects that were put in the trash; nothing was deleted", escape(e.path.as_str())),
        );
    }
    if let Some(flag) = crate::fault_arg!(fault, "purge_wait_for_go:") {
        let _ = std::fs::write(format!("{flag}.reached"), "");
        rm::wait_for(flag);
    }
    // A protected object that shows up after the walk then stops the deletion.
    allowed.retain(|i| !protect.is_protected(i));

    match detach::delete_tree(&place, found.kind, &allowed) {
        Ok(()) => match reg.delete_trash(&row.id) {
            Ok(()) => Outcome::Purged,
            Err(e) => record_not_deleted(reg, row, owner, &e),
        },
        Err(e) => {
            let why = e.to_string();
            let _ = reg.note_purging(&row.id, pid, start, &why);
            Outcome::Kept(why)
        }
    }
}

/// `moira purge`: every due row, the noted ones included.
pub fn run(ctx: &Context) -> Result<String, Failure> {
    let (mut st, dirs) = started(ctx, SUBJECT)?;
    let refuse = |e: MoiraError| Failure::refused(SUBJECT, &e);
    st.registry.advance_clock(ctx.now).map_err(refuse)?;
    let mut protect = ProtectSet::build(&st.config, &st.registry, &dirs).map_err(refuse)?;
    let (notes, settled) = rm::recover(&mut st.registry, &protect).map_err(refuse)?;
    let mut warnings = notes.concat();
    if settled {
        protect = ProtectSet::build(&st.config, &st.registry, &dirs).map_err(refuse)?;
    }

    let (mut out, mut left) = (String::new(), Vec::new());
    for row in st.registry.trash_rows().map_err(refuse)?.iter().filter(|r| due(r, ctx.now)) {
        match purge_row(&mut st.registry, &protect, row, ctx.fault.as_deref()) {
            Outcome::Purged => out.push_str(&format!("purged {} {}\n", row.id, escape(&row.original_path))),
            Outcome::Gone => warnings.push_str(&format!(
                "moira: warning: trash entry {} was already gone; its record is deleted\n",
                escape(&row.id)
            )),
            Outcome::Skipped => {}
            Outcome::Kept(why) => left.push(format!("{} ({})", escape(&row.id), why)),
        }
    }
    if left.is_empty() {
        let _ = std::io::stderr().write_all(warnings.as_bytes());
        return Ok(out);
    }
    let mut f = Failure::internal(
        SUBJECT,
        &MoiraError::new(
            Code::Partial,
            format!("not every due entry was purged; what remains is listed, with the reason: {}", left.join("; ")),
        ),
    );
    f.stdout = out;
    f.stderr.insert_str(0, &warnings);
    Err(f)
}

/// What an `rm` hands to the purge that follows it, so that the database is not
/// opened and the protected set not built a second time.
pub struct Carry {
    pub started: Started,
    pub dirs: Dirs,
    pub protect: ProtectSet,
    /// This process registered a trash or settled a recovery row after `protect`
    /// was built; a change by another process is found by `ProtectSet::is_current`.
    pub rebuild: bool,
}

/// What `incremental_after` did, for the tests; the binary ignores it.
#[derive(Debug, PartialEq, Eq)]
pub enum Ran {
    Skipped,
    Purged { rebuilt: bool },
}

/// Whether a purge of a row of `entries` objects still fits the time a tool
/// call can lose, given how long the process has already run.
pub fn admitted(age: Duration, entries: i64) -> bool {
    let Ok(entries) = u32::try_from(entries) else { return false };
    age.saturating_add(ADMISSION_BASE).saturating_add(ADMISSION_PER_ENTRY.saturating_mul(entries)) <= ADMISSION_LIMIT
}

/// Purges at most one due row after an `rm` has delivered its result: the
/// oldest without a note, small enough to be quick. It writes nothing and
/// reports nothing; a failure goes to the note of the row. Nothing starts
/// unless [`admitted`] allows it, nor when the age of the process cannot be read.
pub fn incremental(ctx: &Context, carry: Option<Carry>) {
    incremental_after(ctx, carry, detach::own_age());
}

pub fn incremental_after(ctx: &Context, carry: Option<Carry>, age: Option<Duration>) -> Ran {
    let unbounded = crate::fault_is!(ctx.fault.as_deref(), "incremental_unbounded");
    if age.is_none() && !unbounded {
        return Ran::Skipped;
    }
    let (mut st, dirs, kept) = match carry {
        Some(c) => {
            let current = !c.rebuild && c.protect.is_current(&c.started.registry);
            (c.started, c.dirs, current.then_some(c.protect))
        }
        None => {
            let Ok((st, dirs)) = started(ctx, SUBJECT) else { return Ran::Skipped };
            (st, dirs, None)
        }
    };
    let Ok(rows) = st.registry.trash_rows() else { return Ran::Skipped };
    let Ok(notes) = st.registry.trash_notes() else { return Ran::Skipped };
    let Some(row) = rows.iter().find(|r| {
        due(r, ctx.now) && !notes.contains_key(&r.id) && r.entry_count.is_some_and(|n| n <= INCREMENTAL_MAX_ENTRIES)
    }) else {
        return Ran::Skipped;
    };
    if !unbounded && !age.is_some_and(|a| admitted(a, row.entry_count.unwrap_or(i64::MAX))) {
        return Ran::Skipped;
    }
    let (protect, rebuilt) = match kept {
        Some(p) => (p, false),
        None => match ProtectSet::build(&st.config, &st.registry, &dirs) {
            Ok(p) => (p, true),
            Err(_) => return Ran::Skipped,
        },
    };
    purge_row(&mut st.registry, &protect, row, None);
    Ran::Purged { rebuilt }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_purge_is_admitted_up_to_the_limit_and_not_a_nanosecond_past_it() {
        assert!(admitted(Duration::ZERO, 0));
        assert!(admitted(41 * MS, 0), "9 ms + 41 ms is exactly the limit");
        assert!(!admitted(41 * MS + Duration::from_nanos(1), 0));
        assert!(admitted(Duration::ZERO, 745), "9 ms + 745 x 55 us = 49.975 ms");
        assert!(!admitted(Duration::ZERO, 746), "9 ms + 746 x 55 us = 50.03 ms");
        assert!(admitted(10 * MS, 400) && !admitted(10 * MS, 750));
    }

    #[test]
    fn a_negative_entry_count_or_an_age_past_the_limit_is_never_admitted() {
        assert!(!admitted(Duration::ZERO, -1));
        assert!(!admitted(Duration::from_secs(10), 0));
        assert!(!admitted(Duration::MAX, i64::MAX));
    }
}
