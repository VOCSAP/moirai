//! `moira purge` and the incremental purge that follows an `rm`. A purge
//! works from the rows of the database only: it never lists the trash, and it
//! deletes only the objects a row records.

use std::collections::HashSet;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::cli::{started, Context, Failure};
use crate::detach;
use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Identity};
use crate::path;
use crate::protect::ProtectSet;
use crate::registry::{Registry, TrashRow, TrashState};
use crate::rm;
use crate::trash;
use crate::walk::{self, Limits};

const SUBJECT: &str = "purge";
/// No purge starts once the process has run this long.
const INCREMENTAL_BUDGET: Duration = Duration::from_millis(200);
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

/// Purges at most one due row after an `rm` has delivered its result: the
/// oldest without a note, small enough to be quick. It writes nothing and
/// reports nothing; a failure goes to the note of the row. Nothing starts
/// once the process has run for 200 ms.
pub fn incremental(ctx: &Context, process_start: Instant) {
    let budget = if crate::fault_is!(ctx.fault.as_deref(), "incremental_unbounded") {
        Duration::from_secs(3600)
    } else {
        INCREMENTAL_BUDGET
    };
    let deadline = process_start + budget;
    if Instant::now() >= deadline {
        return;
    }
    let Ok((mut st, dirs)) = started(ctx, SUBJECT) else { return };
    let Ok(rows) = st.registry.trash_rows() else { return };
    let Ok(notes) = st.registry.trash_notes() else { return };
    let Some(row) = rows.iter().find(|r| {
        due(r, ctx.now) && !notes.contains_key(&r.id) && r.entry_count.is_some_and(|n| n <= INCREMENTAL_MAX_ENTRIES)
    }) else {
        return;
    };
    let Ok(protect) = ProtectSet::build(&st.config, &st.registry, &dirs) else { return };
    if Instant::now() >= deadline {
        return;
    }
    purge_row(&mut st.registry, &protect, row, None);
}
