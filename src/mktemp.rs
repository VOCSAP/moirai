//! `moira mktemp`: a fresh folder that is already a registered right.

use std::io::ErrorKind;

use std::time::{Duration, SystemTime};

use crate::ancestry;
use crate::caller;
use crate::cli::{started, Context, Failure};
use crate::error::{escape, Code, MoiraError};
use crate::guards;
use crate::identity::{self, Identity, Kind, Resolved};
use crate::input_chain;
use crate::path::{self, WinPath};
use crate::protect::ProtectSet;
use crate::registry::{Journal, Origin, Right};
use crate::render::{self, PathFormat};
use crate::scope;

const SUBJECT: &str = "mktemp";
/// Further attempts after a name collision.
const RETRIES: usize = 3;
pub(crate) const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn run(ctx: &Context, in_dir: Option<&str>, format: PathFormat) -> Result<String, Failure> {
    let (mut st, dirs) = started(ctx, SUBJECT)?;
    let refuse = |e: MoiraError| Failure::refused(SUBJECT, &e);

    // Claude Code always sets the session id: a tool call without one has had
    // it removed, and must not fall back on the working directory.
    if ctx.env.get("CLAUDE_CODE_SESSION_ID").is_none_or(str::is_empty)
        && caller::is_tool_call_in(&ctx.env, ctx.ancestors, ctx.hosts)
    {
        return Err(refuse(MoiraError::new(
            Code::Scope,
            "a tool call without CLAUDE_CODE_SESSION_ID has no scope; the variable was removed from the environment",
        )));
    }
    let mut scope = scope::resolve(&st.registry, &ctx.cwd, &ctx.env).map_err(refuse)?;
    // Recorded before the protections are built, so a first call in a
    // repository already protects its root and its git directory.
    scope::commit(&mut st.registry, &mut scope, ctx.now).map_err(refuse)?;
    st.registry.advance_clock(ctx.now).map_err(refuse)?;
    let parent = match in_dir {
        Some(d) => {
            let wp = path::normalize(d, &ctx.cwd).map_err(MoiraError::from).map_err(refuse)?;
            input_chain::check(&wp).map_err(refuse)?;
            identity::open(&wp).map_err(refuse)?
        }
        None => process_temp(ctx, st.config.temp_mismatch).map_err(refuse)?,
    };
    if parent.kind != Kind::Directory || parent.reparse_tag.is_some() {
        return Err(refuse(MoiraError::new(
            Code::Path,
            format!("{} is not a plain folder", escape(parent.final_path.as_str())),
        )));
    }

    let chain = ancestry::chain(&parent.final_path).map_err(refuse)?;
    let protect = ProtectSet::build(&st.config, &st.registry, &dirs).map_err(refuse)?;
    let from_parent: Vec<Resolved> = std::iter::once(parent.clone()).chain(chain.iter().cloned()).collect();
    if protect.is_under_tree(&from_parent) || ProtectSet::has_trash_name(&parent.final_path) {
        return Err(refuse(MoiraError::new(
            Code::Protected,
            format!(
                "{} is inside a protected tree (a protected zone, the trash, or moira's own folders); nothing is created there",
                escape(parent.final_path.as_str())
            ),
        )));
    }
    let revocations = st.registry.revocations().map_err(refuse)?;
    let ids: Vec<Identity> = from_parent.iter().map(|r| r.identity).collect();
    if let Some(v) = guards::covering_revocation(&revocations, &ids, parent.final_path.as_str(), &|_| false) {
        return Err(refuse(MoiraError::new(
            Code::Revoked,
            format!(
                "{} is under {}, whose right was revoked; the operator lifts it with `moira grant`",
                escape(parent.final_path.as_str()),
                escape(&v.path)
            ),
        )));
    }

    let started = if crate::fault_is!(ctx.fault.as_deref(), "mktemp_stale") {
        SystemTime::now() + Duration::from_secs(3_600)
    } else {
        SystemTime::now()
    };
    let (child, right_id) =
        create_dir_named_since(&parent, &mut random_name, started).map_err(|e| match e.code() {
            Code::Changed => Failure::refused(SUBJECT, &e),
            _ => Failure::internal(SUBJECT, &e),
        })?;
    let right = Right {
        identity: right_id,
        path: child.as_str().to_string(),
        scope: scope.key,
        origin: Origin::Mktemp,
        created_at: ctx.now,
        last_seen_at: ctx.now,
        expires_at: ctx.now + st.config.rights.duration_secs,
        moved_in_floor: None,
    };
    let recorded = if crate::fault_is!(ctx.fault.as_deref(), "mktemp_record") {
        Err(MoiraError::new(Code::Db, "injected failure while recording the right"))
    } else {
        let session = ctx.env.get("CLAUDE_CODE_SESSION_ID").and_then(scope::parse_uuid);
        let journal = Journal { session: session.as_deref(), origin: Origin::Mktemp, file: &right.path, now: ctx.now };
        st.registry.put_right_journaled(&right, Some(&journal))
    };
    if let Err(e) = recorded {
        return Err(match std::fs::remove_dir(child.to_extended()) {
            Ok(()) => Failure::internal(SUBJECT, &e),
            Err(rm) => Failure::internal(
                SUBJECT,
                &MoiraError::new(
                    e.code(),
                    format!("{}; the empty folder {} could not be removed: {rm}", e.message(), escape(child.as_str())),
                ),
            ),
        });
    }
    Ok(format!("{}\n", render::format_path(&child, format)))
}

/// The process TEMP, as its final path: a TEMP spelled with an 8.3 component
/// would otherwise fail the input-chain check on every later call.
fn process_temp(ctx: &Context, mismatch: bool) -> Result<Resolved, MoiraError> {
    if mismatch {
        return Err(MoiraError::new(
            Code::Config,
            "the TEMP of this process is not the user's registered TEMP; refusing to create there \
             (give --in, or fix TEMP)",
        ));
    }
    let temp = ctx
        .folders
        .process_temp()
        .ok_or_else(|| MoiraError::new(Code::Config, "TEMP is not set; give --in"))?;
    let text = temp
        .to_str()
        .ok_or_else(|| MoiraError::new(Code::Config, "TEMP is not valid UTF-8"))?;
    let wp = path::normalize(text, &ctx.cwd).map_err(MoiraError::from)?;
    let resolved = identity::open_following(&wp)?;
    input_chain::check(&resolved.final_path)?;
    Ok(resolved)
}

/// Creates `moira-<12 base32 characters>` under `parent`, exclusively. The
/// folder exists before any database write: no transaction spans it.
pub fn create_dir_named(
    parent: &Resolved,
    names: &mut dyn FnMut() -> Result<String, MoiraError>,
) -> Result<(WinPath, Identity), MoiraError> {
    create_dir_named_since(parent, names, SystemTime::now())
}

/// File system dates can be coarser than the clock.
const DATE_SLACK: Duration = Duration::from_secs(2);

/// A creation date up to `DATE_SLACK` before `started` still counts as made by this call.
pub fn created_in_time(created: SystemTime, started: SystemTime) -> bool {
    created + DATE_SLACK >= started
}

/// The folder just opened must be empty, created since `started`, and still
/// sit in the parent that was authorised.
pub fn verify_created(child: &Resolved, parent: &Resolved, started: SystemTime) -> Result<(), MoiraError> {
    let changed = |what: &str| {
        MoiraError::new(Code::Changed, format!("{} {what}; it is left unrecorded", escape(child.final_path.as_str())))
    };
    let mut entries = std::fs::read_dir(child.final_path.to_extended())
        .map_err(|e| changed(&format!("cannot be listed ({e})")))?;
    if entries.next().is_some() {
        return Err(changed("is not empty although it was just created"));
    }
    let created = std::fs::metadata(child.final_path.to_extended())
        .and_then(|m| m.created())
        .map_err(|e| changed(&format!("has no readable creation date ({e})")))?;
    if !created_in_time(created, started) {
        return Err(changed("was created before this call began"));
    }
    match identity::open(&parent.final_path) {
        Ok(p) if p.identity == parent.identity => Ok(()),
        _ => Err(changed("lies in a parent that is no longer the authorised one")),
    }
}

pub fn create_dir_named_since(
    parent: &Resolved,
    names: &mut dyn FnMut() -> Result<String, MoiraError>,
    started: SystemTime,
) -> Result<(WinPath, Identity), MoiraError> {
    let mut child = None;
    for _ in 0..=RETRIES {
        let wp = parent.final_path.join_trusted(&names()?);
        match std::fs::create_dir(wp.to_extended()) {
            Ok(()) => {
                child = Some(wp);
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(MoiraError::new(
                    Code::Io,
                    format!("cannot create a folder in {}: {e}", escape(parent.final_path.as_str())),
                ))
            }
        }
    }
    let wp = child.ok_or_else(|| {
        MoiraError::new(
            Code::Io,
            format!("no free folder name found in {} after {} tries", escape(parent.final_path.as_str()), RETRIES + 1),
        )
    })?;
    let opened = input_chain::check(&wp).and_then(|()| identity::open(&wp));
    let verdict = match opened {
        Ok(r) if r.kind == Kind::Directory && r.reparse_tag.is_none() => {
            verify_created(&r, parent, started).map(|()| (r.final_path, r.identity))
        }
        Ok(_) => Err(MoiraError::new(Code::Changed, format!("{} is not the folder just created", escape(wp.as_str())))),
        Err(e) => Err(e),
    };
    if verdict.is_err() {
        let _ = std::fs::remove_dir(wp.to_extended());
    }
    verdict
}

fn random_name() -> Result<String, MoiraError> {
    let mut buf = [0u8; 8];
    crate::random::fill(&mut buf)?;
    Ok(name_from(u64::from_le_bytes(buf)))
}

fn name_from(bits: u64) -> String {
    let tail: String = (0..12).map(|i| ALPHABET[((bits >> (5 * i)) & 31) as usize] as char).collect();
    format!("moira-{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_moira_and_twelve_base32_characters() {
        for bits in [0, u64::MAX, 0x0123_4567_89ab_cdef] {
            let n = name_from(bits);
            let tail = n.strip_prefix("moira-").unwrap();
            assert_eq!(tail.len(), 12);
            assert!(tail.bytes().all(|b| ALPHABET.contains(&b)), "{n}");
        }
    }

    #[test]
    fn a_creation_date_may_precede_the_start_by_two_seconds_and_no_more() {
        let started = SystemTime::now();
        assert!(created_in_time(started, started));
        assert!(created_in_time(started + Duration::from_secs(5), started));
        assert!(created_in_time(started - Duration::from_secs(2), started));
        assert!(!created_in_time(started - Duration::from_millis(2_001), started));
        assert!(!created_in_time(started - Duration::from_secs(60), started));
    }

    #[test]
    fn every_one_of_the_thirty_two_symbols_comes_out_of_a_few_hundred_names() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..400 {
            seen.extend(random_name().unwrap().strip_prefix("moira-").unwrap().chars().collect::<Vec<_>>());
        }
        assert_eq!(seen.len(), 32, "{seen:?}");
    }

    #[test]
    fn random_names_differ() {
        assert_ne!(random_name().unwrap(), random_name().unwrap());
    }
}
