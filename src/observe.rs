//! `moira hook <event>`: the observer. It reads the hook payload on stdin and
//! keeps the windows of the file-writing tools in the windows database. It
//! never refuses a call and writes nothing on stdout: Claude Code reads a
//! non-zero exit code or output as a decision, so a failure is one line on
//! stderr and the exit code stays 0. The main database is written only by a
//! Post that closed its window and measured a change on the disk itself: the
//! payload is forgeable from a tool call, so an event never stands for a change.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::acquire::{self, Decision, Snapshot};
use crate::cli::{Context, Failure};
use crate::config;
use crate::error::{escape, Code, MoiraError};
use crate::protect::ProtectSet;
use crate::guards;
use crate::registry::{Journal, Origin, Registry, Renewal, Right};
use crate::scope::{self, GitProgram};
use crate::windows::{self, NewWindow, Post, State, Window, WindowStore};

const EVENTS: [&str; 8] = [
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PostToolBatch",
    "Stop",
    "SubagentStop",
    "UserPromptSubmit",
    "SessionEnd",
];

const WRITE_TOOLS: [&str; 4] = ["Write", "Edit", "MultiEdit", "NotebookEdit"];

const STDIN_CAP: u64 = 16 * 1024 * 1024;

/// Longest session, tool-call or agent id kept; real ones are a few dozen bytes.
const MAX_ID: usize = 256;

#[derive(Deserialize)]
struct Payload {
    hook_event_name: Option<String>,
    session_id: Option<String>,
    cwd: Option<String>,
    tool_name: Option<String>,
    tool_use_id: Option<String>,
    agent_id: Option<String>,
    tool_calls: Option<Vec<Call>>,
    tool_response: Option<serde_json::Value>,
    tool_input: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Call {
    tool_use_id: Option<String>,
}

fn rejected(msg: impl Into<String>) -> MoiraError {
    MoiraError::new(Code::Io, msg)
}

pub fn run(ctx: &Context, event: &str) -> Result<String, Failure> {
    match read_stdin().and_then(|input| handle(ctx, event, &input)) {
        Ok(()) => Ok(String::new()),
        Err(e) => Err(Failure {
            code: 0,
            stdout: String::new(),
            stderr: format!("moira hook: {}\n", escape(&e.to_string())),
        }),
    }
}

/// An oversize payload is read to the end, so the writer is never left on a
/// closed pipe, and then ignored.
fn read_stdin() -> Result<Vec<u8>, MoiraError> {
    let mut stdin = std::io::stdin().lock();
    let mut input = Vec::new();
    (&mut stdin)
        .take(STDIN_CAP + 1)
        .read_to_end(&mut input)
        .map_err(|e| rejected(format!("cannot read the payload: {}", escape(&e.to_string()))))?;
    if input.len() as u64 > STDIN_CAP {
        let _ = std::io::copy(&mut stdin, &mut std::io::sink());
        return Err(rejected("the payload is over 16 MiB and is ignored"));
    }
    Ok(input)
}

/// Applies one event. Anything the payload gets wrong is an error and records nothing.
pub fn handle(ctx: &Context, event: &str, input: &[u8]) -> Result<(), MoiraError> {
    if !EVENTS.contains(&event) {
        return Err(rejected(format!("unknown event {}", escape(event))));
    }
    let p: Payload = serde_json::from_slice(input)
        .map_err(|e| rejected(format!("the payload is not the expected JSON: {}", escape(&e.to_string()))))?;
    if p.hook_event_name.as_deref().is_some_and(|name| name != event) {
        return Err(rejected("the payload names another event than the command line"));
    }
    let session = scope::payload_session(bounded("session_id", p.session_id.as_deref().unwrap_or_default())?)?;
    let now = ctx.now;
    match event {
        "PreToolUse" => open(ctx, &p, &session),
        "PostToolUse" | "PostToolUseFailure" => {
            let (true, Some(id)) = (writes(&p), p.tool_use_id.as_deref()) else { return Ok(()) };
            let id = bounded("tool_use_id", id)?;
            let agent = agent_of(&p)?;
            let failed = event == "PostToolUseFailure"
                || p.tool_response
                    .as_ref()
                    .and_then(|r| r.get("error"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|e| !e.is_empty());
            let Some(mut store) = existing_store(ctx)? else { return Ok(()) };
            let closed = store.close_window(
                &Post {
                    session_id: &session,
                    tool_use_id: id,
                    tool_name: p.tool_name.as_deref().unwrap_or_default(),
                    agent_id: agent,
                    failed,
                },
                now,
            )?;
            if !closed || failed {
                return Ok(());
            }
            match store.window(&session, id, now)? {
                Some(w) if w.state == State::Closed => grant(ctx, &p, &session, &w),
                _ => Ok(()),
            }
        }
        "PostToolBatch" => {
            let ids: Vec<&str> = p
                .tool_calls
                .iter()
                .flatten()
                .filter_map(|c| c.tool_use_id.as_deref())
                .filter(|id| id.len() <= MAX_ID)
                .collect();
            if let Some(mut store) = existing_store(ctx)? {
                store.mark_uncertain_batch(&session, &ids, now)?;
            }
            Ok(())
        }
        "Stop" | "UserPromptSubmit" => {
            if let Some(mut store) = existing_store(ctx)? {
                store.mark_uncertain_main(&session, now)?;
            }
            Ok(())
        }
        "SubagentStop" => {
            let agent = agent_of(&p)?.ok_or_else(|| rejected("SubagentStop carries no agent_id"))?;
            if let Some(mut store) = existing_store(ctx)? {
                store.mark_uncertain_agent(&session, agent, now)?;
            }
            Ok(())
        }
        _ => {
            if let Some(mut store) = existing_store(ctx)? {
                store.mark_uncertain_session(&session, now)?;
            }
            Ok(())
        }
    }
}

fn bounded<'a>(name: &str, value: &'a str) -> Result<&'a str, MoiraError> {
    if value.len() > MAX_ID {
        return Err(rejected(format!("the payload {name} is over {MAX_ID} bytes")));
    }
    Ok(value)
}

/// The agent of the call, `None` for the main agent.
fn agent_of(p: &Payload) -> Result<Option<&str>, MoiraError> {
    p.agent_id.as_deref().filter(|a| !a.is_empty()).map(|a| bounded("agent_id", a)).transpose()
}

fn writes(p: &Payload) -> bool {
    p.tool_name.as_deref().is_some_and(|t| WRITE_TOOLS.contains(&t))
}

fn open(ctx: &Context, p: &Payload, session: &str) -> Result<(), MoiraError> {
    if !writes(p) {
        return Ok(());
    }
    let id = p.tool_use_id.as_deref().filter(|i| !i.is_empty()).ok_or_else(|| rejected("the payload has no tool_use_id"))?;
    let id = bounded("tool_use_id", id)?;
    let agent = agent_of(p)?;
    let cwd = p.cwd.as_deref().ok_or_else(|| rejected("the payload has no cwd"))?;
    scope::payload_cwd(Path::new(cwd))?;
    let dirs = ctx.dirs()?;
    if !dirs.db_dir.is_dir() {
        return Err(MoiraError::new(Code::Db, "no moira data folder yet: nothing is recorded"));
    }
    let snapshot = serde_json::to_string(&acquire::snapshot(declared_path(p)?, acquire::now_filetime())?)
        .map_err(|e| rejected(format!("cannot record the snapshot: {e}")))?;
    WindowStore::open(&dirs.db_dir)?.open_window(
        &NewWindow {
            session_id: session,
            tool_use_id: id,
            tool_name: p.tool_name.as_deref().unwrap_or_default(),
            agent_id: agent,
            cwd,
            snapshot: Some(&snapshot),
        },
        ctx.now,
    )
}

/// The path the tool declares: `notebook_path` for a notebook, `file_path` otherwise.
fn declared_path(p: &Payload) -> Result<&str, MoiraError> {
    let key = if p.tool_name.as_deref() == Some("NotebookEdit") { "notebook_path" } else { "file_path" };
    p.tool_input
        .as_ref()
        .and_then(|i| i.get(key))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| rejected(format!("the payload declares no {key}")))
}

/// Turns a window this Post closed into a right and into the renewal of the
/// rights covering the written file, when the disk shows a change. Nothing is
/// written to the main database before one of the two is known; the session is
/// committed first, and both go under the scope the commit returns, in one
/// transaction.
fn grant(ctx: &Context, p: &Payload, session: &str, w: &Window) -> Result<(), MoiraError> {
    let Some(text) = w.snapshot.as_deref() else { return Ok(()) };
    let snap: Snapshot = serde_json::from_str(text).map_err(|_| rejected("the snapshot of the window is unreadable"))?;
    let after = acquire::measure(&snap)?;
    let decision = acquire::decide(&snap, &after);
    if decision == Decision::Nothing {
        return Ok(());
    }

    let cwd = p.cwd.as_deref().ok_or_else(|| rejected("the Post has no cwd; no right is granted"))?;
    if !crate::input_chain::same_components(cwd, &w.cwd) {
        return Err(rejected("the Post names another folder than its Pre; no right is granted"));
    }
    let cwd = PathBuf::from(acquire::canonical_folder(cwd)?.as_str());

    let dirs = ctx.dirs()?;
    if !dirs.db_file().is_file() {
        return Err(MoiraError::new(Code::Db, "no moira database yet: no right is granted"));
    }
    let (holder, ids) = acquire::holder_chain(&snap)?;
    let holder = holder.as_str();
    let seen = Registry::open_read_only(&dirs.db_dir)?;
    seen.check_clock(ctx.now)?;
    let loaded = config::load_read_only(ctx.folders, &dirs, &seen)?;
    let policy = loaded.rights;
    let protect = ProtectSet::build(&loaded, &seen, &dirs)?;
    let revocations = seen.revocations()?;
    let rights = seen.rights()?;
    let renewable = guards::covering_revocation(&revocations, &ids, holder, &|_| false).is_none()
        && ctx.now >= seen.max_now()?;
    let covered = |scope: Option<&str>| {
        renewable
            && rights
                .iter()
                .any(|r| {
                    r.expires_at > ctx.now
                        && ids.contains(&r.identity)
                        && scope.is_none_or(|s| r.scope == s)
                        && (policy.renew_grant || r.origin != Origin::Grant)
                })
    };
    if acquire::resolve_unit(&decision, &loaded, &protect, &revocations)?.is_none() && !covered(None) {
        return Ok(());
    }
    // Everything the write below would refuse is refused here, on a read-only
    // connection: the scope is resolved but not recorded, and its repository
    // is protected as it will be once recorded.
    let resolved = scope::resolve_payload(&seen, session, &cwd, &ctx.env, &GitProgram::system)?;
    let protect = ProtectSet::build_with(&loaded, &seen, &dirs, resolved.unrecorded())?;
    let earns = match acquire::resolve_unit(&decision, &loaded, &protect, &revocations)? {
        Some(unit) => !seen.rights_of(&unit.identity)?.iter().any(|r| r.scope == resolved.key),
        None => false,
    };
    if !earns && !covered(Some(&resolved.key)) {
        return Ok(());
    }
    drop(seen);

    let mut registry = Registry::open(&dirs.db_dir)?;
    let mut scope = scope::resolve_payload(&registry, session, &cwd, &ctx.env, &GitProgram::system)?;
    scope::commit(&mut registry, &mut scope, ctx.now)?;
    registry.advance_clock(ctx.now)?;
    // Rebuilt after the commit: a repository seen for the first time now protects its root.
    let protect = ProtectSet::build(&loaded, &registry, &dirs)?;
    let revocations = registry.revocations()?;
    let unit = if earns { acquire::resolve_unit(&decision, &loaded, &protect, &revocations)? } else { None };
    // The unit is the holder folder or one of its ancestors: its chain is the
    // tail of the holder's. A unit outside it is not granted.
    let new_right = unit.and_then(|unit| {
        let from = ids.iter().position(|i| *i == unit.identity)?;
        let right = Right {
            identity: unit.identity,
            path: unit.final_path.as_str().to_string(),
            scope: scope.key.clone(),
            origin: Origin::Hook,
            created_at: ctx.now,
            last_seen_at: ctx.now,
            expires_at: ctx.now + policy.duration_secs,
            moved_in_floor: matches!(decision, Decision::Creation(_)).then_some(snap.opened as i64),
        };
        Some((right, &ids[from..]))
    });
    registry.put_and_renew(
        new_right.as_ref().map(|(r, chain)| (r, *chain)),
        Some(&Renewal {
            scope: &scope.key,
            identities: &ids,
            path: holder,
            now: ctx.now,
            duration: policy.duration_secs,
            renew_grant: policy.renew_grant,
        }),
        Some(&Journal {
            session: Some(session),
            origin: Origin::Hook,
            file: &snap.target,
            now: ctx.now,
        }),
    )
}

/// `None` when no window was ever opened: there is then nothing to close.
fn existing_store(ctx: &Context) -> Result<Option<WindowStore>, MoiraError> {
    let dirs = ctx.dirs()?;
    if !windows::file_in(&dirs.db_dir).is_file() {
        return Ok(None);
    }
    WindowStore::open(&dirs.db_dir).map(Some)
}
