//! `moira hook <event>`: the observer. It reads the hook payload on stdin and
//! keeps the windows of the file-writing tools in the windows database. It
//! never refuses a call and writes nothing on stdout: Claude Code reads a
//! non-zero exit code or output as a decision, so a failure is one line on
//! stderr and the exit code stays 0. Nothing here writes the main database.

use std::io::Read;
use std::path::Path;

use serde::Deserialize;

use crate::cli::{Context, Failure};
use crate::error::{escape, Code, MoiraError};
use crate::scope;
use crate::windows::{self, NewWindow, Post, WindowStore};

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
            if let Some(mut store) = existing_store(ctx)? {
                store.close_window(
                    &Post {
                        session_id: &session,
                        tool_use_id: id,
                        tool_name: p.tool_name.as_deref().unwrap_or_default(),
                        agent_id: agent,
                        failed,
                    },
                    now,
                )?;
            }
            Ok(())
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
    WindowStore::open(&dirs.db_dir)?.open_window(
        &NewWindow {
            session_id: session,
            tool_use_id: id,
            tool_name: p.tool_name.as_deref().unwrap_or_default(),
            agent_id: agent,
            cwd,
        },
        ctx.now,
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
