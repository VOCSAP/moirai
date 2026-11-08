//! `moira hook <event>`: the observer. It reads the hook payload on stdin and
//! keeps the windows of the file-writing tools and of the shell tools in the
//! windows database. It writes nothing on stdout and refuses a call in two
//! cases only, both at the PreToolUse and before anything is written: the guard
//! (a recursive delete, a reserved `moira` subcommand, a write into moira's
//! folders), and a shell call that announces a move whose rights it cannot
//! revoke, because a mark cannot be written or because the destination cannot
//! be read while a right could be affected (exit code 2, the reason on stderr). Claude Code reads any other non-zero exit
//! code or output as a decision, so every other failure is one line on stderr
//! and the exit code stays 0. The main database is written by a Post that
//! closed its window and measured a change on the disk itself, the payload
//! being forgeable from a tool call, and by that Pre for its marks.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::acquire::{self, Decision, Snapshot};
use crate::caller::Env;
use crate::candidates::{self, Expansions, Role, ShellKind};
use crate::cli::{Context, Failure};
use crate::config;
use crate::error::{escape, Code, MoiraError};
use crate::identity::Identity;
use crate::inventory;
use crate::path::{self, WinPath};
use crate::paths::Dirs;
use crate::pre_guard;
use crate::protect::ProtectSet;
use crate::guards;
use crate::registry::{Journal, Observation, Origin, Registry, Renewal, Right};
use crate::revoke::{self, Plan};
use crate::scope::{self, GitProgram};
use crate::windows::{self, Inventory, NewWindow, Post, State, Window, WindowStore};

/// The events `moira hook` accepts; the plugin's hooks.json must cover exactly these.
pub const EVENTS: [&str; 10] = [
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PostToolBatch",
    "Stop",
    "SubagentStop",
    "UserPromptSubmit",
    "SessionEnd",
    "SessionStart",
    "SubagentStart",
];

/// What `SessionStart` and `SubagentStart` hand to the model.
const CHILD_FOLDERS_HINT: &str = "moira: `moira rm` only removes folders that moira saw this session create. \
A folder made by a child process (a test's mkdtemp, a build, a package install) is never seen. \
Before running tests or tools that create temporary folders, give them a moira folder: \
Bash `T=$(moira mktemp --format win); TEMP=$T TMP=$T TMPDIR=$T <command>`, \
PowerShell `$t = moira mktemp; $env:TEMP = $t; $env:TMP = $t; <command>`; then `moira rm` that folder.";

const WRITE_TOOLS: [&str; 4] = ["Write", "Edit", "MultiEdit", "NotebookEdit"];

/// The exit code with which a PreToolUse hook blocks the tool call.
const BLOCK_EXIT: u8 = 2;

/// What the Pre and the Post of one shell call may spend together on candidates
/// and folder readings.
const CALL_BUDGET: Duration = Duration::from_millis(500);

/// What a shell window stores: the candidates the Pre could read, the time it
/// used, and the instant it read the folders at (file system ticks). A window
/// of an older version has neither of the last two, and no inventory. `announced`
/// is whether the command announced a move; a window that does not say counts as
/// one that did.
#[derive(Serialize, Deserialize)]
struct ShellWindow {
    spent_ms: u64,
    #[serde(default)]
    opened: u64,
    #[serde(default = "announced_by_default")]
    announced: bool,
    candidates: Vec<Marked>,
}

fn announced_by_default() -> bool {
    true
}

/// A candidate as the Pre noted it, with the role its command gives it.
#[derive(Serialize, Deserialize)]
struct Marked {
    role: Role,
    snap: Snapshot,
}

/// Test builds only: `hook_remote_drive:<letter>` reads that drive as a network drive.
fn remote(fault: Option<&str>, path: &str) -> bool {
    let injected = crate::fault_arg!(fault, "hook_remote_drive:")
        .is_some_and(|l| path.get(..1).is_some_and(|d| d.eq_ignore_ascii_case(l)));
    injected || acquire::on_remote_drive(path)
}

/// Test builds only: `hook_slow_candidate:<ms>` makes each candidate take that long.
fn slow(fault: Option<&str>) {
    if let Some(ms) = crate::fault_arg!(fault, "hook_slow_candidate:").and_then(|n| n.parse::<u64>().ok()) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Test builds only: `hook_slow_inventory:<ms>` makes each folder reading start that late.
fn slow_inventory(fault: Option<&str>) {
    if let Some(ms) = crate::fault_arg!(fault, "hook_slow_inventory:").and_then(|n| n.parse::<u64>().ok()) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// What the folder readings of one call may store or hold, all told: a bound
/// on memory and on the windows database, not on the number of entries.
const INVENTORY_BYTES: usize = 32 << 20;

/// Test builds only: `hook_inventory_cap:<bytes>` lowers [`INVENTORY_BYTES`].
fn byte_cap(fault: Option<&str>) -> usize {
    crate::fault_arg!(fault, "hook_inventory_cap:").and_then(|n| n.parse::<usize>().ok()).unwrap_or(INVENTORY_BYTES)
}

/// The time left for the candidates and folder readings of one call. The fault
/// `hook_budget_spent:<n>` (test builds) replaces the clock: the budget reads as
/// spent once `n` of them are done, and only then, so a test does not depend on
/// how loaded the machine is.
struct Budget {
    started: Instant,
    allowed: Duration,
    after: Option<usize>,
}

impl Budget {
    fn new(fault: Option<&str>, started: Instant, already_spent_ms: u64) -> Budget {
        Budget {
            started,
            allowed: CALL_BUDGET.saturating_sub(Duration::from_millis(already_spent_ms)),
            after: crate::fault_arg!(fault, "hook_budget_spent:").and_then(|n| n.parse().ok()),
        }
    }

    fn deadline(&self) -> Instant {
        match self.after {
            Some(_) => self.started + Duration::from_secs(3600),
            None => self.started + self.allowed,
        }
    }

    fn spent(&self, done: usize) -> bool {
        match self.after {
            Some(n) => done >= n,
            None => self.started.elapsed() >= self.allowed,
        }
    }
}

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
    if matches!(event, "SessionStart" | "SubagentStart") {
        // The hint depends on nothing in the payload; it is drained so the writer never meets a closed pipe.
        let _ = read_stdin();
        return Ok(format!(
            "{}\n",
            serde_json::json!({
                "hookSpecificOutput": { "hookEventName": event, "additionalContext": CHILD_FOLDERS_HINT }
            })
        ));
    }
    match read_stdin().and_then(|input| handle(ctx, event, &input)) {
        Ok(()) => Ok(String::new()),
        Err(e) => Err(Failure {
            // Exit code 2 with the reason on stderr is how a PreToolUse hook blocks the call.
            code: if e.code() == Code::Blocked { BLOCK_EXIT } else { 0 },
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
    let started = Instant::now();
    if !EVENTS.contains(&event) {
        return Err(rejected(format!("unknown event {}", escape(event))));
    }
    let p: Payload = serde_json::from_slice(input)
        .map_err(|e| rejected(format!("the payload is not the expected JSON: {}", escape(&e.to_string()))))?;
    if p.hook_event_name.as_deref().is_some_and(|name| name != event) {
        return Err(rejected("the payload names another event than the command line"));
    }
    // The guard comes first, so a refused call leaves no window and no mark; revocation follows:
    // nothing the payload gets wrong may let a move through unmarked.
    let selection = if event == "PreToolUse" {
        let selection = guard_before(ctx, &p, started)?;
        revoke_before(ctx, started, selection)?
    } else {
        None
    };
    let session = scope::payload_session(bounded("session_id", p.session_id.as_deref().unwrap_or_default())?)?;
    let now = ctx.now;
    match event {
        "PreToolUse" => open(ctx, &p, &session, started, selection),
        "PostToolUse" | "PostToolUseFailure" => {
            let (true, Some(id)) = (writes(&p) || shell_of(&p).is_some(), p.tool_use_id.as_deref()) else { return Ok(()) };
            let id = bounded("tool_use_id", id)?;
            let agent = agent_of(&p)?;
            let shell = shell_of(&p);
            let failed = event == "PostToolUseFailure"
                || p.tool_response
                    .as_ref()
                    .and_then(|r| r.get("error"))
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|e| !e.is_empty())
                || (shell.is_some() && (background(&p) || interrupted(&p)));
            let Some(mut store) = existing_store(ctx)? else { return Ok(()) };
            let closed = store.close_window(
                &Post {
                    session_id: &session,
                    tool_use_id: id,
                    tool_name: p.tool_name.as_deref().unwrap_or_default(),
                    agent_id: agent,
                    failed,
                    detached: shell.is_some() && (background(&p) || interrupted(&p)),
                },
                now,
            )?;
            // A Post that does not match its window errors above and leaves the
            // readings, since the genuine Post may still come.
            if !closed || failed {
                if shell.is_some() {
                    store.drop_inventories(&session, id)?;
                }
                return Ok(());
            }
            match store.window(&session, id, now)? {
                Some(w) if w.state == State::Closed && shell.is_some() => {
                    grant_shell(ctx, &p, &session, &w, &mut store, started)
                }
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

fn shell_of(p: &Payload) -> Option<ShellKind> {
    match p.tool_name.as_deref() {
        Some("Bash") => Some(ShellKind::Bash),
        Some("PowerShell") => Some(ShellKind::PowerShell),
        _ => None,
    }
}

/// The call runs detached from its Post: nothing it does can be tied to the call.
fn background(p: &Payload) -> bool {
    let input = p.tool_input.as_ref();
    let flagged = input.and_then(|i| i.get("run_in_background")).and_then(serde_json::Value::as_bool) == Some(true);
    flagged
        || [input, p.tool_response.as_ref()]
            .into_iter()
            .flatten()
            .any(|v| v.get("backgroundTaskId").is_some_and(|id| !id.is_null()))
}

fn interrupted(p: &Payload) -> bool {
    p.tool_response.as_ref().and_then(|r| r.get("interrupted")).and_then(serde_json::Value::as_bool) == Some(true)
}

/// The only environment values a command may expand to.
fn expansions(env: &Env) -> Expansions {
    let get = |k: &str| env.get(k).filter(|v| !v.is_empty()).map(str::to_string);
    Expansions {
        home: get("HOME").or_else(|| get("USERPROFILE")),
        temp: get("TEMP"),
        tmp: get("TMP"),
        tmpdir: get("TMPDIR"),
        userprofile: get("USERPROFILE"),
        appdata: get("APPDATA"),
        localappdata: get("LOCALAPPDATA"),
        cdpath: env.get("CDPATH").is_some(),
    }
}

fn open(
    ctx: &Context,
    p: &Payload,
    session: &str,
    started: Instant,
    selection: Option<candidates::Selection>,
) -> Result<(), MoiraError> {
    let shell = shell_of(p);
    if !writes(p) && shell.is_none() {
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
    let budget = Budget::new(ctx.fault.as_deref(), started, 0);
    let base = path::normalize(cwd, Path::new(r"C:\")).ok();
    let (snapshot, inventories) = match shell {
        Some(_) => match (&selection, &base) {
            (Some(selection), Some(base)) => match shell_snapshot(ctx, p, selection, base, &budget, started)? {
                Some(pre) => (Some(pre.snapshot), pre.inventories),
                None => (None, Vec::new()),
            },
            _ => (None, Vec::new()),
        },
        None => (
            Some(
                serde_json::to_string(&acquire::snapshot(declared_path(p)?, acquire::now_filetime())?)
                    .map_err(|e| rejected(format!("cannot record the snapshot: {e}")))?,
            ),
            Vec::new(),
        ),
    };
    WindowStore::open_at(&dirs.db_dir, ctx.now)?.open_window(
        &NewWindow {
            session_id: session,
            tool_use_id: id,
            tool_name: p.tool_name.as_deref().unwrap_or_default(),
            agent_id: agent,
            cwd,
            snapshot: snapshot.as_deref(),
            inventories: &inventories,
            detached: shell.is_some() && background(p),
        },
        ctx.now,
    )
}

/// What the Pre of a shell call noted: the window's snapshot and the flat
/// readings of the folders it may change.
struct ShellPre {
    snapshot: String,
    inventories: Vec<Inventory>,
}

/// The first thing a PreToolUse does: refuses a write tool aimed at moira's
/// folders, and reads the command of a shell call, whatever the working
/// folder, to refuse a recursive delete, a reserved `moira` subcommand or a
/// write into those folders. Returns what the command selects.
fn guard_before(ctx: &Context, p: &Payload, started: Instant) -> Result<Option<candidates::Selection>, MoiraError> {
    let dirs = || ctx.dirs().ok();
    let blocked = |why: String| MoiraError::new(Code::Blocked, why);
    if writes(p) {
        if let Some(why) = declared_path(p).ok().and_then(|path| pre_guard::written(path, &dirs)) {
            return Err(blocked(why));
        }
        return Ok(None);
    }
    let Some(kind) = shell_of(p) else { return Ok(None) };
    let budget = Budget::new(ctx.fault.as_deref(), started, 0);
    let Some(selection) = select(ctx, p, kind, p.cwd.as_deref().unwrap_or_default(), &budget) else { return Ok(None) };
    let command = p.tool_input.as_ref().and_then(|i| i.get("command")).and_then(serde_json::Value::as_str).unwrap_or_default();
    match pre_guard::shell(command, &selection, &dirs) {
        Some(why) => Err(blocked(why)),
        None => Ok(Some(selection)),
    }
}

/// Revokes what a move the command announces would reach.
fn revoke_before(
    ctx: &Context,
    started: Instant,
    selection: Option<candidates::Selection>,
) -> Result<Option<candidates::Selection>, MoiraError> {
    let Some(selection) = selection else { return Ok(None) };
    let budget = Budget::new(ctx.fault.as_deref(), started, 0);
    revoke_announced(ctx, &selection, &budget)?;
    Ok(Some(selection))
}

/// Marks, before the call runs, the rights a move the command announces would
/// reach, and refuses the call when that cannot be done: when a mark cannot be
/// written, when the destination of a visible move cannot be read while a
/// right could be affected, or when the registry cannot be read to know.
/// Nothing is written when no right is reached, or when there is no database,
/// and the window is opened only after this.
fn revoke_announced(ctx: &Context, selection: &candidates::Selection, budget: &Budget) -> Result<(), MoiraError> {
    let Some(first) = selection.announced.first() else { return Ok(()) };
    let blocked = |why: String| MoiraError::new(Code::Blocked, why);
    let dirs = ctx.dirs().map_err(|e| blocked(revoke::not_recorded(&first.verb, &e.to_string())))?;
    if !dirs.db_dir.is_dir() || !dirs.db_file().is_file() {
        return Ok(());
    }
    let unreadable = |e: MoiraError| blocked(revoke::not_recorded(&first.verb, &e.to_string()));
    let seen = Registry::open_read_only(&dirs.db_dir).map_err(unreadable)?;
    let plan = revoke::decide(&seen, &selection.announced, ctx.now, budget.deadline()).map_err(unreadable)?;
    drop(seen);
    let marks = match plan {
        Plan::Pass => return Ok(()),
        Plan::Refuse(why) => return Err(blocked(why)),
        Plan::Marks(marks) => marks,
    };
    let subject = marks.first().map_or(first.verb.as_str(), |m| m.reason.as_str());
    let written = if budget.spent(0) {
        Err("the time budget of the call is spent".to_string())
    } else if crate::fault_is!(ctx.fault.as_deref(), "revoke_write_fails") {
        Err("injected fault".to_string())
    } else {
        Registry::open(&dirs.db_dir).and_then(|mut registry| registry.put_revocations(&marks)).map_err(|e| e.to_string())
    };
    written.map_err(|why| blocked(revoke::not_recorded(subject, &why)))
}

/// What the command of a shell call selects, read within the budget of the call.
fn select(ctx: &Context, p: &Payload, kind: ShellKind, cwd: &str, budget: &Budget) -> Option<candidates::Selection> {
    let command = p.tool_input.as_ref()?.get("command")?.as_str()?;
    Some(candidates::select_within(command, kind, cwd, &expansions(&ctx.env), Some(budget.deadline())))
}

/// The Pre reading of a shell call: the candidates its command names, each
/// noted as a write tool's target is, and, unless every verb only reads, the
/// working folder and the zones it names, read flat. `None` when there is
/// nothing to look at: a background call, or a command that names nothing and
/// only reads. Candidates and folders past the time budget are not read, so
/// they decide nothing.
fn shell_snapshot(
    ctx: &Context,
    p: &Payload,
    selection: &candidates::Selection,
    base: &WinPath,
    budget: &Budget,
    started: Instant,
) -> Result<Option<ShellPre>, MoiraError> {
    if background(p) {
        return Ok(None);
    }
    let fault = ctx.fault.as_deref();
    let opened = acquire::now_filetime();
    let mut read = Vec::new();
    for (n, c) in selection.candidates.iter().enumerate() {
        if budget.spent(n) {
            break;
        }
        if remote(fault, &c.path) {
            continue;
        }
        if let Ok(snap) = acquire::snapshot(&c.path, opened) {
            read.push(Marked { role: c.role, snap });
        }
        slow(fault);
    }

    // Only a generator zone grants. The working folder and a zone named without
    // a generator are read to renew. A folder with both parts is read once. A
    // command with a move verb, or that announces a move, reads none: what a move
    // brings in has a fresh identity and creation date, like a creation.
    let mut roots: Vec<Inventory> = Vec::new();
    if !selection.read_only && !selection.moves && selection.announced.is_empty() {
        let blank = |root: &str, cwd, zone| Inventory {
            root: root.to_string(),
            cwd,
            zone,
            identity: Vec::new(),
            complete: false,
            blob: Vec::new(),
            name: None,
        };
        roots.push(blank(base.as_str(), true, false));
        for z in &selection.zones {
            let name = z.pattern.as_ref().map(|p| (p.prefix.clone(), p.random));
            let grants = name.is_some();
            match roots.iter_mut().find(|r| r.root.eq_ignore_ascii_case(&z.path)) {
                Some(r) => {
                    r.zone |= grants;
                    r.cwd |= !grants;
                    if grants {
                        r.name = name;
                    }
                }
                None => roots.push(Inventory { name, ..blank(&z.path, !grants, grants) }),
            }
        }
    }
    let mut stored = 0usize;
    let cap = byte_cap(fault);
    let mut inventories = Vec::with_capacity(roots.len());
    for (j, unread) in roots.into_iter().enumerate() {
        if budget.spent(selection.candidates.len() + j) || remote(fault, &unread.root) {
            inventories.push(unread);
            continue;
        }
        slow_inventory(fault);
        let listing = path::normalize(&unread.root, Path::new(r"C:\"))
            .ok()
            .and_then(|wp| inventory::list(&wp, Some(budget.deadline()), cap - stored).ok());
        inventories.push(match listing {
            Some(l) => {
                stored += l.bytes;
                Inventory {
                    identity: l.identity.to_bytes().to_vec(),
                    complete: true,
                    blob: inventory::encode(&l.entries),
                    ..unread
                }
            }
            None => unread,
        });
    }
    if read.is_empty() && inventories.is_empty() {
        return Ok(None);
    }
    let spent_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let snapshot = serde_json::to_string(&ShellWindow {
        spent_ms,
        opened,
        announced: !selection.announced.is_empty(),
        candidates: read,
    })
        .map_err(|e| rejected(format!("cannot record the snapshot: {e}")))?;
    Ok(Some(ShellPre { snapshot, inventories }))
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
    let (cwd, dirs) = post_scope(ctx, p, w)?;
    let (holder, ids) = acquire::holder_chain(&snap)?;
    apply(ctx, session, &cwd, &dirs, &[Observed { snap, decision, holder, ids }])
}

/// What a flat reading of a folder showed between the Pre and the Post.
enum Finding {
    /// The single folder that appeared in a zone, its FileId as listed, and the identity of that zone.
    Zone { child: String, id: [u8; 16], root: Identity },
    /// A direct child of the working folder that appeared or changed.
    Cwd { root: String, child: String },
}

/// The shell counterpart of [`grant`]: every candidate the Pre noted is
/// measured, within the budget, and the folders read at the Pre are read
/// again; what changed is applied together. A candidate or a folder that
/// cannot be read again is dropped without an error. The inventories of the
/// window are deleted whatever comes out.
fn grant_shell(
    ctx: &Context,
    p: &Payload,
    session: &str,
    w: &Window,
    store: &mut WindowStore,
    started: Instant,
) -> Result<(), MoiraError> {
    let inventories = store.take_inventories(session, &w.tool_use_id)?;
    let Some(text) = w.snapshot.as_deref() else { return Ok(()) };
    let window: ShellWindow = serde_json::from_str(text).map_err(|_| rejected("the snapshot of the window is unreadable"))?;
    let budget = Budget::new(ctx.fault.as_deref(), started, window.spent_ms);
    let opened = window.opened;
    let announced = window.announced;
    let named = window.candidates.len();
    let mut changed = Vec::new();
    for (n, Marked { role, snap }) in window.candidates.into_iter().enumerate() {
        if budget.spent(n) {
            break;
        }
        let measured = acquire::measure_candidate(&snap);
        slow(ctx.fault.as_deref());
        let Ok(after) = measured else { continue };
        let decision = acquire::decide_candidate(&snap, &after, role);
        // A move across volumes leaves a fresh folder that looks like a creation.
        if decision != Decision::Nothing && !(announced && matches!(decision, Decision::Creation(_))) {
            changed.push((snap, decision, after.folder));
        }
    }
    // Without the instant of its Pre a window cannot tell what was made after it.
    let found = if opened == 0 { Vec::new() } else { read_again(ctx, store, session, w, opened, &inventories, &budget, named)? };
    if changed.is_empty() && found.is_empty() {
        return Ok(());
    }
    let (cwd, dirs) = post_scope(ctx, p, w)?;
    let mut observed: Vec<Observed> = changed
        .into_iter()
        .filter_map(|(snap, decision, folder)| {
            let (holder, ids) = acquire::candidate_chain(&snap, folder).ok()?;
            Some(Observed { snap, decision, holder, ids })
        })
        .collect();
    for finding in found {
        match finding {
            Finding::Zone { child, root, id } => {
                // A folder the command also named is one right and one journal row.
                if observed.iter().any(|o| matches!(&o.decision, Decision::Creation(c) if c.eq_ignore_ascii_case(&child))) {
                    continue;
                }
                let snap = acquire::appeared_snapshot(&child, &root, opened);
                let Ok((holder, ids)) = acquire::candidate_chain(&snap, true) else { continue };
                // The name must still lead to the folder that was listed, on the zone's volume.
                if ids.get(1) != Some(&root) || ids[0].file_id() != id || ids[0].volume_serial() != root.volume_serial() {
                    continue;
                }
                observed.push(Observed { snap, decision: Decision::Creation(child), holder, ids });
            }
            Finding::Cwd { root, child } => {
                let Ok((holder, ids)) = acquire::folder_chain(&root) else { continue };
                observed.push(Observed { snap: acquire::named_snapshot(&child, opened), decision: Decision::Nothing, holder, ids });
            }
        }
    }
    if observed.is_empty() {
        return Ok(());
    }
    apply(ctx, session, &cwd, &dirs, &observed)
}

/// The only folder that appeared in the zone, when it is a plain folder made
/// after the Pre.
fn only_new_folder<'a>(delta: &inventory::Delta<'a>, opened: u64) -> Option<&'a inventory::Entry> {
    let mut folders = delta.appeared.iter().copied().filter(|e| e.attrs & inventory::DIRECTORY != 0);
    let folder = folders.next()?;
    if folders.next().is_some() || folder.attrs & inventory::REPARSE_POINT != 0 || folder.opaque() {
        return None;
    }
    u64::try_from(folder.created).is_ok_and(|c| c >= opened).then_some(folder)
}

/// Reads again the folders the Pre read, within the budget. `done` is how many
/// units of the budget the candidates took. A folder read incompletely at the
/// Pre or the Post, replaced since, or still unread when the budget runs out,
/// decides nothing. A zone grants only if no window of another session lived
/// at the same time as this call, and if no window database replaced since
/// lost such windows. The overlap is judged up to the clock read once the
/// folders are read, rounded up to the next second, so a folder another
/// process makes while they are read is not missed.
#[allow(clippy::too_many_arguments)]
fn read_again(
    ctx: &Context,
    store: &WindowStore,
    session: &str,
    w: &Window,
    opened: u64,
    inventories: &[Inventory],
    budget: &Budget,
    done: usize,
) -> Result<Vec<Finding>, MoiraError> {
    let fault = ctx.fault.as_deref();
    let cap = byte_cap(fault);
    let mut held = 0usize;
    let mut found = Vec::new();
    for (j, inv) in inventories.iter().enumerate() {
        if !inv.complete {
            continue;
        }
        if budget.spent(done + j) {
            break;
        }
        if remote(fault, &inv.root) {
            continue;
        }
        slow_inventory(fault);
        let Ok(root) = path::normalize(&inv.root, Path::new(r"C:\")) else { continue };
        let Ok(after) = inventory::list(&root, Some(budget.deadline()), cap - held) else { continue };
        held += after.bytes;
        let Some(known) = Identity::from_slice(&inv.identity) else { continue };
        let Some(before) = inventory::decode(&inv.blob) else { continue };
        if after.identity != known {
            continue;
        }
        let delta = inventory::diff(&before, &after.entries);
        if inv.zone {
            // Only a generator's folder is granted: a zone row with no shape grants nothing.
            let shaped = |name: &str| {
                inv.name.as_ref().is_some_and(|(prefix, random)| {
                    candidates::NamePattern { prefix: prefix.clone(), random: *random }.matches(name)
                })
            };
            if let Some(folder) = only_new_folder(&delta, opened).filter(|f| shaped(&f.name)) {
                found.push(Finding::Zone {
                    child: root.join_trusted(&folder.name).as_str().to_string(),
                    id: folder.id,
                    root: known,
                });
            }
        }
        if inv.cwd {
            // The journal needs a path: an entry with no readable name is skipped.
            let named = |e: &&&inventory::Entry| !e.opaque();
            if let Some(child) = delta.appeared.iter().find(named).or(delta.changed.iter().find(named)) {
                found.push(Finding::Cwd { root: root.as_str().to_string(), child: root.join_trusted(&child.name).as_str().to_string() });
            }
        }
    }
    if found.iter().any(|f| matches!(f, Finding::Zone { .. })) {
        let until = ctx.now.max(crate::hooks::now()).saturating_add(1);
        let lost = store.lost_since(w.opened_at - windows::TTL)?;
        if lost || store.overlaps_other_session(session, w.opened_at, until)? {
            found.retain(|f| !matches!(f, Finding::Zone { .. }));
        }
    }
    Ok(found)
}

/// A change the disk showed between a Pre and its Post: the file or candidate
/// it concerns, what it gives, and the identities of the folder it sits in
/// (the candidate itself when it is a folder) and of that folder's ancestors.
struct Observed {
    snap: Snapshot,
    decision: Decision,
    holder: WinPath,
    ids: Vec<Identity>,
}

/// What a Post must check before it may write: it names the folder of its Pre,
/// and the main database exists.
fn post_scope(ctx: &Context, p: &Payload, w: &Window) -> Result<(PathBuf, Dirs), MoiraError> {
    let cwd = p.cwd.as_deref().ok_or_else(|| rejected("the Post has no cwd; no right is granted"))?;
    if !crate::input_chain::same_components(cwd, &w.cwd) {
        return Err(rejected("the Post names another folder than its Pre; no right is granted"));
    }
    let cwd = PathBuf::from(acquire::canonical_folder(cwd)?.as_str());

    let dirs = ctx.dirs()?;
    if !dirs.db_file().is_file() {
        return Err(MoiraError::new(Code::Db, "no moira database yet: no right is granted"));
    }
    Ok((cwd, dirs))
}

/// Turns the changes of one Post into the rights they earn and into the
/// renewal of the rights covering them. Nothing is written to the main
/// database before one of the two is known, except the migration of a database
/// older than this binary, which an observed write is enough to start; the
/// session is committed first,
/// and everything goes under the scope the commit returns, in one transaction.
fn apply(ctx: &Context, session: &str, cwd: &Path, dirs: &Dirs, observed: &[Observed]) -> Result<(), MoiraError> {
    let seen = match Registry::open_read_only(&dirs.db_dir) {
        Err(e) if e.is_older_schema() => {
            drop(Registry::open(&dirs.db_dir)?);
            Registry::open_read_only(&dirs.db_dir)?
        }
        seen => seen?,
    };
    seen.check_clock(ctx.now)?;
    let loaded = config::load_read_only(ctx.folders, dirs, &seen)?;
    let policy = loaded.rights;
    let protect = ProtectSet::build(&loaded, &seen, dirs)?;
    let revocations = seen.revocations()?;
    let rights = seen.rights()?;
    let clock_ok = ctx.now >= seen.max_now()?;
    let covered = |o: &Observed, scope: Option<&str>| {
        clock_ok
            && guards::covering_revocation(&revocations, &o.ids, o.holder.as_str(), &|_| false).is_none()
            && rights.iter().any(|r| {
                r.expires_at > ctx.now
                    && o.ids.contains(&r.identity)
                    && scope.is_none_or(|s| r.scope == s)
                    && (policy.renew_grant || r.origin != Origin::Grant)
            })
    };
    let mut any = false;
    for o in observed {
        if acquire::resolve_unit(&o.decision, &loaded, &protect, &revocations)?.is_some() || covered(o, None) {
            any = true;
            break;
        }
    }
    if !any {
        return Ok(());
    }
    // Everything the write below would refuse is refused here, on a read-only
    // connection: the scope is resolved but not recorded, and its repository
    // is protected as it will be once recorded.
    let resolved = scope::resolve_payload(&seen, session, cwd, &ctx.env, &GitProgram::system)?;
    let protect = ProtectSet::build_with(&loaded, &seen, dirs, resolved.unrecorded())?;
    let mut earns = Vec::with_capacity(observed.len());
    for o in observed {
        earns.push(match acquire::resolve_unit(&o.decision, &loaded, &protect, &revocations)? {
            Some(unit) => !seen.rights_of(&unit.identity)?.iter().any(|r| r.scope == resolved.key),
            None => false,
        });
    }
    if !earns.iter().any(|e| *e) && !observed.iter().any(|o| covered(o, Some(&resolved.key))) {
        return Ok(());
    }
    drop(seen);

    let mut registry = Registry::open(&dirs.db_dir)?;
    let mut scope = scope::resolve_payload(&registry, session, cwd, &ctx.env, &GitProgram::system)?;
    scope::commit(&mut registry, &mut scope, ctx.now)?;
    registry.advance_clock(ctx.now)?;
    // Rebuilt after the commit: a repository seen for the first time now protects its root.
    let protect = ProtectSet::build(&loaded, &registry, dirs)?;
    let revocations = registry.revocations()?;
    // The unit is the holder folder or one of its ancestors: its chain is the
    // tail of the holder's. A unit outside it is not granted.
    let mut new_rights: Vec<Option<(Right, usize)>> = Vec::with_capacity(observed.len());
    for (o, earn) in observed.iter().zip(&earns) {
        let unit = if *earn { acquire::resolve_unit(&o.decision, &loaded, &protect, &revocations)? } else { None };
        new_rights.push(unit.and_then(|unit| {
            let from = o.ids.iter().position(|i| *i == unit.identity)?;
            let right = Right {
                identity: unit.identity,
                path: unit.final_path.as_str().to_string(),
                scope: scope.key.clone(),
                origin: Origin::Hook,
                created_at: ctx.now,
                last_seen_at: ctx.now,
                expires_at: ctx.now + policy.duration_secs,
                moved_in_floor: matches!(o.decision, Decision::Creation(_)).then_some(o.snap.opened as i64),
            };
            Some((right, from))
        }));
    }
    let renewals: Vec<Renewal> = observed
        .iter()
        .map(|o| Renewal {
            scope: &scope.key,
            identities: &o.ids,
            path: o.holder.as_str(),
            now: ctx.now,
            duration: policy.duration_secs,
            renew_grant: policy.renew_grant,
        })
        .collect();
    let journals: Vec<Journal> = observed
        .iter()
        .map(|o| Journal { session: Some(session), origin: Origin::Hook, file: &o.snap.target, now: ctx.now })
        .collect();
    let items: Vec<Observation> = observed
        .iter()
        .enumerate()
        .map(|(k, o)| Observation {
            grant: new_rights[k].as_ref().map(|(r, from)| (r, &o.ids[*from..])),
            renewal: Some(&renewals[k]),
            journal: Some(&journals[k]),
        })
        .collect();
    registry.put_and_renew_many(&items)
}

/// `None` when no window was ever opened: there is then nothing to close.
fn existing_store(ctx: &Context) -> Result<Option<WindowStore>, MoiraError> {
    let dirs = ctx.dirs()?;
    if !windows::file_in(&dirs.db_dir).is_file() {
        return Ok(None);
    }
    WindowStore::open_at(&dirs.db_dir, ctx.now).map(Some)
}

#[cfg(all(test, feature = "test-hooks"))]
mod tests {
    use super::*;

    #[test]
    fn a_counted_budget_ignores_the_clock_and_the_plain_one_does_not() {
        let long_ago = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        let counted = Budget::new(Some("hook_budget_spent:3"), long_ago, 0);
        assert!(!counted.spent(2));
        assert!(counted.spent(3));
        assert!(counted.deadline() > Instant::now());
        let clocked = Budget::new(None, long_ago, 0);
        assert!(clocked.spent(0));
        assert!(clocked.deadline() < Instant::now());
    }
}
