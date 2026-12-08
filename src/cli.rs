//! Argument parsing, the operator gate, and the commands that need no module
//! of their own. Everything the process owns (environment, working directory,
//! clock, process chain) comes in through [`Context`].

use std::path::PathBuf;

use crate::caller::{self, Env, ProcInfo};
use crate::config;
use crate::confirm::{Action, Confirmer};
use crate::error::{escape, Code, MoiraError};
use crate::folders::FolderSource;
use crate::paths::Dirs;
use crate::purge::Carry;
use crate::registry::Registry;
use crate::render::{self, PathFormat};
use crate::{doctor, grant, ls, mktemp, observe, purge, rm, scope, startup, trash, ui};

pub const USAGE: &str = "usage: moira mktemp [--in <dir>] [--format win|posix|wsl]\n\
       moira rm [--] <path>...\n\
       moira trash ls [--all] [--json]\n\
       moira trash restore <id>\n\
       moira trash adopt <letter>:\n\
       moira purge\n\
       moira grant <dir> [--repo <path> | --session <uuid>]\n\
       moira forget <scope>\n\
       moira ls [--all] [--json] [--size]\n\
       moira config check | config accept | config ui [--stop]\n\
       moira db init | db migrate | clock reset\n\
       moira hook <event>\n\
       moira doctor [--json]\n\
       moira paths\n\
       moira version | moira --version";

pub struct Context<'a> {
    pub env: Env,
    pub cwd: PathBuf,
    pub folders: &'a dyn FolderSource,
    /// `None` resolves the data folders from `folders` when a command needs them.
    pub dirs: Option<Dirs>,
    pub now: i64,
    pub ancestors: &'a dyn Fn() -> Option<Vec<ProcInfo>>,
    pub hosts: &'a dyn Fn() -> caller::HostPaths,
    pub confirmer: &'a dyn Confirmer,
    /// A named step at which a command must fail, for tests.
    pub fault: Option<String>,
    /// Stands for the trash of its own volume only, for tests.
    pub trash_root: Option<PathBuf>,
}

impl Context<'_> {
    pub fn dirs(&self) -> Result<Dirs, MoiraError> {
        match &self.dirs {
            Some(d) => Ok(d.clone()),
            None => Dirs::resolve(self.folders),
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl Failure {
    /// Exit 1: nothing was done, and the sentence says what to do.
    pub fn refused(subject: &str, e: &MoiraError) -> Failure {
        Failure {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "moira: refused {}: {e}\n",
                if subject.is_empty() { "(empty argument)".to_string() } else { escape(subject) }
            ),
        }
    }

    /// Exit 3: the command failed after it started to act.
    pub fn internal(subject: &str, e: &MoiraError) -> Failure {
        Failure {
            code: 3,
            stdout: String::new(),
            stderr: format!("moira: error {}: {e}\n", escape(subject)),
        }
    }

    pub fn usage(msg: &str) -> Failure {
        Failure {
            code: 2,
            stdout: String::new(),
            stderr: format!("moira: {msg}\n{USAGE}\n"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Mktemp { in_dir: Option<String>, format: PathFormat },
    Rm { operands: Vec<String> },
    Grant { dir: String, session: Option<String>, repo: Option<String> },
    /// The key is checked when the command runs, so a malformed one is a
    /// refusal (exit 1), not a usage error.
    Forget { scope: String },
    Ls { all: bool, json: bool, size: bool },
    TrashLs { all: bool, json: bool },
    TrashRestore { id: String },
    /// `drive` is a letter and a colon, in upper case.
    TrashAdopt { drive: String },
    Purge,
    ConfigCheck,
    ConfigAccept,
    ConfigUi { action: UiAction },
    DbInit,
    DbMigrate,
    ClockReset,
    /// Any arguments parse: an unusable invocation must not exit non-zero,
    /// which Claude Code would read as a decision.
    Hook { event: String },
    Doctor { json: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAction {
    Launch,
    Stop,
    /// Internal: the detached server process the launcher starts.
    Serve,
}

impl Command {
    /// What the operator is shown before typing the code. `grant` shows its
    /// resolved target and scope itself, once its own refusals are behind it.
    fn action(&self) -> Option<Action> {
        let (command, target, scope, effect) = match self {
            Command::DbInit => (
                "db init",
                None,
                None,
                "recreates the vanished database; the rights, scopes and revocations it held are lost",
            ),
            Command::ClockReset => ("clock reset", None, None, "sets the recorded clock maximum to the current time"),
            _ => return None,
        };
        Some(Action {
            command: command.into(),
            target,
            scope,
            effect: effect.into(),
        })
    }

    /// Operator commands and `grant`: never from a tool call. The label is
    /// what a refusal names.
    fn operator_label(&self) -> Option<&str> {
        match self {
            Command::Grant { dir, .. } => Some(dir),
            Command::Forget { scope } => Some(scope),
            Command::TrashRestore { id } => Some(id),
            Command::TrashAdopt { drive } => Some(drive),
            Command::ConfigAccept => Some("config accept"),
            Command::DbInit => Some("db init"),
            Command::ClockReset => Some("clock reset"),
            _ => None,
        }
    }
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    let (name, rest) = args.split_first().ok_or("missing command")?;
    match name.as_str() {
        "mktemp" => {
            let (mut in_dir, mut format) = (None, PathFormat::Win);
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--in" if in_dir.is_none() => in_dir = Some(it.next().ok_or("--in needs a folder")?.clone()),
                    "--format" => {
                        let v = it.next().ok_or("--format needs win, posix or wsl")?;
                        format = PathFormat::parse(v).ok_or("--format takes win, posix or wsl")?;
                    }
                    other => return Err(format!("unexpected argument {}", escape(other))),
                }
            }
            Ok(Command::Mktemp { in_dir, format })
        }
        "rm" => {
            let mut operands = Vec::new();
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                if a == "--" {
                    operands.extend(it.by_ref().cloned());
                } else if a == "--recursive" || (a.starts_with('-') && a.len() > 1 && a[1..].chars().all(|c| "rRfF".contains(c))) {
                    return Err("moira rm is always recursive: -r, -f and --recursive are not accepted".into());
                } else if a.starts_with('-') && a.len() > 1 {
                    return Err(format!("unexpected option {}", escape(a)));
                } else {
                    operands.push(a.clone());
                }
            }
            if operands.is_empty() {
                return Err("rm needs at least one path".into());
            }
            Ok(Command::Rm { operands })
        }
        "grant" => {
            let (mut dir, mut session, mut repo) = (None, None, None);
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--session" if session.is_none() => {
                        let v = it.next().ok_or("--session needs a UUID")?;
                        session = Some(crate::scope::parse_uuid(v).ok_or("--session takes a UUID")?);
                    }
                    "--repo" if repo.is_none() => {
                        repo = Some(it.next().ok_or("--repo needs a path")?.clone());
                    }
                    other if !other.starts_with("--") && dir.is_none() => dir = Some(other.to_string()),
                    other => return Err(format!("unexpected argument {}", escape(other))),
                }
            }
            if session.is_some() && repo.is_some() {
                return Err("--repo and --session exclude each other".into());
            }
            Ok(Command::Grant {
                dir: dir.ok_or("grant needs a folder")?,
                session,
                repo,
            })
        }
        "forget" => match rest {
            [scope] => Ok(Command::Forget { scope: scope.clone() }),
            _ => Err("forget takes one scope key".into()),
        },
        "ls" => {
            let (mut all, mut json, mut size) = (false, false, false);
            for a in rest {
                match a.as_str() {
                    "--all" => all = true,
                    "--json" => json = true,
                    "--size" => size = true,
                    other => return Err(format!("unexpected argument {}", escape(other))),
                }
            }
            Ok(Command::Ls { all, json, size })
        }
        "trash" => match rest.split_first() {
            Some((sub, flags)) if sub == "ls" => {
                let (mut all, mut json) = (false, false);
                for a in flags {
                    match a.as_str() {
                        "--all" => all = true,
                        "--json" => json = true,
                        other => return Err(format!("unexpected argument {}", escape(other))),
                    }
                }
                Ok(Command::TrashLs { all, json })
            }
            Some((sub, [id])) if sub == "restore" => {
                if id.len() == 16 && id.bytes().all(|b| mktemp::ALPHABET.contains(&b)) {
                    Ok(Command::TrashRestore { id: id.clone() })
                } else {
                    Err(format!("{} is not a trash entry id (16 characters of a-z and 2-7)", escape(id)))
                }
            }
            Some((sub, [drive])) if sub == "adopt" => match drive.as_bytes() {
                [letter, b':'] if letter.is_ascii_alphabetic() => Ok(Command::TrashAdopt {
                    drive: drive.to_ascii_uppercase(),
                }),
                _ => Err(format!("{} is not a drive letter and a colon, like C:", escape(drive))),
            },
            _ => Err("trash takes ls, restore <id> or adopt <letter>:".into()),
        },
        "purge" => match rest {
            [] => Ok(Command::Purge),
            [a, ..] => Err(format!("unexpected argument {}", escape(a))),
        },
        "config" => match rest {
            [a] if a == "check" => Ok(Command::ConfigCheck),
            [a] if a == "accept" => Ok(Command::ConfigAccept),
            [a] if a == "ui" => Ok(Command::ConfigUi { action: UiAction::Launch }),
            [a, b] if a == "ui" && b == "--stop" => Ok(Command::ConfigUi { action: UiAction::Stop }),
            [a, b] if a == "ui" && b == "--serve" => Ok(Command::ConfigUi { action: UiAction::Serve }),
            _ => Err("config takes check, accept or ui [--stop]".into()),
        },
        "db" => match rest {
            [a] if a == "init" => Ok(Command::DbInit),
            [a] if a == "migrate" => Ok(Command::DbMigrate),
            _ => Err("db takes init or migrate".into()),
        },
        "clock" => match rest {
            [a] if a == "reset" => Ok(Command::ClockReset),
            _ => Err("clock takes reset".into()),
        },
        "hook" => Ok(Command::Hook {
            event: rest.first().cloned().unwrap_or_default(),
        }),
        "doctor" => match rest {
            [] => Ok(Command::Doctor { json: false }),
            [a] if a == "--json" => Ok(Command::Doctor { json: true }),
            [a, ..] => Err(format!("unexpected argument {}", escape(a))),
        },
        other => Err(format!("unknown command {}", escape(other))),
    }
}

pub fn run(args: &[String], ctx: &Context) -> Result<String, Failure> {
    run_carrying(args, ctx).0
}

/// Like [`run`], and hands back what an `rm` left for the incremental purge.
pub fn run_carrying(args: &[String], ctx: &Context) -> (Result<String, Failure>, Option<Carry>) {
    let mut carry = None;
    let result = dispatch(args, ctx, &mut carry);
    (result, carry)
}

fn dispatch(args: &[String], ctx: &Context, carry: &mut Option<Carry>) -> Result<String, Failure> {
    let cmd = parse(args).map_err(|m| Failure::usage(&m))?;
    if let Some(label) = cmd.operator_label() {
        if caller::is_tool_call_in(&ctx.env, ctx.ancestors, ctx.hosts) {
            return Err(Failure::refused(
                label,
                &MoiraError::new(
                    Code::ToolCall,
                    format!(
                        "this command is for the operator and is refused unless it runs in a terminal started by {} \
                         with no Claude Code process in between; a Claude Code tool call, a `!` command and a \
                         detached or service launch are refused; run it in a separate terminal",
                        caller::OPERATOR_HOSTS.join(", ")
                    ),
                ),
            ));
        }
        if matches!(cmd, Command::ConfigAccept) {
            return config_accept(ctx);
        }
        if let Some(action) = cmd.action() {
            ctx.confirmer.confirm(&action).map_err(|e| Failure::refused(label, &e))?;
        }
    }
    match cmd {
        Command::Mktemp { in_dir, format } => mktemp::run(ctx, in_dir.as_deref(), format),
        Command::Rm { operands } => {
            let (result, kept) = rm::run_carrying(ctx, &operands);
            *carry = kept;
            result
        }
        Command::Grant { dir, session, repo } => grant::run(ctx, &dir, session.as_deref(), repo.as_deref()),
        Command::Forget { scope } => forget(ctx, &scope),
        Command::Ls { all, json, size } => ls::run(ctx, all, json, size),
        Command::TrashLs { all, json } => trash::ls(ctx, all, json),
        Command::TrashRestore { id } => trash::restore(ctx, &id),
        Command::TrashAdopt { drive } => trash::adopt(ctx, &drive),
        Command::Purge => purge::run(ctx),
        Command::ConfigCheck => config_check(ctx),
        Command::ConfigAccept => config_accept(ctx),
        Command::ConfigUi { action } => match action {
            UiAction::Launch => ui::launch(ctx),
            UiAction::Stop => ui::stop(ctx),
            UiAction::Serve => ui::serve_process(ctx),
        },
        Command::DbInit => db_init(ctx),
        Command::DbMigrate => db_migrate(ctx),
        Command::ClockReset => clock_reset(ctx),
        Command::Hook { event } => observe::run(ctx, &event),
        Command::Doctor { json } => doctor::run(ctx, json),
    }
}

fn closed_pipe(e: &std::io::Error) -> bool {
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_NO_DATA: i32 = 232;
    e.kind() == std::io::ErrorKind::BrokenPipe || matches!(e.raw_os_error(), Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA))
}

/// Writes the outcome and returns the exit code. Writing never panics: a
/// reader that went away (`| head`) does not change the code of a command that
/// had already succeeded or failed.
pub fn deliver(out: &mut dyn std::io::Write, err: &mut dyn std::io::Write, result: Result<String, Failure>) -> u8 {
    match result {
        Ok(text) => match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
            Ok(()) => 0,
            Err(e) if closed_pipe(&e) => 0,
            Err(_) => 3,
        },
        Err(f) => {
            let _ = out.write_all(f.stdout.as_bytes()).and_then(|()| out.flush());
            let _ = err.write_all(f.stderr.as_bytes()).and_then(|()| err.flush());
            f.code
        }
    }
}

fn config_check(ctx: &Context) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused("config check", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let registry = open_for_reading(&dirs).map_err(refuse)?;
    let report = config::check(ctx.folders, &dirs, &registry).map_err(refuse)?;
    let out = config::check_text(&report);
    if report.any_changed() {
        let mut f = Failure::refused("config check", &report.refusal());
        f.stdout = out;
        return Err(f);
    }
    Ok(out)
}

fn config_accept(ctx: &Context) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused("config accept", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let mut registry = Registry::open(&dirs.db_dir).map_err(refuse)?;
    let shown = config::preview(ctx.folders, &dirs, &registry).map_err(refuse)?;
    let action = Action {
        command: "config accept".into(),
        target: None,
        scope: None,
        effect: shown.effect.clone(),
    };
    ctx.confirmer.confirm(&action).map_err(refuse)?;
    let cfg = config::accept_shown(ctx.folders, &dirs, &mut registry, ctx.now, &shown).map_err(refuse)?;
    Ok(format!(
        "accepted the identities of {} configured locations and the configuration content\n",
        cfg.locations.len()
    ))
}

fn db_init(ctx: &Context) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused("db init", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    if dirs.db_file().is_file() {
        return Err(refuse(MoiraError::new(
            Code::Db,
            format!("the database {} exists; db init only recreates a vanished one", escape(&dirs.db_file().display().to_string())),
        )));
    }
    Registry::create(&dirs.db_dir).map_err(refuse)?;
    Ok(format!(
        "recreated the database {}; rights, scopes and revocations it held are gone\n",
        escape(&dirs.db_file().display().to_string())
    ))
}

/// Upgrades an older database to this binary's schema and touches nothing else:
/// a current one is left as it is, a newer one is refused.
fn db_migrate(ctx: &Context) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused("db migrate", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    match Registry::open_read_only(&dirs.db_dir) {
        Ok(_) => return Ok(format!("the database is already at schema {}\n", Registry::latest_schema())),
        Err(e) if e.is_older_schema() => {}
        Err(e) => return Err(refuse(e)),
    }
    Registry::open(&dirs.db_dir).map_err(refuse)?;
    Ok(format!("the database is now at schema {}\n", Registry::latest_schema()))
}

/// Shows the operator the scope as the registry holds it, so the key is
/// confirmed only once it is known to name something.
fn forget(ctx: &Context, key: &str) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused(key, &e);
    if !scope::is_key(key) {
        return Err(refuse(MoiraError::new(
            Code::Scope,
            "not a scope key; give it as `moira ls --all` shows it: repo:<48 hex digits> or session:<uuid>, in lower case",
        )));
    }
    let dirs = ctx.dirs().map_err(refuse)?;
    let mut registry = Registry::open(&dirs.db_dir).map_err(refuse)?;
    let held = registry.scope_holdings(key).map_err(refuse)?;
    if held.is_empty() {
        return Err(refuse(MoiraError::new(
            Code::Scope,
            format!("{} is not a scope the registry holds", escape(key)),
        )));
    }
    let row = registry.scopes().map_err(refuse)?.into_iter().find(|s| s.scope == key);
    let root = row.as_ref().and_then(|s| s.main_root.as_ref()).map(|(_, p)| p.clone());
    let common = row.as_ref().and_then(|s| s.common_dir.as_ref()).map(|(_, p)| p.clone());
    let mut effect = format!(
        "retires the scope and deletes its {} right(s), {} revocation(s) and {} session(s)",
        held.rights, held.revocations, held.sessions
    );
    if let Some(p) = &common {
        effect.push_str(&format!("; the protection of its git common dir {p}"));
        effect.push_str(if root.is_some() { " and of its main repository root ends" } else { " ends" });
    }
    let shown = Action {
        command: "forget".into(),
        target: root,
        scope: Some(key.to_string()),
        effect,
    };
    ctx.confirmer.confirm(&shown).map_err(refuse)?;

    let gone = registry.forget_scope(key).map_err(refuse)?;
    Ok(format!(
        "forgot {}: {} scope row(s), {} session(s), {} right(s), {} revocation(s)\n",
        escape(key),
        gone.scope_rows,
        gone.sessions,
        gone.rights,
        gone.revocations
    ))
}

fn clock_reset(ctx: &Context) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused("clock reset", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let mut registry = Registry::open(&dirs.db_dir).map_err(refuse)?;
    let duration = config::load_read_only(ctx.folders, &dirs, &registry).map_err(refuse)?.rights.duration_secs;
    registry.reset_clock(ctx.now, duration).map_err(refuse)?;
    Ok(format!("clock maximum reset to {}\n", render::iso_utc(ctx.now)))
}

/// For the read-only commands. A machine where moira never ran has no database
/// and no configuration folder: that is not a database that disappeared.
pub(crate) fn open_for_reading(dirs: &Dirs) -> Result<Registry, MoiraError> {
    if !dirs.db_file().is_file() && !dirs.config_dir.exists() {
        return Err(MoiraError::new(Code::Db, "no moira database yet: nothing has been recorded"));
    }
    Registry::open_read_only(&dirs.db_dir)
}

/// Opens the database and loads the configuration, then checks the clock.
pub(crate) fn started(ctx: &Context, subject: &str) -> Result<(startup::Started, Dirs), Failure> {
    let refuse = |e: MoiraError| Failure::refused(subject, &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let st = startup::start(ctx.folders, &dirs, ctx.now).map_err(refuse)?;
    st.registry.check_clock(ctx.now).map_err(refuse)?;
    Ok((st, dirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, String> {
        parse(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn rm_takes_operands_and_double_dash_ends_the_options() {
        assert_eq!(p(&["rm", "a", "b"]).unwrap(), Command::Rm { operands: vec!["a".into(), "b".into()] });
        assert_eq!(p(&["rm", "--", "-r", "b"]).unwrap(), Command::Rm { operands: vec!["-r".into(), "b".into()] });
    }

    #[test]
    fn rm_refuses_recursive_force_and_unknown_options_and_no_operand() {
        for flag in ["-r", "-f", "-rf", "--recursive"] {
            assert!(p(&["rm", flag, "a"]).unwrap_err().contains("always recursive"), "{flag}");
        }
        assert!(p(&["rm", "--x", "a"]).is_err());
        assert!(p(&["rm"]).is_err());
        assert!(p(&["rm", "--"]).is_err());
    }

    #[test]
    fn mktemp_takes_an_optional_folder_and_format() {
        assert_eq!(p(&["mktemp"]).unwrap(), Command::Mktemp { in_dir: None, format: PathFormat::Win });
        assert_eq!(
            p(&["mktemp", "--in", "C:\\x", "--format", "wsl"]).unwrap(),
            Command::Mktemp {
                in_dir: Some("C:\\x".into()),
                format: PathFormat::Wsl
            }
        );
    }

    #[test]
    fn unknown_formats_options_and_commands_are_usage_errors() {
        for bad in [
            &["mktemp", "--format", "dos"][..],
            &["mktemp", "--in"],
            &["mktemp", "--in", "a", "--in", "b"],
            &["mktemp", "extra"],
            &["grant"],
            &["grant", "a", "b"],
            &["grant", "a", "--session", "not-a-uuid"],
            &["grant", "a", "--repo"],
            &["grant", "a", "--repo", "b", "--repo", "c"],
            &["ls", "--nope"],
            &["config"],
            &["config", "wipe"],
            &["db"],
            &["clock", "set"],
            &["rm"],
            &[],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn session_is_normalized_to_lower_case() {
        let c = p(&["grant", "C:\\x", "--session", "24E293C9-583C-4C8D-BFA3-6F2EB222DA33"]).unwrap();
        assert_eq!(
            c,
            Command::Grant {
                dir: "C:\\x".into(),
                session: Some("24e293c9-583c-4c8d-bfa3-6f2eb222da33".into()),
                repo: None
            }
        );
    }

    #[test]
    fn only_grant_and_the_operator_commands_carry_an_operator_label() {
        assert!(p(&["grant", "C:\\x"]).unwrap().operator_label().is_some());
        for c in [&["config", "accept"][..], &["db", "init"], &["clock", "reset"]] {
            assert!(p(c).unwrap().operator_label().is_some(), "{c:?}");
        }
        for c in [&["mktemp"][..], &["ls"], &["config", "check"]] {
            assert!(p(c).unwrap().operator_label().is_none(), "{c:?}");
        }
    }

    #[test]
    fn forget_takes_one_operand_as_typed_and_is_an_operator_command() {
        assert_eq!(p(&["forget", "Repo:X"]).unwrap(), Command::Forget { scope: "Repo:X".into() });
        assert_eq!(p(&["forget", "session:x"]).unwrap().operator_label(), Some("session:x"));
        assert!(p(&["forget"]).is_err() && p(&["forget", "a", "b"]).is_err());
        assert!(USAGE.contains("moira forget <scope>"));
    }

    #[test]
    fn ls_takes_all_json_and_size_in_any_order() {
        assert_eq!(p(&["ls"]).unwrap(), Command::Ls { all: false, json: false, size: false });
        assert_eq!(p(&["ls", "--size", "--json", "--all"]).unwrap(), Command::Ls { all: true, json: true, size: true });
        assert!(USAGE.contains("moira ls [--all] [--json] [--size]"));
    }

    #[test]
    fn trash_ls_takes_flags_and_restore_takes_one_well_formed_id() {
        assert_eq!(p(&["trash", "ls"]).unwrap(), Command::TrashLs { all: false, json: false });
        assert_eq!(p(&["trash", "ls", "--json", "--all"]).unwrap(), Command::TrashLs { all: true, json: true });
        assert_eq!(
            p(&["trash", "restore", "abcdefghijklmnop"]).unwrap(),
            Command::TrashRestore {
                id: "abcdefghijklmnop".into()
            }
        );
        for bad in [
            &["trash"][..],
            &["trash", "ls", "x"],
            &["trash", "restore"],
            &["trash", "restore", "abcdefghijklmno"],
            &["trash", "restore", "abcdefghijklmnop1"],
            &["trash", "restore", "ABCDEFGHIJKLMNOP"],
            &["trash", "restore", "abcdefghijklmnop", "abcdefghijklmnop"],
            &["trash", "purge"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hook_takes_any_arguments_and_is_no_operator_command() {
        for args in [&["hook"][..], &["hook", "PreToolUse"], &["hook", "x", "y", "--z"]] {
            let cmd = p(args).unwrap();
            assert!(matches!(cmd, Command::Hook { .. }), "{args:?}");
            assert!(cmd.operator_label().is_none(), "{args:?}");
        }
        assert_eq!(p(&["hook", "Stop"]), Ok(Command::Hook { event: "Stop".into() }));
        assert_eq!(p(&["hook"]), Ok(Command::Hook { event: String::new() }));
    }

    #[test]
    fn trash_restore_is_an_operator_command_and_trash_ls_is_not() {
        assert!(p(&["trash", "restore", "abcdefghijklmnop"]).unwrap().operator_label().is_some());
        assert!(p(&["trash", "ls"]).unwrap().operator_label().is_none());
        assert!(USAGE.contains("trash restore") && USAGE.contains("trash ls"));
    }

    #[test]
    fn purge_takes_nothing_and_is_no_operator_command_while_trash_adopt_is_one() {
        assert_eq!(p(&["purge"]).unwrap(), Command::Purge);
        assert!(p(&["purge"]).unwrap().operator_label().is_none());
        assert!(p(&["purge", "x"]).is_err());
        assert_eq!(p(&["trash", "adopt", "d:"]).unwrap(), Command::TrashAdopt { drive: "D:".into() });
        assert_eq!(p(&["trash", "adopt", "D:"]).unwrap().operator_label(), Some("D:"));
        for bad in [&["trash", "adopt"][..], &["trash", "adopt", "D"], &["trash", "adopt", "D:\\"], &["trash", "adopt", "1:"]] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("moira purge") && USAGE.contains("moira trash adopt <letter>:"));
    }

    struct Broken(std::io::ErrorKind);
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(self.0.into())
        }
    }

    fn failure(code: u8) -> Failure {
        Failure {
            code,
            stdout: "o".into(),
            stderr: "e".into(),
        }
    }

    #[test]
    fn a_closed_pipe_keeps_the_exit_code_of_the_command() {
        let broken = || Broken(std::io::ErrorKind::BrokenPipe);
        assert_eq!(deliver(&mut broken(), &mut broken(), Ok("text".into())), 0);
        assert_eq!(deliver(&mut broken(), &mut broken(), Err(failure(1))), 1);
        assert_eq!(deliver(&mut broken(), &mut broken(), Err(failure(3))), 3);
    }

    #[test]
    fn a_write_error_other_than_a_closed_pipe_fails_a_successful_command() {
        let denied = || Broken(std::io::ErrorKind::PermissionDenied);
        assert_eq!(deliver(&mut denied(), &mut denied(), Ok("text".into())), 3);
    }

    #[test]
    fn delivery_writes_both_streams() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(deliver(&mut out, &mut err, Err(failure(2))), 2);
        assert_eq!((out.as_slice(), err.as_slice()), (b"o".as_slice(), b"e".as_slice()));
    }

}
