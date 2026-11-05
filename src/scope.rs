//! The scope of a caller: the repository it works in, or its session.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::ancestry;
use crate::caller::Env;
use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Identity, Kind};
use crate::input_chain;
use crate::path;
use crate::registry::{Registry, ScopeRow, Session};

fn scope_err(msg: impl Into<String>) -> MoiraError {
    MoiraError::new(Code::Scope, msg)
}

/// The caller's scope and what a writing command must record for it.
#[derive(Debug, Clone)]
pub struct Scope {
    pub key: String,
    /// Read from the sessions table: a call of this session already fixed it.
    pub from_record: bool,
    record: Record,
}

#[derive(Debug, Clone, Default)]
struct Record {
    session: Option<String>,
    row: Option<ScopeRow>,
}

impl Scope {
    /// `session:<uuid>` for an explicit `--session`; nothing to record.
    pub fn for_session(id: &str) -> Result<Scope, MoiraError> {
        let id = parse_uuid(id).ok_or_else(|| scope_err("a session id is a UUID"))?;
        Ok(Scope {
            key: format!("session:{id}"),
            from_record: false,
            record: Record::default(),
        })
    }

    pub fn is_session(&self) -> bool {
        self.key.starts_with("session:")
    }

    /// The repository row that [`commit`] would record, while it is not recorded.
    pub fn unrecorded(&self) -> Option<&ScopeRow> {
        self.record.row.as_ref()
    }
}

/// Lower-cased canonical form of a UUID, `None` for anything else.
pub fn parse_uuid(s: &str) -> Option<String> {
    let groups: Vec<&str> = s.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    let ok = groups.len() == 5
        && groups.iter().zip(lens).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then(|| s.to_ascii_lowercase())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The scope key of a repository: its common git directory, by identity.
pub fn repo_key(common_dir: &Identity) -> String {
    format!("repo:{}", hex(&common_dir.to_bytes()))
}

/// Whether `s` is a scope key in the exact form the registry stores: no
/// case folding, no surrounding spaces.
pub fn is_key(s: &str) -> bool {
    match s.split_once(':') {
        Some(("repo", h)) => h.len() == 48 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        Some(("session", id)) => parse_uuid(id).as_deref() == Some(id),
        _ => false,
    }
}

/// Reads only; `commit` writes. With a session id (`CLAUDE_CODE_SESSION_ID`) a
/// recorded scope is returned without touching git or the file system, so
/// a `cd` into another repository keeps the scope of the first call. Without
/// one, the working directory decides on every call.
pub fn resolve(registry: &Registry, cwd: &Path, env: &Env) -> Result<Scope, MoiraError> {
    resolve_with(registry, cwd, env, &GitProgram::system)
}

/// Git as moira runs it: the executable found through the registry, never
/// through the caller's `PATH`, and a fixed `PATH` of its own.
#[derive(Debug, Clone)]
pub struct GitProgram {
    pub exe: PathBuf,
    pub path: String,
}

impl GitProgram {
    pub fn system() -> Result<GitProgram, MoiraError> {
        let install = crate::caller::git_install_dir()
            .ok_or_else(|| scope_err("Git for Windows is not installed (no InstallPath in the registry); the scope cannot be resolved"))?;
        let exe = Path::new(&install).join("cmd").join("git.exe");
        if !exe.is_file() {
            return Err(scope_err(format!("{} does not exist; the scope cannot be resolved", escape(&exe.display().to_string()))));
        }
        let system = crate::caller::windows_directory()
            .ok_or_else(|| scope_err("the Windows folder cannot be read; the scope cannot be resolved"))?;
        let path = format!("{system}\\System32;{}", exe.parent().map(|p| p.display().to_string()).unwrap_or_default());
        Ok(GitProgram { exe, path })
    }
}

/// `git` is looked up only once a `.git` has been found.
pub fn resolve_with(
    registry: &Registry,
    cwd: &Path,
    env: &Env,
    git: &dyn Fn() -> Result<GitProgram, MoiraError>,
) -> Result<Scope, MoiraError> {
    let session = session_id(env)?;
    if let Some(id) = &session {
        if let Some(recorded) = registry.session(id)? {
            return Ok(Scope {
                key: recorded.scope,
                from_record: true,
                record: Record::default(),
            });
        }
    }
    match (from_cwd(cwd, env, git)?, session) {
        (Some((key, row)), session) => Ok(Scope {
            key,
            from_record: false,
            record: Record {
                session,
                row: Some(row),
            },
        }),
        (None, Some(id)) => Ok(Scope {
            key: format!("session:{id}"),
            from_record: false,
            record: Record {
                session: Some(id),
                row: None,
            },
        }),
        (None, None) => Err(scope_err(format!(
            "no scope: the working directory {} is not in a git repository and the call has no session id; \
             run from the repository the agents work in (their `moira ls` prints the scope), \
             or, for grant, name it with `--repo <repository>` or `--session <uuid>`",
            escape(&cwd.display().to_string())
        ))),
    }
}

/// The scope of the repository containing `at`, resolved as a working
/// directory is; never a session. `None` outside any repository.
pub fn for_repo(
    at: &Path,
    env: &Env,
    git: &dyn Fn() -> Result<GitProgram, MoiraError>,
) -> Result<Scope, MoiraError> {
    match from_cwd(at, env, git)? {
        Some((key, row)) => Ok(Scope {
            key,
            from_record: false,
            record: Record { session: None, row: Some(row) },
        }),
        None => Err(scope_err(format!(
            "no scope: {} is not in a git repository",
            escape(&at.display().to_string())
        ))),
    }
}

/// Records the scope and the session. When two first calls of one session race,
/// the first recorded scope wins and replaces the one resolved here.
pub fn commit(registry: &mut Registry, scope: &mut Scope, now: i64) -> Result<(), MoiraError> {
    if let Some(mut row) = scope.record.row.take() {
        row.last_seen_at = now;
        registry.put_scope(&row)?;
    }
    if let Some(id) = scope.record.session.take() {
        let won = registry.adopt_session(&Session {
            session_id: id,
            scope: scope.key.clone(),
            resolved_at: now,
        })?;
        scope.key = won.scope;
    }
    Ok(())
}

/// The session id a hook payload names, in canonical form.
pub fn payload_session(session_id: &str) -> Result<String, MoiraError> {
    parse_uuid(session_id).ok_or_else(|| scope_err("the payload session_id is not a UUID; the session cannot be scoped"))
}

/// A payload working directory is trusted only when it is an absolute path to
/// a folder that exists.
pub fn payload_cwd(cwd: &Path) -> Result<(), MoiraError> {
    if !cwd.is_absolute() {
        return Err(scope_err("the payload cwd is not an absolute path"));
    }
    if !cwd.is_dir() {
        return Err(scope_err("the payload cwd is not an existing folder"));
    }
    Ok(())
}

/// The scope `moira rm` resolves for a call whose environment says
/// `CLAUDE_CODE_SESSION_ID=<session_id>` and whose working directory is `cwd`.
/// Session and folder come from the payload only; `env` is the hook process's
/// environment, kept for git because `rm` hands git its whole environment
/// (`USERPROFILE` decides which global configuration, hence which
/// `safe.directory`, git reads). Reads only; [`commit`] records it.
pub fn resolve_payload(
    registry: &Registry,
    session_id: &str,
    cwd: &Path,
    env: &Env,
    git: &dyn Fn() -> Result<GitProgram, MoiraError>,
) -> Result<Scope, MoiraError> {
    let session = payload_session(session_id)?;
    payload_cwd(cwd)?;
    let env = Env::from_pairs(
        env.iter()
            .filter(|(k, _)| *k != "CLAUDE_CODE_SESSION_ID")
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .chain([("CLAUDE_CODE_SESSION_ID".to_string(), session)]),
    );
    resolve_with(registry, cwd, &env, git)
}

fn session_id(env: &Env) -> Result<Option<String>, MoiraError> {
    match env.get("CLAUDE_CODE_SESSION_ID") {
        None => Ok(None),
        Some(v) => parse_uuid(v)
            .map(Some)
            .ok_or_else(|| scope_err("CLAUDE_CODE_SESSION_ID is not a UUID; the session cannot be scoped")),
    }
}

/// `None` outside any repository, decided natively before git is ever started.
fn from_cwd(
    cwd: &Path,
    env: &Env,
    program: &dyn Fn() -> Result<GitProgram, MoiraError>,
) -> Result<Option<(String, ScopeRow)>, MoiraError> {
    if !cwd.is_absolute() {
        return Err(scope_err("the working directory is not an absolute path"));
    }
    let Some(top) = find_git_dir(cwd)? else {
        return Ok(None);
    };
    let program = program()?;
    let git = |env: &Env, cwd: &Path, args: &[&str]| run_git(&program, env, cwd, args);
    let shown = escape(&top.display().to_string());
    let fail = |what: &str| scope_err(format!("{what} in the repository at {shown}"));

    let common = git(env, cwd, &["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .map_err(|e| fail(&format!("git could not name the common git directory: {e}")))?;
    let common = open_dir(line(&common).ok_or_else(|| fail("git named no common git directory"))?, cwd)?;

    let listing = git(env, cwd, &["worktree", "list", "--porcelain", "-z"])
        .map_err(|e| fail(&format!("git could not list the worktrees: {e}")))?;
    let main_root = match main_worktree(&listing).map_err(|e| fail(&e))? {
        Some(p) => {
            let r = open_dir(&p, cwd)?;
            Some((r.0, r.1))
        }
        None => None,
    };

    // A `.git` file may name any repository; the working tree that holds it
    // must be one the repository itself lists.
    // Inside the git directory itself there is no working tree to name, and
    // the directory is the repository's own whatever file pointed here.
    if !cwd_is_inside(cwd, &common.0)? {
        let toplevel = git(env, cwd, &["rev-parse", "--show-toplevel"])
            .map_err(|e| fail(&format!("git could not name the working tree: {e}")))?;
        let toplevel = open_dir(line(&toplevel).ok_or_else(|| fail("git named no working tree"))?, cwd)?;
        let listed = worktree_paths(&listing)
            .iter()
            .filter_map(|p| open_dir(p, cwd).ok())
            .any(|(id, _)| id == toplevel.0);
        if !listed {
            return Err(fail(&format!(
                "the working tree {} is not among the worktrees of the repository its .git names",
                escape(&toplevel.1)
            )));
        }
    }

    let key = repo_key(&common.0);
    let row = ScopeRow {
        scope: key.clone(),
        main_root,
        common_dir: Some((common.0, common.1)),
        last_seen_at: 0,
    };
    Ok(Some((key, row)))
}

/// The nearest ancestor holding a `.git`, as directory or as file (worktree).
/// Any error other than absence refuses: it is never read as "no repository".
fn find_git_dir(cwd: &Path) -> Result<Option<PathBuf>, MoiraError> {
    find_git_dir_with(cwd, &|p| std::fs::symlink_metadata(p).map(|_| ()))
}

fn find_git_dir_with(
    cwd: &Path,
    probe: &dyn Fn(&Path) -> std::io::Result<()>,
) -> Result<Option<PathBuf>, MoiraError> {
    for dir in cwd.ancestors() {
        match probe(&dir.join(".git")) {
            Ok(_) => return Ok(Some(dir.to_path_buf())),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(scope_err(format!(
                    "cannot examine {}: {e}",
                    escape(&dir.join(".git").display().to_string())
                )))
            }
        }
    }
    Ok(None)
}

/// No `GIT_*` variable reaches git, so `GIT_DIR` and friends cannot name another
/// repository. Output is decoded as strict UTF-8; every failure is an error.
fn run_git(program: &GitProgram, env: &Env, cwd: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(&program.exe);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in env.iter() {
        if !k.starts_with("GIT_") && k != "LC_ALL" && k != "PATH" {
            cmd.env(k, v);
        }
    }
    cmd.env("PATH", &program.path).env("LC_ALL", "C").env("GIT_TERMINAL_PROMPT", "0");
    let out = cmd.output().map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        return Err(format!("git exited with {}", out.status));
    }
    String::from_utf8(out.stdout).map_err(|_| "git printed text that is not valid UTF-8".to_string())
}

fn line(out: &str) -> Option<&str> {
    let l = out.strip_suffix('\n').unwrap_or(out);
    let l = l.strip_suffix('\r').unwrap_or(l);
    (!l.is_empty() && !l.contains('\n')).then_some(l)
}

/// `worktree list --porcelain -z` is NUL-terminated attributes, a record ending
/// with an empty one. The first record is the main worktree; a bare repository
/// has no working tree to protect.
fn main_worktree(listing: &str) -> Result<Option<String>, String> {
    let mut fields = listing.split('\0');
    let first = fields.next().and_then(|f| f.strip_prefix("worktree ")).ok_or("git listed no main worktree")?;
    if first.is_empty() {
        return Err("git listed an empty main worktree path".into());
    }
    let bare = fields.take_while(|f| !f.is_empty()).any(|f| f == "bare");
    Ok((!bare).then(|| first.to_string()))
}

/// `cwd` is the folder `dir` names or lies below it, decided by identity.
pub(crate) fn cwd_is_inside(cwd: &Path, dir: &Identity) -> Result<bool, MoiraError> {
    let text = cwd.to_str().ok_or_else(|| scope_err("the working directory is not valid UTF-8"))?;
    let here = identity::open_following(&path::normalize(text, cwd).map_err(MoiraError::from)?)?;
    Ok(here.identity == *dir || ancestry::chain(&here.final_path)?.iter().any(|a| a.identity == *dir))
}

fn worktree_paths(listing: &str) -> Vec<String> {
    listing
        .split('\0')
        .filter_map(|f| f.strip_prefix("worktree "))
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

fn open_dir(text: &str, cwd: &Path) -> Result<(Identity, String), MoiraError> {
    let wp = path::normalize(text, cwd).map_err(MoiraError::from)?;
    input_chain::check(&wp)?;
    let r = identity::open(&wp)?;
    if r.kind != Kind::Directory {
        return Err(scope_err(format!("{} is not a plain directory", escape(wp.as_str()))));
    }
    Ok((r.identity, r.final_path.as_str().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_is_accepted_in_canonical_form_and_lower_cased() {
        let id = "24E293C9-583c-4c8d-bfa3-6f2eb222da33";
        assert_eq!(parse_uuid(id).as_deref(), Some("24e293c9-583c-4c8d-bfa3-6f2eb222da33"));
    }

    #[test]
    fn anything_but_a_uuid_is_refused() {
        for bad in ["", "abc", "24e293c9583c4c8dbfa36f2eb222da33", "24e293c9-583c-4c8d-bfa3-6f2eb222da3g", "../x"] {
            assert!(parse_uuid(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_main_worktree_is_the_first_record() {
        let l = "worktree C:/w/main\0HEAD abc\0branch refs/heads/main\0\0worktree C:/w/wt\0HEAD def\0detached\0\0";
        assert_eq!(main_worktree(l).unwrap().as_deref(), Some("C:/w/main"));
    }

    #[test]
    fn a_path_with_spaces_and_a_newline_survives_the_nul_separated_form() {
        let l = "worktree C:/my repo/a\nb\0HEAD abc\0\0";
        assert_eq!(main_worktree(l).unwrap().as_deref(), Some("C:/my repo/a\nb"));
    }

    #[test]
    fn a_bare_main_repository_has_no_root_to_protect() {
        assert_eq!(main_worktree("worktree C:/w/bare.git\0bare\0\0").unwrap(), None);
    }

    #[test]
    fn a_listing_without_a_worktree_record_is_refused() {
        assert!(main_worktree("").is_err());
        assert!(main_worktree("HEAD abc\0\0").is_err());
        assert!(main_worktree("worktree \0\0").is_err());
    }

    #[test]
    fn an_access_error_on_dot_git_is_a_refusal_not_an_absence() {
        let denied = |_: &Path| Err(std::io::Error::from(ErrorKind::PermissionDenied));
        let err = find_git_dir_with(Path::new(r"C:\a\b"), &denied).unwrap_err();
        assert_eq!(err.code(), Code::Scope);
    }

    #[test]
    fn a_missing_dot_git_everywhere_is_an_absence_and_the_nearest_one_wins() {
        let missing = |_: &Path| Err(std::io::Error::from(ErrorKind::NotFound));
        assert_eq!(find_git_dir_with(Path::new(r"C:\a\b"), &missing).unwrap(), None);
        let at_a = |p: &Path| if p == Path::new(r"C:\a\.git") { Ok(()) } else { Err(std::io::Error::from(ErrorKind::NotFound)) };
        assert_eq!(find_git_dir_with(Path::new(r"C:\a\b"), &at_a).unwrap(), Some(PathBuf::from(r"C:\a")));
    }

    #[test]
    fn an_empty_or_malformed_session_id_is_an_error_and_a_missing_one_is_not() {
        for bad in ["", "x"] {
            let env = Env::from_pairs([("CLAUDE_CODE_SESSION_ID", bad)]);
            assert_eq!(session_id(&env).unwrap_err().code(), Code::Scope, "{bad:?}");
        }
        assert_eq!(session_id(&Env::default()).unwrap(), None);
    }

    #[test]
    fn open_dir_refuses_a_junction_and_a_file_and_accepts_a_folder() {
        let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let root = PathBuf::from(
            identity::open(&path::normalize(d.path().to_str().unwrap(), Path::new(r"C:\")).unwrap())
                .unwrap()
                .final_path
                .as_str(),
        );
        std::fs::create_dir(root.join("real")).unwrap();
        std::fs::write(root.join("file"), "x").unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(root.join("link"))
            .arg(root.join("real"))
            .output()
            .unwrap();
        assert!(made.status.success());
        let open = |p: PathBuf| open_dir(p.to_str().unwrap(), &root);
        assert!(open(root.join("real")).is_ok());
        assert!(open(root.join("link")).is_err());
        assert_eq!(open(root.join("file")).unwrap_err().code(), Code::Scope);
    }

    #[test]
    fn git_output_is_one_line_without_its_terminator() {
        assert_eq!(line("C:/x/.git\n"), Some("C:/x/.git"));
        assert_eq!(line("C:/x/.git\r\n"), Some("C:/x/.git"));
        assert_eq!(line("a\nb\n"), None);
        assert_eq!(line("\n"), None);
    }
}
