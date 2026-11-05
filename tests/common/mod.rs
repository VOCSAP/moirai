//! Shared by the configuration page tests. Every folder a test touches lives
//! under a temporary folder it owns; nothing here reaches the real trash or
//! the real application data.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use moira::caller::{Env, HostPaths, ProcInfo};
use moira::cli::{self, Context, Failure};
use moira::confirm::{Action, Confirmer};
use moira::error::{Code, MoiraError};
use moira::folders::FolderSource;
use moira::identity;
use moira::path;
use moira::paths::Dirs;

pub fn real_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// The operator accepts, in `home` (configuration and database together), the
/// configuration file as it stands.
pub fn accept_config(home: &Path) {
    try_accept_config(home).unwrap();
}

/// Like [`accept_config`]; an invalid configuration cannot be accepted.
pub fn try_accept_config(home: &Path) -> Result<(), MoiraError> {
    let dirs = Dirs {
        config_dir: home.to_path_buf(),
        db_dir: home.to_path_buf(),
    };
    let mut registry = moira::registry::Registry::open(home)?;
    moira::config::accept_locations(&moira::folders::SystemFolders, &dirs, &mut registry, real_now()).map(|_| ())
}

pub fn listing(p: &Path) -> Option<Vec<String>> {
    std::fs::read_dir(p).ok().map(|d| {
        let mut names: Vec<String> = d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    })
}

/// Stops an in-process configuration server from a `Drop`, without ever
/// panicking: a panic there while a failed test unwinds aborts the whole test
/// binary (0xc0000409) and hides the first failure. `stop` is a complete
/// `POST /api/stop` request; it is sent again until the server thread ends, since
/// a server at its connection limit closes a new connection unread. A server
/// still running after the deadline is left to the end of the process.
pub fn stop_server_quietly<T>(port: u16, stop: &[u8], join: std::thread::JoinHandle<T>) {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};
    let until = Instant::now() + Duration::from_secs(10);
    while !join.is_finished() && Instant::now() < until {
        let _ = std::net::TcpStream::connect(("127.0.0.1", port)).and_then(|mut s| {
            s.set_read_timeout(Some(Duration::from_secs(2)))?;
            s.write_all(stop)?;
            s.read_to_end(&mut Vec::new())
        });
        if !join.is_finished() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    if join.is_finished() {
        let _ = join.join();
    }
}

/// The trash a test must never reach: the one at the root of its volume.
pub struct RealTrash {
    path: PathBuf,
    before: Option<Vec<String>>,
}

impl RealTrash {
    pub fn watch(any_path_on_the_volume: &Path) -> RealTrash {
        let letter = any_path_on_the_volume.to_str().unwrap().chars().next().unwrap();
        let path = PathBuf::from(format!("{letter}:\\.moira-trash"));
        RealTrash {
            before: listing(&path),
            path,
        }
    }
}

impl Drop for RealTrash {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert_eq!(listing(&self.path), self.before, "a test touched the trash at the root of the volume");
        }
    }
}

pub struct Sandbox {
    _dir: tempfile::TempDir,
    pub root: PathBuf,
}

pub fn sandbox() -> Sandbox {
    let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
    let resolved = identity::open(&path::normalize(dir.path().to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap();
    let root = PathBuf::from(resolved.final_path.as_str());
    assert!(
        !root.to_string_lossy().contains(','),
        "the sandbox path {} contains a comma; MOIRA_FAULT payloads are split on commas and cannot carry one",
        root.display()
    );
    Sandbox { _dir: dir, root }
}

#[derive(Clone, Default)]
pub struct Fake {
    pub profile: Option<PathBuf>,
    pub app: Option<PathBuf>,
    pub local: Option<PathBuf>,
    pub user_temp: Option<PathBuf>,
    pub process_temp: Option<PathBuf>,
}

fn unavailable() -> MoiraError {
    MoiraError::new(Code::Config, "folder unavailable")
}

impl FolderSource for Fake {
    fn profile(&self) -> Result<PathBuf, MoiraError> {
        self.profile.clone().ok_or_else(unavailable)
    }
    fn app_data(&self) -> Result<PathBuf, MoiraError> {
        self.app.clone().ok_or_else(unavailable)
    }
    fn local_app_data(&self) -> Result<PathBuf, MoiraError> {
        self.local.clone().ok_or_else(unavailable)
    }
    fn user_temp(&self) -> Result<PathBuf, MoiraError> {
        self.user_temp.clone().ok_or_else(unavailable)
    }
    fn process_temp(&self) -> Option<PathBuf> {
        self.process_temp.clone()
    }
}

pub fn fake_hosts() -> HostPaths {
    HostPaths {
        windows_dir: Some(r"C:\Windows".into()),
        git_install: Some(r"C:\Program Files\Git".into()),
        program_files: Some(r"C:\Program Files".into()),
        local_app_data: Some(r"C:\Users\u\AppData\Local".into()),
    }
}

pub struct Allow;

impl Confirmer for Allow {
    fn confirm(&self, _: &Action) -> Result<(), MoiraError> {
        Ok(())
    }
}

pub fn operator_chain() -> Option<Vec<ProcInfo>> {
    let image = |n: &str| match n {
        "explorer.exe" => r"C:\Windows\explorer.exe".to_string(),
        _ => r"C:\Program Files\Git\usr\bin\mintty.exe".to_string(),
    };
    Some(
        ["mintty.exe", "explorer.exe"]
            .iter()
            .enumerate()
            .map(|(i, n)| ProcInfo {
                pid: 500 + i as u32,
                parent: 501 + i as u32,
                exe: n.to_string(),
                image: Some(image(n)),
            })
            .collect(),
    )
}

pub fn tool_chain() -> Option<Vec<ProcInfo>> {
    Some(vec![ProcInfo {
        pid: 500,
        parent: 501,
        exe: "claude.exe".into(),
        image: Some(r"C:\tools\claude.exe".into()),
    }])
}

pub fn plain_env() -> Env {
    let keep = ["PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"];
    Env::from_pairs(std::env::vars().filter(|(k, _)| keep.contains(&k.to_ascii_uppercase().as_str())))
}

pub fn session_env() -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("CLAUDE_CODE_SESSION_ID".into(), "11111111-1111-4111-8111-111111111111".into()));
    Env::from_pairs(pairs)
}

pub fn tool_env() -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("CLAUDECODE".into(), "1".into()));
    Env::from_pairs(pairs)
}

pub fn expect_code(res: Result<String, Failure>, code: Code, exit: u8) -> Failure {
    let f = res.expect_err("a refusal was expected");
    assert_eq!(f.code, exit, "{}", f.stderr);
    assert!(f.stderr.contains(code.as_str()), "{} not in {}", code.as_str(), f.stderr);
    f
}

pub struct World {
    pub fake: Fake,
    pub dirs: Dirs,
    pub sb: Sandbox,
    pub now: i64,
    pub trash_root: PathBuf,
    _real: RealTrash,
}

impl World {
    /// Folders exist, the data folder does not: the first use of a machine.
    pub fn bare() -> World {
        let sb = sandbox();
        let root = sb.root.clone();
        for d in ["profile/.claude", "temp", "app", "local"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let fake = Fake {
            profile: Some(root.join("profile")),
            app: Some(root.join("app")),
            local: Some(root.join("local")),
            user_temp: Some(root.join("temp")),
            process_temp: Some(root.join("temp")),
        };
        let dirs = Dirs {
            config_dir: root.join("cfg"),
            db_dir: root.join("db"),
        };
        World {
            fake,
            dirs,
            trash_root: root.join("trash-root"),
            _real: RealTrash::watch(&root),
            sb,
            now: real_now(),
        }
    }

    /// The first start has run: database and state file exist, no config.toml.
    pub fn new() -> World {
        let w = World::bare();
        moira::startup::start(&w.fake, &w.dirs, w.now).unwrap();
        w
    }

    pub fn root(&self) -> &Path {
        &self.sb.root
    }

    pub fn config_file(&self) -> PathBuf {
        self.dirs.config_file()
    }

    pub fn db_bytes(&self) -> Vec<u8> {
        std::fs::read(self.dirs.db_file()).unwrap()
    }

    pub fn state_bytes(&self) -> Vec<u8> {
        std::fs::read(self.dirs.config_dir.join("state")).unwrap()
    }

    pub fn dir(&self, rel: &str) -> PathBuf {
        let p = self.root().join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    pub fn run_as(&self, env: &Env, chain: &dyn Fn() -> Option<Vec<ProcInfo>>, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let ctx = Context {
            env: env.clone(),
            cwd: self.root().to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now: self.now,
            ancestors: chain,
            hosts: &fake_hosts,
            confirmer: &Allow,
            fault: None,
            trash_root: Some(self.trash_root.clone()),
        };
        cli::run(&args, &ctx)
    }

    /// Runs `f` with a context of this world, as the operator's terminal.
    pub fn with_context<R>(&self, f: impl FnOnce(&Context) -> R) -> R {
        let ctx = Context {
            env: plain_env(),
            cwd: self.root().to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now: self.now,
            ancestors: &operator_chain,
            hosts: &fake_hosts,
            confirmer: &Allow,
            fault: None,
            trash_root: Some(self.trash_root.clone()),
        };
        f(&ctx)
    }

    pub fn run(&self, args: &[&str]) -> Result<String, Failure> {
        self.run_as(&plain_env(), &operator_chain, args)
    }

    pub fn registry(&self) -> moira::registry::Registry {
        moira::registry::Registry::open(&self.dirs.db_dir).unwrap()
    }
}
