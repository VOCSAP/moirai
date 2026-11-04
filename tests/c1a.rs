//! `moira hook` for Bash and PowerShell calls: the folders a command names are
//! looked at before and after the call, and a right is granted or renewed only
//! for what moira measured on the disk between the two. The harness creates the
//! folders itself between the Pre and the Post; no command of a payload is ever
//! run. The binary tests run with a cleared environment and the test
//! redirections, on folders under a fresh temporary folder they own.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{JournalRow, Origin, Registry, Right};
use moira::windows::{self, State, WindowStore};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
const DAY: i64 = 86_400;
const COUNTED_BUDGET: &str = "hook_budget_spent:1000000";
const REAL_CLOCK: &str = "incremental_unbounded";

struct Rig {
    sb: Sandbox,
    home: PathBuf,
    _real: RealTrash,
}

fn mk(p: &Path) -> PathBuf {
    std::fs::create_dir_all(p).unwrap();
    p.to_path_buf()
}

fn put(p: &Path, content: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn id_of(p: &Path) -> Identity {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap().identity
}

fn quiet(out: &Output) -> Vec<String> {
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    String::from_utf8_lossy(&out.stderr).lines().map(str::to_string).collect()
}

fn silent(out: &Output) {
    assert_eq!(quiet(out), Vec::<String>::new());
}

fn one_line(out: &Output) {
    let lines = quiet(out);
    assert_eq!(lines.len(), 1, "{lines:?}");
}

/// `C:\a\b` as Git Bash writes it.
fn msys(p: &Path) -> String {
    let s = p.to_str().unwrap().replace('\\', "/");
    format!("/{}{}", s[..1].to_ascii_lowercase(), &s[2..])
}

fn slashes(p: &Path) -> String {
    p.to_str().unwrap().replace('\\', "/")
}

impl Rig {
    /// A main database and a configuration with a `touched` location, a
    /// `created` one and a `protected` one. Elsewhere the default is `created`.
    fn new() -> Rig {
        let sb = sandbox();
        let rig = Rig { home: sb.root.join("home"), _real: RealTrash::watch(&sb.root), sb };
        Registry::create(&rig.home).unwrap();
        for d in ["touch", "created", "prot", "plain", "tz"] {
            mk(&rig.sb.root.join(d));
        }
        let at = |d: &str| rig.sb.root.join(d).display().to_string();
        std::fs::write(
            rig.home.join("config.toml"),
            format!(
                "schema = 1\n\
                 [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"none\"\n\
                 [[location]]\npath = '{}'\nmode = \"protected\"\napplies = \"tree\"\n\
                 [default]\nmode = \"created\"\ntrash = \"none\"\n",
                at("touch"),
                at("created"),
                at("prot")
            ),
        )
        .unwrap();
        common::accept_config(&rig.home);
        rig
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.sb.root.join(rel.replace('/', "\\"))
    }

    fn command(&self, extra: &[(&str, String)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("MOIRA_TEST", "1")
            .env("MOIRA_HOME", &self.home)
            .env("MOIRA_TRASH_ROOT", self.sb.root.join("trash-root"))
            .env("MOIRA_FAULT", "incremental_unbounded")
            .env("MOIRA_NOW", real_now().to_string());
        for (k, v) in extra {
            c.env(k, v);
        }
        c
    }

    fn run(&self, c: &mut Command, stdin: Vec<u8>) -> Output {
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        std::thread::spawn(move || {
            use std::io::Write;
            let _ = pipe.write_all(&stdin);
        });
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        rx.recv_timeout(Duration::from_secs(120)).expect("the process ended").unwrap()
    }

    /// A hook call whose budget only a count can spend; `extra` may replace the fault.
    fn hook_command(&self, extra: &[(&str, String)]) -> Command {
        let mut c = self.command(&[("MOIRA_FAULT", COUNTED_BUDGET.to_string())]);
        for (k, v) in extra {
            c.env(k, v);
        }
        c
    }

    fn send_with(&self, extra: &[(&str, String)], event: &str, payload: &Value) -> Output {
        let mut c = self.hook_command(extra);
        c.args(["hook", event]);
        self.run(&mut c, serde_json::to_vec(payload).unwrap())
    }

    fn send(&self, event: &str, payload: &Value) -> Output {
        self.send_with(&[], event, payload)
    }

    fn payload(&self, event: &str, tool: &str, id: &str, cwd: &Path, command: &str) -> Value {
        let mut p = json!({
            "hook_event_name": event,
            "session_id": S1,
            "cwd": cwd.to_str(),
            "tool_name": tool,
            "tool_use_id": id,
            "tool_input": {"command": command},
        });
        if event == "PostToolUse" {
            p["tool_response"] = json!({"stdout": "", "stderr": "", "interrupted": false});
        }
        p
    }

    /// Pre, the effect the command would have, Post; every output is silent.
    fn call(&self, tool: &str, id: &str, cwd: &Path, command: &str, effect: impl FnOnce()) {
        self.call_with(&[], tool, id, cwd, command, effect);
    }

    fn call_with(&self, extra: &[(&str, String)], tool: &str, id: &str, cwd: &Path, command: &str, effect: impl FnOnce()) {
        silent(&self.send_with(extra, "PreToolUse", &self.payload("PreToolUse", tool, id, cwd, command)));
        effect();
        silent(&self.send_with(extra, "PostToolUse", &self.payload("PostToolUse", tool, id, cwd, command)));
    }

    fn bash(&self, id: &str, cwd: &Path, command: &str, effect: impl FnOnce()) {
        self.call("Bash", id, cwd, command, effect);
    }

    fn seed(&self, dir: &Path, origin: Origin, expires_at: i64) -> Right {
        mk(dir);
        let right = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: format!("session:{S1}"),
            origin,
            created_at: 5_000,
            last_seen_at: 5_000,
            expires_at,
            moved_in_floor: None,
        };
        Registry::open(&self.home).unwrap().put_right(&right).unwrap();
        right
    }

    fn rights(&self) -> Vec<Right> {
        Registry::open(&self.home).unwrap().rights().unwrap()
    }

    fn right_paths(&self) -> Vec<String> {
        let mut v: Vec<String> = self.rights().into_iter().map(|r| r.path).collect();
        v.sort();
        v
    }

    fn journal(&self) -> Vec<JournalRow> {
        Registry::open(&self.home).unwrap().journal_view(0).unwrap().rows
    }

    fn windows_state(&self, id: &str) -> Option<State> {
        if !windows::file_in(&self.home).is_file() {
            return None;
        }
        WindowStore::open(&self.home).unwrap().window(S1, id, real_now()).unwrap().map(|w| w.state)
    }

    /// The database file and what its log holds: any reader leaves an empty log behind.
    fn main_db(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
    }
}

fn paths(list: &[PathBuf]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|p| p.to_str().unwrap().to_string()).collect();
    v.sort();
    v
}

// ------------------------------------------------------------------ creations

#[test]
fn mkdir_of_a_relative_folder_grants_the_created_folder_and_journals_the_candidate() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir out", || {
        mk(&plain.join("out"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("out")]));
    let right = &rig.rights()[0];
    assert_eq!((right.origin, right.scope.as_str()), (Origin::Hook, format!("session:{S1}").as_str()));
    assert!(right.moved_in_floor.is_some(), "a created folder carries a floor");
    assert_eq!(rig.windows_state("t1"), Some(State::Closed));
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].file.as_str(), rows[0].folder.as_str()), (plain.join("out").to_str().unwrap(), right.path.as_str()));
}

#[test]
fn mkdir_p_grants_the_highest_created_folder() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir -p a/b/c", || {
        mk(&plain.join("a").join("b").join("c"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("a")]));
}

#[test]
fn a_literal_cd_in_the_chain_moves_the_candidate_under_it() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    mk(&plain.join("build"));
    rig.bash("t1", &plain, "cd build && mkdir out", || {
        mk(&plain.join("build").join("out"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("build").join("out")]));
}

#[test]
fn git_clone_without_a_folder_grants_the_last_url_segment_without_git() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "git clone https://example.com/x/projet.git", || {
        put(&plain.join("projet").join("README.md"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("projet")]));
}

#[test]
fn a_bare_argument_of_a_build_tool_is_a_candidate() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "cargo new foo", || {
        put(&plain.join("foo").join("Cargo.toml"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("foo")]));
}

#[test]
fn a_recursive_copy_onto_an_existing_destination_grants_the_copy_and_not_the_destination() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    put(&plain.join("src").join("f.txt"), "x");
    mk(&plain.join("dest"));
    rig.bash("t1", &plain, "cp -r src dest", || {
        put(&plain.join("dest").join("src").join("f.txt"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("dest").join("src")]));
}

#[test]
fn a_literal_assignment_earlier_in_the_command_is_expanded() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let target = plain.join("assigned").join("deep");
    rig.bash("t1", &plain, &format!("D='{}'; mkdir -p $D", slashes(&target)), || {
        mk(&target);
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("assigned")]));
}

#[test]
fn an_msys_path_and_a_quoted_path_with_a_blank_name_the_folder_without_splitting_it() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, &format!("mkdir {}", msys(&plain.join("viamsys"))), || {
        mk(&plain.join("viamsys"));
    });
    rig.bash("t2", &plain, "mkdir \"my dir\"", || {
        mk(&plain.join("my dir"));
        mk(&plain.join("dir"));
        mk(&plain.join("my"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("viamsys"), plain.join("my dir")]));
}

#[test]
fn a_redirection_into_a_folder_created_in_the_same_command_grants_that_folder() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir fresh && echo hi > fresh/f.txt", || {
        put(&plain.join("fresh").join("f.txt"), "hi");
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("fresh")]));
}

#[test]
fn two_candidates_in_the_same_new_folder_grant_it_once_and_journal_the_first() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir -p a/b a", || {
        mk(&plain.join("a").join("b"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("a")]));
    assert_eq!(rig.journal().len(), 1);
}

#[test]
fn the_temporary_folder_of_the_hook_environment_expands_in_both_shells() {
    let rig = Rig::new();
    let tz = rig.at("tz");
    let env = [("TEMP", tz.to_str().unwrap().to_string())];
    rig.call_with(&env, "Bash", "t1", &rig.at("plain"), "mkdir /tmp/viabash", || {
        mk(&tz.join("viabash"));
    });
    rig.call_with(&env, "PowerShell", "t2", &rig.at("plain"), "New-Item -ItemType Directory -Path $env:TEMP\\viaps", || {
        mk(&tz.join("viaps"));
    });
    assert_eq!(rig.right_paths(), paths(&[tz.join("viabash"), tz.join("viaps")]));
}

#[test]
fn powershell_new_item_and_the_mkdir_alias_each_grant_the_created_folder() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.call("PowerShell", "t1", &plain, "New-Item -ItemType Directory -Path x", || {
        mk(&plain.join("x"));
    });
    rig.call("PowerShell", "t2", &plain, "mkdir y", || {
        mk(&plain.join("y"));
    });
    rig.call("PowerShell", "t3", &plain, "New-Item -ItemType Directory -Path sub -Name z", || {
        mk(&plain.join("sub").join("z"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("x"), plain.join("y"), plain.join("sub")]));
}

// ------------------------------------------------------------ nothing granted

#[test]
fn a_command_naming_nothing_grants_nothing_and_does_not_write_the_main_database() {
    let rig = Rig::new();
    let before = rig.main_db();
    for (n, command) in ["ls", "cargo build", "npm install", ""].iter().enumerate() {
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {});
        assert_eq!(rig.windows_state(&format!("t{n}")), Some(State::Closed), "{command}");
    }
    assert!(rig.rights().is_empty());
    assert_eq!(rig.main_db(), before);
}

#[test]
fn a_named_candidate_that_was_not_created_leaves_the_main_database_alone() {
    let rig = Rig::new();
    let before = rig.main_db();
    rig.bash("t1", &rig.at("plain"), "mkdir never", || {});
    assert_eq!(rig.main_db(), before);
}

#[test]
fn a_dynamic_token_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir $(date)", || {
        mk(&plain.join("2026"));
    });
    rig.bash("t2", &plain, "mkdir $X", || {
        mk(&plain.join("made"));
    });
    rig.bash("t3", &plain, "mkdir $UNKNOWN/sub && mkdir later", || {
        mk(&plain.join("later"));
    });
    rig.call("PowerShell", "t4", &plain, "mkdir (Get-Date).Year", || {
        mk(&plain.join("2027"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_folder_that_existed_at_the_pre_and_was_replaced_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    put(&plain.join("src").join("f.txt"), "x");
    put(&plain.join("X").join("old.txt"), "x");
    rig.bash("t1", &plain, "rm -f X/old.txt; cp -r src X", || {
        std::fs::remove_dir_all(plain.join("X")).unwrap();
        put(&plain.join("X").join("f.txt"), "x");
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_candidate_created_before_the_pre_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    mk(&plain.join("early"));
    rig.bash("t1", &plain, "mkdir -p early", || {});
    assert!(rig.rights().is_empty());
}

#[test]
fn a_folder_moved_in_between_the_pre_and_the_post_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    mk(&rig.at("tz").join("elsewhere"));
    std::thread::sleep(Duration::from_millis(50));
    rig.bash("t1", &plain, "mkdir moved", || {
        std::fs::rename(rig.at("tz").join("elsewhere"), plain.join("moved")).unwrap();
    });
    assert!(rig.rights().is_empty(), "a rename keeps the creation date, which predates the Pre");
}

#[test]
fn a_candidate_in_a_protected_location_or_named_dot_git_is_not_granted_and_stays_silent() {
    let rig = Rig::new();
    let prot = rig.at("prot");
    rig.bash("t1", &prot, "mkdir out", || {
        mk(&prot.join("out"));
    });
    let plain = rig.at("plain");
    mk(&plain.join("g"));
    rig.bash("t2", &plain.join("g"), "mkdir .git", || {
        mk(&plain.join("g").join(".git"));
    });
    mk(&plain.join("r").join(".git"));
    rig.bash("t3", &plain.join("r"), "mkdir .git/hooks2", || {
        mk(&plain.join("r").join(".git").join("hooks2"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn more_than_sixty_four_candidates_keep_the_first_sixty_four() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let names: Vec<String> = (0..100).map(|n| format!("d{n:03}")).collect();
    rig.bash("t1", &plain, &format!("mkdir {}", names.join(" ")), || {
        for n in &names {
            mk(&plain.join(n));
        }
    });
    let rights = rig.right_paths();
    assert_eq!(rights.len(), 64);
    assert!(rights.contains(&plain.join("d063").to_str().unwrap().to_string()));
    assert!(!rights.contains(&plain.join("d064").to_str().unwrap().to_string()));
}

#[test]
fn a_command_of_a_megabyte_is_handled_and_stays_silent() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let command = format!("mkdir big {}", "x ".repeat(500_000));
    rig.bash("t1", &plain, &command, || {
        mk(&plain.join("big"));
    });
    // A debug build under a loaded machine can spend the 500 ms budget before the
    // candidate is read; the call then grants nothing, which is the contract too.
    let rights = rig.right_paths();
    assert!(rights.is_empty() || rights == paths(&[plain.join("big")]), "{rights:?}");
}

#[test]
fn the_script_of_a_powershell_command_run_from_bash_and_a_heredoc_body_are_opaque() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "powershell.exe -NoProfile -Command \"New-Item -ItemType Directory -Path inner\"", || {
        mk(&plain.join("inner"));
    });
    rig.bash("t2", &plain, "cat > notes.txt <<EOF\nmkdir hidden\nEOF", || {
        put(&plain.join("notes.txt"), "x");
        mk(&plain.join("hidden"));
    });
    assert!(rig.rights().is_empty());
}

// ----------------------------------------------------------------- forged calls

#[test]
fn a_forged_post_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    mk(&plain.join("made"));
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "never-opened", &plain, "mkdir made")));
    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "Bash", "t1", &plain, "mkdir later")));
    mk(&plain.join("later"));
    one_line(&rig.send("PostToolUse", &rig.payload("PostToolUse", "PowerShell", "t1", &plain, "mkdir later")));
    one_line(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Write", "t1", &plain, "mkdir later")));
    assert!(rig.rights().is_empty());
    assert_eq!(rig.windows_state("t1"), Some(State::Open));
}

#[test]
fn a_post_that_names_other_paths_than_its_pre_cannot_move_a_grant() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "Bash", "t1", &plain, "mkdir named")));
    mk(&plain.join("named"));
    mk(&plain.join("forged"));
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "t1", &plain, "mkdir forged")));
    assert_eq!(rig.right_paths(), paths(&[plain.join("named")]), "the candidates are the Pre's, never the Post's");
}

#[test]
fn a_post_of_another_working_folder_than_its_pre_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "Bash", "t1", &plain, "mkdir out")));
    mk(&plain.join("out"));
    one_line(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "t1", &rig.at("tz"), "mkdir out")));
    assert!(rig.rights().is_empty());
}

#[test]
fn background_and_timed_out_calls_grant_nothing_and_close_without_writing_the_main_database() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let before = rig.main_db();

    let mut pre = rig.payload("PreToolUse", "Bash", "bg1", &plain, "mkdir bg1");
    pre["tool_input"]["run_in_background"] = json!(true);
    let mut post = rig.payload("PostToolUse", "Bash", "bg1", &plain, "mkdir bg1");
    post["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PreToolUse", &pre));
    mk(&plain.join("bg1"));
    silent(&rig.send("PostToolUse", &post));
    assert_eq!(rig.windows_state("bg1"), Some(State::Failed));

    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "Bash", "bg2", &plain, "mkdir bg2")));
    mk(&plain.join("bg2"));
    let mut late = rig.payload("PostToolUse", "Bash", "bg2", &plain, "mkdir bg2");
    late["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PostToolUse", &late));

    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "PowerShell", "bg3", &plain, "mkdir bg3")));
    mk(&plain.join("bg3"));
    let mut task = rig.payload("PostToolUse", "PowerShell", "bg3", &plain, "mkdir bg3");
    task["tool_response"] = json!({"backgroundTaskId": "b123"});
    silent(&rig.send("PostToolUse", &task));

    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "Bash", "to1", &plain, "mkdir to1")));
    mk(&plain.join("to1"));
    let mut timeout = rig.payload("PostToolUseFailure", "Bash", "to1", &plain, "mkdir to1");
    timeout["error"] = json!("Exit code 143\nCommand timed out after 2s");
    silent(&rig.send("PostToolUseFailure", &timeout));
    assert_eq!(rig.windows_state("to1"), Some(State::Failed));

    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "PowerShell", "to2", &plain, "mkdir to2")));
    mk(&plain.join("to2"));
    let mut interrupted = rig.payload("PostToolUse", "PowerShell", "to2", &plain, "mkdir to2");
    interrupted["tool_response"] = json!({"stdout": "", "interrupted": true});
    silent(&rig.send("PostToolUse", &interrupted));

    assert!(rig.rights().is_empty());
    assert_eq!(rig.main_db(), before);
}

#[test]
fn a_background_call_renews_nothing() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    let mut pre = rig.payload("PreToolUse", "Bash", "bg", &zone, "touch new.txt");
    pre["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PreToolUse", &pre));
    put(&zone.join("new.txt"), "x");
    let mut post = rig.payload("PostToolUse", "Bash", "bg", &zone, "touch new.txt");
    post["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PostToolUse", &post));
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
}

#[test]
fn candidates_past_the_time_budget_are_uncertain_and_grant_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let fault = [("MOIRA_FAULT", "hook_budget_spent:1".to_string())];
    rig.call_with(&fault, "Bash", "t1", &plain, "mkdir first second third", || {
        for n in ["first", "second", "third"] {
            mk(&plain.join(n));
        }
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("first")]));
}

#[test]
fn hook_calls_run_with_a_counted_budget_unless_a_test_sets_its_own_fault() {
    let rig = Rig::new();
    let fault = |c: &Command| {
        c.get_envs().find(|(k, _)| *k == "MOIRA_FAULT").and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    };
    assert_eq!(fault(&rig.hook_command(&[])).as_deref(), Some(COUNTED_BUDGET));
    let own = [("MOIRA_FAULT", REAL_CLOCK.to_string())];
    assert_eq!(fault(&rig.hook_command(&own)).as_deref(), Some(REAL_CLOCK));
}

// ------------------------------------------------------------------ renewals

#[test]
fn a_file_candidate_in_a_folder_under_a_valid_right_renews_it_and_journals_the_candidate() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &zone, "touch new.txt", || {
        put(&zone.join("new.txt"), "x");
    });
    let right = &rig.rights()[0];
    assert!(right.expires_at >= real_now() + DAY - 5, "{} from {}", right.expires_at, seeded.expires_at);
    assert_eq!(right.created_at, seeded.created_at);
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].file.as_str(), rows[0].origin), (zone.join("new.txt").to_str().unwrap(), Origin::Hook));
}

#[test]
fn a_created_folder_in_a_covered_zone_is_granted_and_renews_the_zone_in_one_transaction() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &zone, "mkdir out", || {
        mk(&zone.join("out"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.clone(), zone.join("out")]));
    let zone_right = rig.rights().into_iter().find(|r| r.path == zone.to_str().unwrap()).unwrap();
    assert!(zone_right.expires_at >= real_now() + DAY - 5);
    assert_eq!(rig.journal().len(), 2);
}

#[test]
fn an_expired_right_is_neither_renewed_nor_recreated_by_a_candidate() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() - 10);
    rig.bash("t1", &zone, "touch new.txt", || {
        put(&zone.join("new.txt"), "x");
    });
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
    assert!(rig.journal().is_empty());
}

#[test]
fn a_failing_journal_write_fails_the_whole_transaction_of_a_shell_call() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rusqlite::Connection::open(rig.home.join("moira.db"))
        .unwrap()
        .execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON rights_journal BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
        .unwrap();
    silent(&rig.send("PreToolUse", &rig.payload("PreToolUse", "Bash", "t1", &plain, "mkdir out")));
    mk(&plain.join("out"));
    one_line(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "t1", &plain, "mkdir out")));
    assert!(rig.rights().is_empty());
}

// ------------------------------------------------- readers and writers

#[test]
fn a_reader_pointed_at_a_file_something_else_appends_to_gives_and_renews_nothing() {
    let rig = Rig::new();
    let tz = rig.at("tz");
    let app = tz.join("App");
    let seeded = rig.seed(&app, Origin::Hook, real_now() + 3_600);
    put(&app.join("app.log"), "one\n");
    let env = [("TEMP", tz.to_str().unwrap().to_string())];
    rig.call_with(&env, "Bash", "t1", &rig.at("plain"), "tail $TEMP/App/app.log", || {
        put(&app.join("app.log"), "one\ntwo\n");
    });
    assert_eq!(rig.right_paths(), paths(std::slice::from_ref(&app)));
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at, "a reader renews nothing");
    assert!(rig.journal().is_empty());
}

#[test]
fn a_reader_pointed_at_a_folder_created_meanwhile_gives_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let out = plain.join("out");
    rig.bash("t1", &plain, &format!("ls {}", slashes(&out)), || {
        mk(&out);
    });
    rig.bash("t2", &plain, "cat out2/f.txt", || {
        put(&plain.join("out2").join("f.txt"), "x");
    });
    rig.call("PowerShell", "t3", &plain, "Get-ChildItem out3", || {
        mk(&plain.join("out3"));
    });
    rig.bash("t4", &plain, "git status out4", || {
        mk(&plain.join("out4"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn an_output_redirection_is_a_writer_even_when_the_command_before_it_only_reads() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    put(&plain.join("f"), "x");
    rig.bash("t1", &plain, "cat f > out/new.txt", || {
        put(&plain.join("out").join("new.txt"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("out")]));
}

#[test]
fn a_changed_existing_file_counts_only_where_the_command_writes() {
    let rig = Rig::new();
    let touch = rig.at("touch");
    let f = touch.join("existing").join("f");
    put(&f, "one");
    let rewrite = || put(&f, "a longer content");
    rig.bash("t1", &touch, "grep x existing/f", rewrite);
    rig.bash("t2", &touch, "some-tool existing/f", rewrite);
    rig.bash("t3", &touch, "sed s/a/b/ existing/f", rewrite);
    rig.call("PowerShell", "t4", &touch, "Get-Content existing\\f", rewrite);
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
    rig.bash("t5", &touch, "touch existing/f", rewrite);
    assert_eq!(rig.right_paths(), paths(&[touch.join("existing")]), "touch writes, and a touched zone grants a modification");
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file, f.to_str().unwrap());
}

#[test]
fn sed_in_place_and_set_content_are_writers_and_a_plain_cargo_new_still_grants() {
    let rig = Rig::new();
    let touch = rig.at("touch");
    put(&touch.join("a").join("f"), "one");
    put(&touch.join("b").join("f"), "one");
    rig.bash("t1", &touch, "sed -i s/a/b/ a/f", || {
        put(&touch.join("a").join("f"), "a longer content");
    });
    rig.call("PowerShell", "t2", &touch, "Set-Content -Path b\\f -Value x", || {
        put(&touch.join("b").join("f"), "a longer content");
    });
    rig.bash("t3", &touch, "cargo new foo", || {
        put(&touch.join("foo").join("Cargo.toml"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[touch.join("a"), touch.join("b"), touch.join("foo")]));
}

// ------------------------------------------------- moves, remote drives, time

#[test]
fn a_folder_named_by_a_move_verb_is_never_a_creation_even_with_a_fresh_creation_date() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let zone = plain.join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    mk(&rig.at("tz").join("src"));
    // A move across volumes copies, so the destination carries the date of the copy.
    let fresh = |dir: PathBuf| {
        move || {
            mk(&dir);
        }
    };
    rig.bash("t1", &plain, "mv ../tz/src moved", fresh(plain.join("moved")));
    rig.call("PowerShell", "t2", &plain, "Move-Item ..\\tz\\src moved2", fresh(plain.join("moved2")));
    rig.call("PowerShell", "t3", &plain, "mv ..\\tz\\src -Destination moved3", fresh(plain.join("moved3")));
    rig.bash("t4", &plain, "robocopy ../tz/src moved4 /MOVE", fresh(plain.join("moved4")));
    rig.bash("t5", &plain, "git mv src moved5", fresh(plain.join("moved5")));
    rig.bash("t6", &zone, "mv ../x inside", || {
        put(&zone.join("inside"), "x");
    });
    assert_eq!(rig.right_paths(), paths(std::slice::from_ref(&zone)), "only the seeded right exists");
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at, "a moved candidate renews nothing");
    assert!(rig.journal().is_empty());
    rig.bash("t7", &plain, "mkdir made", fresh(plain.join("made")));
    assert!(rig.right_paths().contains(&plain.join("made").to_str().unwrap().to_string()), "a creation still is one");
}

#[test]
fn a_candidate_on_a_network_drive_is_not_read_and_grants_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let letter = plain.to_str().unwrap()[..1].to_string();
    let remote = [("MOIRA_FAULT", format!("hook_remote_drive:{letter}"))];
    let before = rig.main_db();
    rig.call_with(&remote, "Bash", "t1", &plain, "mkdir out", || {
        mk(&plain.join("out"));
    });
    assert_eq!(rig.windows_state("t1"), Some(State::Closed));
    assert!(rig.rights().is_empty());
    assert_eq!(rig.main_db(), before);
    let other = [("MOIRA_FAULT", "hook_remote_drive:Q".to_string())];
    rig.call_with(&other, "Bash", "t2", &plain, "mkdir out2", || {
        mk(&plain.join("out2"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("out2")]), "another drive is read as usual");
}

#[test]
fn candidates_that_take_real_time_past_the_budget_are_not_read_and_grant_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    // The Pre reads both candidates in about 400 ms; the Post is left with
    // about 100 ms, enough for the first and not for the second.
    let slow = [("MOIRA_FAULT", "hook_slow_candidate:200".to_string())];
    rig.call_with(&slow, "Bash", "t1", &plain, "mkdir first second", || {
        for n in ["first", "second"] {
            mk(&plain.join(n));
        }
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("first")]));
}

/// Inputs that made a tokenizer grow without bound: the call must end quietly.
fn blow_ups() -> Vec<(&'static str, String)> {
    let mut doubling = String::from("a=xxxxxxxxxx");
    let mut prev = "a".to_string();
    for level in 0..40 {
        let name = format!("v{level}");
        doubling.push_str(&format!("; {name}=${prev}{}", format!("${prev}").repeat(9)));
        prev = name;
    }
    doubling.push_str(&format!("; mkdir ${prev} out"));
    let alts = vec!["a"; 128_000].join(",");
    vec![
        ("Bash", doubling),
        ("Bash", format!("v={}; {} mkdir deep", "x".repeat(100_000), "(".repeat(16_000))),
        ("Bash", format!("mkdir out {{{alts}}}{{{alts}}}")),
        ("PowerShell", format!("mkdir out; Write-Host {}", "(".repeat(900_000))),
    ]
}

#[test]
fn commands_built_to_grow_without_bound_leave_the_hook_silent() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let real_clock = [("MOIRA_FAULT", REAL_CLOCK.to_string())];
    for (n, (tool, command)) in blow_ups().into_iter().enumerate() {
        let id = format!("big{n}");
        let started = std::time::Instant::now();
        rig.call_with(&real_clock, tool, &id, &plain, &command, || {
            mk(&plain.join("out"));
        });
        assert!(started.elapsed() < Duration::from_secs(30), "{tool} input {n}: {:?}", started.elapsed());
        assert_eq!(rig.windows_state(&id), Some(State::Closed), "input {n}");
    }
}
