//! `moira hook` at the Pre of a Bash or PowerShell call that announces a move:
//! the holders of the rights the destination is under, and the source is not,
//! get a `revoked` mark before the command runs; a mark that cannot be written,
//! or a destination that cannot be read while a right could be affected, blocks
//! the call. The harness makes every folder itself and no command of a payload
//! is ever run. The binary tests run with a cleared environment and the test
//! redirections, on folders under a fresh temporary folder they own.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{Origin, Registry, Revocation, Right};
use moira::windows::{self, State, WindowStore};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
const S2: &str = "22222222-2222-4222-8222-222222222222";
const DAY: i64 = 86_400;
const COUNTED_BUDGET: &str = "hook_budget_spent:1000000";

static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Rig {
    sb: Sandbox,
    home: PathBuf,
    _real: RealTrash,
}

fn mk(p: &Path) -> PathBuf {
    std::fs::create_dir_all(p).unwrap();
    p.to_path_buf()
}

fn put(p: &Path) -> PathBuf {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, "x").unwrap();
    p.to_path_buf()
}

fn id_of(p: &Path) -> Identity {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap().identity
}

fn slashes(p: &Path) -> String {
    p.to_str().unwrap().replace('\\', "/")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The call goes through: exit 0, nothing on either stream.
fn passes(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(stderr(out), "");
}

/// The call is blocked: exit 2, the reason on stderr only. Returns the reason.
fn blocked(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(2), "{}", stderr(out));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    let err = stderr(out);
    assert!(err.starts_with("moira hook: MOIRA-E-BLOCKED: "), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
    err
}

impl Rig {
    fn new() -> Rig {
        let sb = sandbox();
        let rig = Rig { home: sb.root.join("home"), _real: RealTrash::watch(&sb.root), sb };
        Registry::create(&rig.home).unwrap();
        for d in ["plain", "area", "tmpz"] {
            mk(&rig.sb.root.join(d));
        }
        std::fs::write(
            rig.home.join("config.toml"),
            "schema = 1\n[default]\nmode = \"created\"\ntrash = \"none\"\n",
        )
        .unwrap();
        common::accept_config(&rig.home);
        drop(WindowStore::open_at(&rig.home, real_now() - 100_000).unwrap());
        rig
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.sb.root.join(rel.replace('/', "\\"))
    }

    fn command(&self, extra: &[(&str, String)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("TEMP", self.at("tmpz"))
            .env("TMP", self.at("tmpz"))
            .env("MOIRA_TEST", "1")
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
        // One process at a time: a debug build under the load of the whole file can spend the 500 ms call budget.
        let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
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

    fn payload(&self, event: &str, tool: &str, id: &str, command: &str) -> Value {
        json!({
            "hook_event_name": event,
            "session_id": S1,
            "cwd": self.at("plain").to_str(),
            "tool_name": tool,
            "tool_use_id": id,
            "tool_input": {"command": command},
        })
    }

    /// A hook call whose budget only a count can spend; `extra` may replace the fault.
    fn hook_command(&self, extra: &[(&str, String)]) -> Command {
        let mut c = self.command(&[("MOIRA_FAULT", COUNTED_BUDGET.to_string())]);
        for (k, v) in extra {
            c.env(k, v);
        }
        c
    }

    fn send(&self, extra: &[(&str, String)], payload: &Value) -> Output {
        let mut c = self.hook_command(extra);
        c.args(["hook", payload["hook_event_name"].as_str().unwrap()]);
        self.run(&mut c, serde_json::to_vec(payload).unwrap())
    }

    fn pre_with(&self, extra: &[(&str, String)], tool: &str, id: &str, command: &str) -> Output {
        self.send(extra, &self.payload("PreToolUse", tool, id, command))
    }

    fn pre_in(&self, cwd: &Path, tool: &str, id: &str, command: &str) -> Output {
        let mut payload = self.payload("PreToolUse", tool, id, command);
        payload["cwd"] = json!(cwd.to_str());
        self.send(&[], &payload)
    }

    fn bash(&self, id: &str, command: &str) -> Output {
        self.pre_with(&[], "Bash", id, command)
    }

    fn powershell(&self, id: &str, command: &str) -> Output {
        self.pre_with(&[], "PowerShell", id, command)
    }

    fn seed_in(&self, dir: &Path, scope: &str, expires_at: i64) -> Right {
        mk(dir);
        let right = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: scope.to_string(),
            origin: Origin::Hook,
            created_at: 5_000,
            last_seen_at: 5_000,
            expires_at,
            moved_in_floor: None,
        };
        Registry::open(&self.home).unwrap().put_right(&right).unwrap();
        right
    }

    /// A valid right of the session S1 on `dir`.
    fn seed(&self, dir: &Path) -> Right {
        self.seed_in(dir, &format!("session:{S1}"), real_now() + DAY)
    }

    fn marks(&self) -> Vec<Revocation> {
        Registry::open(&self.home).unwrap().revocations().unwrap()
    }

    fn marked(&self) -> Vec<Identity> {
        let mut v: Vec<Identity> = self.marks().into_iter().map(|m| m.identity).collect();
        v.sort_by_key(Identity::to_bytes);
        v
    }

    fn window(&self, id: &str) -> Option<State> {
        if !windows::file_in(&self.home).is_file() {
            return None;
        }
        WindowStore::open(&self.home).unwrap().window(S1, id, real_now()).unwrap().map(|w| w.state)
    }

    fn rm(&self, target: &Path) -> Output {
        let mut c = self.command(&[("CLAUDE_CODE_SESSION_ID", S1.to_string())]);
        c.args(["rm", target.to_str().unwrap()]).current_dir(&self.sb.root);
        self.run(&mut c, Vec::new())
    }

    fn grant(&self, dir: &Path) -> Output {
        let answer = self.sb.root.join("answer.txt");
        std::fs::write(&answer, "{code}\n").unwrap();
        let mut c = self.command(&[]);
        c.env("MOIRA_FAKE_CHAIN", format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap()))
            .env("MOIRA_FAKE_CONFIRM", &answer);
        c.arg("grant").arg(dir).args(["--session", S1]);
        self.run(&mut c, Vec::new())
    }
}

fn sorted(mut ids: Vec<Identity>) -> Vec<Identity> {
    ids.sort_by_key(Identity::to_bytes);
    ids
}

fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap().status;
    assert!(status.success());
}

// ------------------------------------------------------------ what is marked

#[test]
fn a_source_outside_the_holder_moved_into_it_marks_it_at_the_pre_and_rm_then_refuses() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    let other = rig.at("area/other");
    rig.seed(&hold);
    rig.seed(&other);
    let source = put(&rig.at("plain/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&hold))));

    let marks = rig.marks();
    assert_eq!(marks.len(), 1, "{marks:?}");
    assert_eq!(marks[0].identity, id_of(&hold));
    assert_eq!(marks[0].scope, format!("session:{S1}"));
    assert_eq!(marks[0].path, hold.to_str().unwrap());
    assert!(marks[0].reason.contains("mv"), "{}", marks[0].reason);
    assert!(rig.window("t1").is_some(), "the window is opened once the mark is written");

    let refused = rig.rm(&hold);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("MOIRA-E-REVOKED"), "{}", stderr(&refused));
    assert!(hold.is_dir());

    let free = rig.rm(&other);
    assert_eq!(free.status.code(), Some(0), "{}", stderr(&free));
    assert!(!other.exists());
}

#[test]
fn grant_lifts_the_mark_a_move_wrote() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&hold))));
    assert_eq!(rig.marks().len(), 1);

    let granted = rig.grant(&hold);
    assert_eq!(granted.status.code(), Some(0), "{}", stderr(&granted));
    assert!(rig.marks().is_empty());
}

#[test]
fn a_source_already_under_the_same_holder_marks_nothing() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let file = put(&hold.join("a/f.txt"));
    mk(&hold.join("b"));
    let (a, b) = (hold.join("a"), hold.join("b"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&file), slashes(&b))));
    passes(&rig.bash("t2", &format!("mv {} {}", slashes(&a), slashes(&b))));
    passes(&rig.bash("t3", &format!("mv {} {}", slashes(&a), slashes(&hold.join("newname")))));
    assert!(rig.marks().is_empty());
}

#[test]
fn one_source_outside_is_enough_to_mark_the_holder_of_the_destination() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let inside = put(&hold.join("a.txt"));
    let outside = put(&rig.at("plain/b.txt"));
    let dest = mk(&hold.join("dest"));

    passes(&rig.bash("t1", &format!("mv {} {} {}/", slashes(&inside), slashes(&outside), slashes(&dest))));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn nested_holders_covering_the_destination_are_all_marked() {
    let rig = Rig::new();
    let outer = rig.at("area/d");
    let inner = rig.at("area/d/a");
    rig.seed(&outer);
    rig.seed(&inner);
    let source = put(&rig.at("plain/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&inner))));
    assert_eq!(rig.marked(), sorted(vec![id_of(&outer), id_of(&inner)]));
}

#[test]
fn a_source_under_the_outer_holder_only_leaves_the_outer_one_unmarked() {
    let rig = Rig::new();
    let outer = rig.at("area/d");
    let inner = rig.at("area/d/a");
    rig.seed(&outer);
    rig.seed(&inner);
    let source = put(&outer.join("x/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&inner))));
    assert_eq!(rig.marked(), vec![id_of(&inner)]);
}

#[test]
fn a_right_of_another_scope_covering_the_destination_is_marked_with_its_own_scope() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed_in(&hold, &format!("session:{S2}"), real_now() + DAY);
    let source = put(&rig.at("plain/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&hold))));
    let marks = rig.marks();
    assert_eq!(marks.len(), 1, "{marks:?}");
    assert_eq!(marks[0].scope, format!("session:{S2}"));
}

#[test]
fn the_destination_that_does_not_exist_yet_is_covered_through_its_deepest_existing_folder() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}/not/yet", slashes(&source), slashes(&hold))));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn moving_a_holder_marks_it_and_the_holders_it_lands_under() {
    let rig = Rig::new();
    let moved = rig.at("plain/moved");
    let target = rig.at("area/target");
    rig.seed(&moved);
    rig.seed(&target);

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&moved), slashes(&target))));
    assert_eq!(rig.marked(), sorted(vec![id_of(&moved), id_of(&target)]));
}

#[test]
fn a_move_whose_destination_is_under_no_right_marks_nothing() {
    let rig = Rig::new();
    rig.seed(&rig.at("area/hold"));
    let source = put(&rig.at("plain/f.txt"));
    let elsewhere = mk(&rig.at("plain/dest"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&elsewhere))));
    assert!(rig.marks().is_empty());
}

#[test]
fn an_expired_right_covering_the_destination_is_not_marked() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed_in(&hold, &format!("session:{S1}"), real_now() - 10);
    let source = put(&rig.at("plain/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&hold))));
    assert!(rig.marks().is_empty());
}

#[test]
fn a_mark_already_present_is_updated_and_not_duplicated() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let command = format!("mv {} {}", slashes(&source), slashes(&hold));

    passes(&rig.bash("t1", &command));
    passes(&rig.bash("t2", &command));
    assert_eq!(rig.marks().len(), 1);
}

#[test]
fn a_move_with_no_right_at_all_passes_without_writing_the_registry() {
    let rig = Rig::new();
    let source = put(&rig.at("plain/f.txt"));
    let before = std::fs::read(rig.home.join("moira.db")).unwrap();

    passes(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&rig.at("area")))));
    assert_eq!(std::fs::read(rig.home.join("moira.db")).unwrap(), before);
    assert!(rig.marks().is_empty());
}

// ------------------------------------------------------------ the verbs

#[test]
fn robocopy_with_mov_and_move_item_with_named_parameters_mark_like_mv() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/dir/f.txt")).parent().unwrap().to_path_buf();

    passes(&rig.powershell("t1", &format!("robocopy {} {} /MOV", source.display(), hold.display())));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);

    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    passes(&rig.powershell("t2", &format!("Move-Item -Path {} -Destination {}", source.display(), hold.display())));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn robocopy_without_mov_and_with_mir_announces_no_move() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = mk(&rig.at("plain/dir"));

    passes(&rig.powershell("t1", &format!("robocopy {} {}", source.display(), hold.display())));
    // The guard refuses a mirror before any move is read.
    blocked(&rig.powershell("t2", &format!("robocopy {} {} /MIR /MOV", source.display(), hold.display())));
    assert!(rig.marks().is_empty());
}

#[test]
fn a_rename_in_the_same_folder_marks_nothing_whatever_the_verb() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let file = put(&hold.join("f.txt"));
    let f = slashes(&file);

    passes(&rig.bash("t1", &format!("ren {f} g.txt")));
    passes(&rig.powershell("t2", &format!("Rename-Item -Path {} -NewName g.txt", file.display())));
    passes(&rig.powershell("t3", &format!("ren {} g.txt", file.display())));
    assert!(rig.marks().is_empty());
}

#[test]
fn only_mv_dash_t_reads_a_rename_through_the_same_variable_as_staying_in_its_folder() {
    let rig = Rig::new();
    rig.seed(&rig.at("area/hold"));

    passes(&rig.bash("t1", r#"for f in a b; do mv -T "$f.tmp" "$f"; done"#));
    passes(&rig.bash("t2", r#"mv --no-target-directory "${f}.tmp" "${f}""#));
    assert!(rig.marks().is_empty());
}

#[test]
fn without_dash_t_the_same_variable_may_name_a_folder_and_the_call_is_blocked() {
    let rig = Rig::new();
    rig.seed(&rig.at("area/hold"));

    blocked(&rig.bash("t1", r#"for f in a b; do mv "$f.tmp" "$f"; done"#));
    blocked(&rig.bash("t2", r#"git mv "${f}.tmp" "${f}""#));
    blocked(&rig.powershell("t3", r#"Move-Item "$f.tmp" "$f""#));
}

#[test]
fn a_move_that_a_background_call_runs_is_marked_at_the_pre_all_the_same() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let mut payload = rig.payload("PreToolUse", "Bash", "t1", &format!("mv {} {}", slashes(&source), slashes(&hold)));
    payload["tool_input"]["run_in_background"] = json!(true);

    passes(&rig.send(&[], &payload));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn a_blind_command_marks_nothing_and_is_not_refused_even_with_a_right_present() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let d = slashes(&hold);

    for (n, command) in [
        format!("$mover {} {d}", slashes(&source)),
        format!("python -c \"import shutil; shutil.move('x', '{d}')\""),
        "bash move.sh".to_string(),
        format!("echo mv {} {d}", slashes(&source)),
    ]
    .iter()
    .enumerate()
    {
        passes(&rig.bash(&format!("t{n}"), command));
    }
    assert!(rig.marks().is_empty());
}

#[test]
fn a_move_verb_inside_opaque_text_is_a_move_with_an_unknown_destination() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let (s, d) = (slashes(&source), slashes(&hold));

    blocked(&rig.bash("t1", &format!("eval \"mv {s} {d}\"")));
    blocked(&rig.bash("t2", &format!("bash <<EOF\nmv {s} {d}\nEOF")));
    blocked(&rig.powershell("t3", &format!("iex 'Move-Item {} {}'", source.display(), hold.display())));
    blocked(&rig.powershell("t4", &format!("& {{ Move-Item {} {} }}", source.display(), hold.display())));
    blocked(&rig.powershell("t5", &format!("Measure-Command {{ Move-Item {} {} }}", source.display(), hold.display())));
    passes(&rig.bash("t6", "eval \"echo hi\""));
}

#[test]
fn a_move_word_nothing_announced_is_an_unknown_move_unless_it_sits_in_free_text() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = mk(&rig.at("plain/data"));

    blocked(&rig.powershell("t1", &format!("[IO.Directory]::Move('{}', '{}\\data')", source.display(), hold.display())));
    blocked(&rig.bash("t2", &format!("python -c \"import os; os.system('mv {} {}/')\"", slashes(&source), slashes(&hold))));
    passes(&rig.bash("t3", "git commit -m \"mv a b\""));
    passes(&rig.bash("t4", "echo mv a b; grep -rn 'MoveFile' src"));
    assert!(rig.marks().is_empty());
}

// ------------------------------------------------------------ what is refused

#[test]
fn a_mark_that_cannot_be_written_blocks_the_call_and_leaves_no_window_and_no_mark() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let command = format!("mv {} {}", slashes(&source), slashes(&hold));

    let out = rig.pre_with(&[("MOIRA_FAULT", format!("{COUNTED_BUDGET},revoke_write_fails"))], "Bash", "t1", &command);
    let reason = blocked(&out);
    assert!(reason.contains("could not be recorded"), "{reason}");
    assert!(reason.contains("Retry"), "{reason}");
    assert!(rig.marks().is_empty());
    assert_eq!(rig.window("t1"), None);
}

#[test]
fn a_database_at_an_older_schema_blocks_a_move_at_the_pre_and_the_reason_names_db_migrate() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let conn = rusqlite::Connection::open(rig.home.join("moira.db")).unwrap();
    conn.execute_batch("DROP TABLE rm_refusals;").unwrap();
    conn.pragma_update(None, "user_version", Registry::latest_schema() - 1).unwrap();
    drop(conn);

    let reason = blocked(&rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&hold))));
    assert!(reason.contains("`moira db migrate`"), "{reason}");
    let conn = rusqlite::Connection::open(rig.home.join("moira.db")).unwrap();
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(version, Registry::latest_schema() - 1, "the Pre does not migrate");
    assert_eq!(rig.window("t1"), None);
}

#[test]
fn a_registry_locked_beyond_the_busy_timeout_blocks_the_call() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let lock = rusqlite::Connection::open(rig.home.join("moira.db")).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();

    let out = rig.bash("t1", &format!("mv {} {}", slashes(&source), slashes(&hold)));
    lock.execute_batch("ROLLBACK").unwrap();

    blocked(&out);
    assert!(rig.marks().is_empty());
    assert_eq!(rig.window("t1"), None);
}

#[test]
fn hook_calls_run_with_a_counted_budget_unless_a_test_sets_its_own_fault() {
    let rig = Rig::new();
    let fault = |c: &Command| {
        c.get_envs().find(|(k, _)| *k == "MOIRA_FAULT").and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    };
    assert_eq!(fault(&rig.hook_command(&[])).as_deref(), Some(COUNTED_BUDGET));
    let own = [("MOIRA_FAULT", "hook_budget_spent:0".to_string())];
    assert_eq!(fault(&rig.hook_command(&own)).as_deref(), Some("hook_budget_spent:0"));
}

#[test]
fn a_call_budget_spent_before_the_marks_are_written_blocks_the_call() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let command = format!("mv {} {}", slashes(&source), slashes(&hold));

    let out = rig.pre_with(&[("MOIRA_FAULT", "hook_budget_spent:0".to_string())], "Bash", "t1", &command);
    assert!(blocked(&out).contains("time budget"));
    assert!(rig.marks().is_empty());
    assert_eq!(rig.window("t1"), None);
}

#[test]
fn a_destination_the_text_does_not_give_is_refused_when_a_valid_right_exists_and_passes_otherwise() {
    let rig = Rig::new();
    let source = put(&rig.at("plain/f.txt"));
    let command = format!("mv {} $dest", slashes(&source));

    passes(&rig.bash("t0", &command));
    assert!(rig.window("t0").is_some());

    rig.seed_in(&rig.at("area/old"), &format!("session:{S1}"), real_now() - 10);
    passes(&rig.bash("t1", &command));

    rig.seed(&rig.at("area/hold"));
    let reason = blocked(&rig.bash("t2", &command));
    assert!(reason.contains("mv"), "{reason}");
    assert!(reason.contains("literal path"), "{reason}");
    assert!(!reason.contains("script"), "{reason}");
    assert_eq!(rig.window("t2"), None);
    assert!(rig.marks().is_empty());
}

#[test]
fn a_move_inside_a_script_text_is_a_move_with_an_unknown_destination() {
    let rig = Rig::new();
    rig.seed(&rig.at("area/hold"));

    blocked(&rig.bash("t1", "sh -c 'mv a b'"));
    blocked(&rig.powershell("t2", "powershell -Command \"Move-Item a b\""));
    passes(&rig.bash("t3", "sh -c 'echo hello'"));
}

#[test]
fn a_destination_known_only_to_a_folder_with_a_right_strictly_below_is_refused() {
    let rig = Rig::new();
    let parent = mk(&rig.at("area/parent"));
    rig.seed(&parent.join("inner"));
    let source = put(&rig.at("plain/f.txt"));

    let reason = blocked(&rig.bash("t1", &format!("mv {} {}/$name", slashes(&source), slashes(&parent))));
    assert!(reason.contains("only known down to"), "{reason}");
    assert!(rig.marks().is_empty());
    assert_eq!(rig.window("t1"), None);
}

#[test]
fn a_destination_known_down_to_a_folder_a_right_covers_is_marked_and_passes() {
    let rig = Rig::new();
    let parent = rig.at("area/parent");
    rig.seed(&parent);
    let source = put(&rig.at("plain/f.txt"));

    passes(&rig.bash("t1", &format!("mv {} {}/$name", slashes(&source), slashes(&parent))));
    assert_eq!(rig.marked(), vec![id_of(&parent)]);
}

#[test]
fn a_destination_known_down_to_a_folder_with_no_right_around_passes_with_no_mark() {
    let rig = Rig::new();
    rig.seed(&rig.at("area/hold"));
    let source = put(&rig.at("plain/f.txt"));
    let free = mk(&rig.at("plain/free"));

    passes(&rig.bash("t1", &format!("mv {} {}/$name", slashes(&source), slashes(&free))));
    assert!(rig.marks().is_empty());
}

#[test]
fn a_destination_behind_a_mktemp_variable_is_unknown_and_the_call_is_blocked() {
    let rig = Rig::new();
    let zone = rig.at("area/zone");
    rig.seed(&zone);
    let source = put(&rig.at("plain/f.txt"));
    let z = slashes(&zone);
    let s = slashes(&source);

    blocked(&rig.bash("t1", &format!("d=$(mktemp -d -p {z}); mv {s} \"$d/y\"")));
    blocked(&rig.bash("t2", &format!("mv {s} \"$(mktemp -d -p {z})/y\"")));
    blocked(&rig.bash("t3", &format!("d=$(mktemp -d -p {z}); mv {s} \"$d/../y\"")));
    assert!(rig.marks().is_empty());
    assert!(zone.read_dir().unwrap().next().is_none(), "no command is run");
}

#[test]
fn a_destination_through_a_junction_is_unknown_and_refused_when_a_right_exists() {
    let rig = Rig::new();
    let real = mk(&rig.at("area/real"));
    rig.seed(&real);
    let link = rig.at("plain/link");
    junction(&link, &real);
    let source = put(&rig.at("plain/f.txt"));

    blocked(&rig.bash("t1", &format!("mv {} {}/y", slashes(&source), slashes(&link))));
    blocked(&rig.bash("t2", &format!("mv {} {}", slashes(&source), slashes(&link))));
    assert!(rig.marks().is_empty());
}

#[test]
fn a_source_through_a_junction_is_not_under_the_holder() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let inside = put(&hold.join("a/f.txt"));
    let link = rig.at("plain/link");
    junction(&link, &hold.join("a"));
    let _ = inside;

    passes(&rig.bash("t1", &format!("mv {}/f.txt {}", slashes(&link), slashes(&hold))));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

// ------------------------------------------------------------ without a registry

#[test]
fn a_missing_data_folder_or_registry_means_no_right_and_the_call_passes_with_no_write() {
    let rig = Rig::new();
    let source = put(&rig.at("plain/f.txt"));
    let command = format!("mv {} {}", slashes(&source), slashes(&rig.at("area")));

    std::fs::remove_file(rig.home.join("moira.db")).unwrap();
    for f in ["moira.db-wal", "moira.db-shm"] {
        let _ = std::fs::remove_file(rig.home.join(f));
    }
    let out = rig.bash("t1", &command);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(!rig.home.join("moira.db").exists());

    let nowhere = rig.sb.root.join("nowhere");
    let out = rig.pre_with(&[("MOIRA_HOME", nowhere.display().to_string())], "Bash", "t2", &command);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(!nowhere.exists());
}

#[test]
fn every_other_event_and_every_other_tool_keeps_exit_zero_and_an_empty_stdout() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = put(&rig.at("plain/f.txt"));
    let command = format!("mv {} $dest", slashes(&source));

    for event in ["PostToolUse", "PostToolUseFailure", "PostToolBatch", "Stop", "SessionEnd"] {
        let out = rig.send(&[], &rig.payload(event, "Bash", "t1", &command));
        assert_eq!(out.status.code(), Some(0), "{event}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{event}");
    }
    let write = json!({
        "hook_event_name": "PreToolUse", "session_id": S1, "cwd": rig.at("plain").to_str(),
        "tool_name": "Write", "tool_use_id": "w1",
        "tool_input": {"file_path": rig.at("plain/new.txt").to_str(), "content": "x"},
    });
    passes(&rig.send(&[], &write));
    let read = rig.payload("PreToolUse", "Read", "r1", &command);
    passes(&rig.send(&[], &read));
}

// ------------------------------------------------------------ moves that reached a holder unmarked

/// A holder `area/hold`, and a folder `plain/data` to move into it.
fn held_world() -> (Rig, PathBuf, PathBuf) {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let data = mk(&rig.at("plain/data"));
    put(&data.join("precious.txt"));
    (rig, hold, data)
}

/// The move reaches the holder: the holder is marked, or the call is blocked.
/// In no case does it pass with the holder unmarked.
fn reached(rig: &Rig, out: &Output, command: &str) {
    match out.status.code() {
        Some(2) => {
            blocked(out);
        }
        Some(0) => assert!(rig.marked().contains(&id_of(&rig.at("area/hold"))), "{command}: passed unmarked, {}", stderr(out)),
        other => panic!("{command}: exit {other:?}"),
    }
}

fn blocked_with_no_mark(rig: &Rig, out: &Output, command: &str) {
    blocked(out);
    assert!(rig.marks().is_empty(), "{command}");
}

#[test]
fn a_mv_option_that_abbreviates_the_target_directory_still_marks_the_holder() {
    for form in ["--target {H}", "--t {H}", "--target={H}", "--target-dir {H}"] {
        let (rig, hold, data) = held_world();
        let b = put(&rig.at("plain/b"));
        let command = format!("mv {} {} {}", form.replace("{H}", &slashes(&hold)), slashes(&data), slashes(&b));
        reached(&rig, &rig.bash("t1", &command), &command);
        assert!(!rig.marks().is_empty(), "{command}");
    }
}

#[test]
fn a_mv_option_nobody_knows_makes_the_destination_unknown() {
    let (rig, hold, data) = held_world();
    let command = format!("mv --frobnicate {} {}/", slashes(&data), slashes(&hold));
    blocked_with_no_mark(&rig, &rig.bash("t1", &command), &command);
}

#[test]
fn a_wrapper_the_reader_did_not_know_still_marks_or_blocks() {
    for w in ["stdbuf -o0", "winpty", "nice -n5", "exec -a foo", "env --unset X", "timeout --signal=KILL 5", "busybox"] {
        let (rig, hold, data) = held_world();
        let command = format!("{w} mv {} {}/", slashes(&data), slashes(&hold));
        reached(&rig, &rig.bash("t1", &command), &command);
    }
    for w in ["nice --adjustment 5", "timeout --signal KILL 5", "timeout --kill-after 1 5", "xargs --max-args 1"] {
        let (rig, hold, data) = held_world();
        let command = format!("{w} mv {} {}/", slashes(&data), slashes(&hold));
        blocked_with_no_mark(&rig, &rig.bash("t1", &command), &command);
    }
}

#[test]
fn env_dash_c_and_dash_s_and_find_execdir_block_the_call() {
    let (rig, hold, data) = held_world();
    let (h, d) = (slashes(&hold), slashes(&data));
    for command in [
        format!("env -C {h} mv {d} ."),
        format!("env --chdir={h} mv {d} ."),
        format!("env -S 'mv {d} {h}/'"),
        format!("find {} -maxdepth 2 -name data -execdir mv {{}} ../../area/hold/ \\;", slashes(&rig.at("plain"))),
        format!("find {} -name data -okdir mv {{}} ../../area/hold/ \\;", slashes(&rig.at("plain"))),
    ] {
        blocked_with_no_mark(&rig, &rig.bash("t1", &command), &command);
    }
}

#[test]
fn a_glob_or_a_dynamic_part_followed_by_dotdot_makes_the_word_unknown() {
    let (rig, hold, data) = held_world();
    mk(&hold.join("s"));
    mk(&rig.at("area/free/s"));
    let (h, d, free) = (slashes(&hold), slashes(&data), slashes(&rig.at("area/free")));

    let source_climbs = format!("mv {h}/*/../../../plain/data {h}/x");
    reached(&rig, &rig.bash("t1", &source_climbs), &source_climbs);
    assert_eq!(rig.marked(), vec![id_of(&hold)]);

    for command in [
        format!("mv {d} {free}/*/../../hold/"),
        format!("mv {d} \"{free}/$(echo s)/../../hold/\""),
        format!("mv {d} {free}/$s/../../hold/"),
    ] {
        blocked(&rig.bash("t2", &command));
    }
}

#[test]
fn a_destination_behind_a_generator_is_blocked_whatever_the_substitution_prints() {
    let (rig, hold, data) = held_world();
    let (h, d, tmpz) = (slashes(&hold), slashes(&data), slashes(&rig.at("tmpz")));
    for command in [
        format!("d=$(mktemp -d -p {tmpz} >/dev/null; echo {h}); mv {d} \"$d/\""),
        format!("export TMPDIR={h}; d=$(mktemp -d); mv {d} \"$d/\""),
        format!("cd {h} && d=$(mktemp -d dXXXXXX) && mv {d} \"$d/\""),
        format!("d=$(mktemp -d); printf -v d %s {h}; mv {d} \"$d/\""),
        format!("d=$(mktemp -d -p {tmpz}); d+=/../hold; mv {d} \"$d/\""),
        format!("f() {{ d={h}; }}; d=$(mktemp -d -p {tmpz}); f; mv {d} \"$d/\""),
    ] {
        blocked_with_no_mark(&rig, &rig.bash("t1", &command), &command);
    }
    assert!(data.join("precious.txt").exists(), "no command is run");
}

#[test]
fn cdpath_popd_and_home_make_the_folder_the_move_runs_in_unknown() {
    let (rig, hold, data) = held_world();
    let (h, d, area, plain) = (slashes(&hold), slashes(&data), slashes(&rig.at("area")), slashes(&rig.at("plain")));
    for command in [
        format!("CDPATH={area}; cd hold && mv {d} ."),
        format!("pushd {h} && pushd {plain} && popd && mv {d} ."),
        format!("HOME={h}; mv {d} ~/"),
    ] {
        blocked_with_no_mark(&rig, &rig.bash("t1", &command), &command);
    }
    let literal = format!("HOME={h}; mv {d} \"$HOME/\"");
    reached(&rig, &rig.bash("t2", &literal), &literal);
}

#[test]
fn a_cdpath_in_the_hook_environment_poisons_a_relative_cd() {
    let (rig, hold, data) = held_world();
    let command = format!("cd hold && mv {} .", slashes(&data));
    let cwd = rig.at("area");
    let mut payload = rig.payload("PreToolUse", "Bash", "t1", &command);
    payload["cwd"] = json!(cwd.to_str());
    let out = rig.send(&[("CDPATH", slashes(&rig.at("area")))], &payload);
    assert!(rig.marks().is_empty());
    blocked(&out);
    let _ = hold;
}

#[test]
fn a_working_folder_that_does_not_normalise_cannot_hide_a_move() {
    let (rig, hold, data) = held_world();
    for (n, name) in ["w\u{200b}", "dot.", "sp ace."].into_iter().enumerate() {
        let weird = rig.sb.root.join(name);
        let command = format!("mv {} {}/", slashes(&data), slashes(&hold));
        let out = rig.pre_in(&weird, "Bash", &format!("t{n}"), &command);
        assert_eq!(out.status.code(), Some(0), "{name}: {}", stderr(&out));
        assert_eq!(rig.marked(), vec![id_of(&hold)], "{name}");
        let relative = rig.pre_in(&weird, "Bash", &format!("r{n}"), &format!("mv {} dest", slashes(&data)));
        blocked(&relative);
    }
}

#[test]
fn a_payload_without_a_working_folder_cannot_hide_a_move() {
    let (rig, hold, data) = held_world();
    let mut payload = rig.payload("PreToolUse", "Bash", "t1", &format!("mv {} {}/", slashes(&data), slashes(&hold)));
    payload.as_object_mut().unwrap().remove("cwd");
    let out = rig.send(&[], &payload);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn a_registry_that_cannot_be_read_blocks_a_move_and_nothing_else() {
    let (rig, hold, data) = held_world();
    for f in ["moira.db-wal", "moira.db-shm"] {
        let _ = std::fs::remove_file(rig.home.join(f));
    }
    std::fs::write(rig.home.join("moira.db"), b"this is not a database at all, not even close, no").unwrap();

    let reason = blocked(&rig.bash("t1", &format!("mv {} {}/", slashes(&data), slashes(&hold))));
    assert!(reason.contains("could not be recorded"), "{reason}");
    assert_eq!(rig.window("t1"), None);
    passes(&rig.bash("t2", "ls"));
}

#[test]
fn a_move_whose_source_is_a_holder_marks_the_holder_even_when_the_destination_is_under_no_right() {
    let (rig, hold, data) = held_world();
    mk(&rig.at("area/free"));
    let h = rig.at("area/free/h");
    let command = format!("mv {} {} && mv {} {}/", slashes(&hold), slashes(&h), slashes(&data), slashes(&h));
    passes(&rig.bash("t1", &command));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn a_move_whose_source_contains_a_holder_marks_that_holder() {
    let (rig, hold, _data) = held_world();
    mk(&rig.at("plain/free"));
    passes(&rig.bash("t1", &format!("mv {} {}/", slashes(&rig.at("area")), slashes(&rig.at("plain/free")))));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn a_renamed_holder_is_marked_too() {
    let (rig, hold, _data) = held_world();
    passes(&rig.bash("t1", &format!("ren {} moved", slashes(&hold))));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
}

#[test]
fn a_powershell_splat_or_script_block_reaching_the_holder_is_blocked() {
    let (rig, hold, data) = held_world();
    for command in [
        format!("$p = @{{Path='{}'; Destination='{}'}}; Move-Item @p", data.display(), hold.display()),
        format!("Move-Item {} @p", data.display()),
        format!("foreach ($f in @('{}')) {{ Move-Item \"${{f}}put\" \"$f\" }}", hold.display()),
    ] {
        blocked_with_no_mark(&rig, &rig.powershell("t1", &command), &command);
    }
}

/// Each template is run in a fresh world (a holder `area/hold`, a folder `plain/data`): the move
/// reaches the holder, so the holder is marked or the call is blocked.
fn every_template_reaches_the_holder(tool: &str, cwd: &str, templates: &[&str]) {
    for template in templates {
        let rig = Rig::new();
        let hold = rig.at("area/hold");
        rig.seed(&hold);
        let data = mk(&rig.at("plain/data"));
        put(&data.join("precious.txt"));
        mk(&rig.at("area/free/s"));
        mk(&hold.join("s"));
        let win = |p: &Path| p.to_str().unwrap().to_string();
        let command = template
            .replace("{Hw}", &win(&hold))
            .replace("{Dw}", &win(&data))
            .replace("{Pw}", &win(&rig.at("plain")))
            .replace("{H}", &slashes(&hold))
            .replace("{D}", &slashes(&data))
            .replace("{P}", &slashes(&rig.at("plain")))
            .replace("{A}", &slashes(&rig.at("area")))
            .replace("{Z}", &slashes(&rig.at("tmpz")));
        let cwd = if cwd == "hold" { hold.clone() } else { rig.at(cwd) };
        let out = rig.pre_in(&cwd, tool, "t1", &command);
        reached(&rig, &out, &command);
    }
}

#[test]
fn a_move_run_by_a_script_behind_a_wrapper_or_an_unknown_command_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "timeout 5 sh -c 'mv {D} {H}/'",
            "nohup bash -c 'mv {D} {H}/'",
            "echo {D} | xargs -I@ sh -c 'mv @ {H}/'",
            "find {P} -maxdepth 1 -name data -exec sh -c 'mv \"$1\" {H}/' _ {} \\;",
            "chrt 5 bash -c 'mv {D} {H}/'",
            "wsl sh -c 'mv {D} {H}/'",
        ],
    );
}

#[test]
fn the_msys_form_of_the_cmd_switches_reaches_the_holder() {
    every_template_reaches_the_holder("Bash", "plain", &["cmd //c \"move {Dw} {Hw}\"", "cmd //k \"move {Dw} {Hw}\"", "cmd //r \"move {Dw} {Hw}\""]);
}

#[test]
fn a_program_a_shell_reads_from_its_input_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "bash <<< \"mv {D} {H}/\"",
            "echo \"mv {D} {H}/\" | bash",
            "printf '%s\\n' \"mv {D} {H}/\" | sh -s",
            "cat <<EOF | bash\nmv {D} {H}/\nEOF",
            "source <(echo \"mv {D} {H}/\")",
            ". <(echo \"mv {D} {H}/\")",
            "bash <(echo \"mv {D} {H}/\")",
        ],
    );
    every_template_reaches_the_holder("PowerShell", "plain", &["'Move-Item {Dw} {Hw}' | iex", "\"Move-Item {Dw} {Hw}\" | Invoke-Expression"]);
}

#[test]
fn move_item_with_no_destination_goes_to_the_current_folder_or_takes_it_from_the_pipeline() {
    every_template_reaches_the_holder(
        "PowerShell",
        "hold",
        &["Move-Item {Dw}", "mi {Dw}", "Move-Item -Path {Dw}", "Move-Item -LiteralPath {Dw}"],
    );
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &[
            "Set-Location {Hw}; Move-Item {Dw}",
            "[pscustomobject]@{Destination='{Hw}'} | Move-Item {Dw}",
            "Get-Item {Dw} | Move-Item",
        ],
    );
}

#[test]
fn any_unambiguous_prefix_of_a_powershell_parameter_and_an_interpreter_started_by_start_process_reach_the_holder() {
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &[
            "powershell -Comm \"Move-Item {Dw} {Hw}\"",
            "pwsh -c \"Move-Item {Dw} {Hw}\"",
            "pwsh -CommandWithArgs \"Move-Item {Dw} {Hw}\"",
            "Start-Process pwsh -ArgumentList '-Command', 'Move-Item {Dw} {Hw}' -Wait",
            "Start-Process cmd -ArgumentList '/c move {Dw} {Hw}'",
            "Start-Job { Move-Item {Dw} {Hw} }",
            "$d='{Hw}'; Move-Item {Dw} $d",
        ],
    );
    every_template_reaches_the_holder("PowerShell", "plain", &["Move-Item {Dw} {Hw}; powershell -enc QQBCAEMA"]);
}

#[test]
fn pushd_without_a_folder_pushd_plus_n_and_the_powershell_pops_leave_the_folder_unknown() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "pushd {H} && pushd {P} && pushd +1 && mv {D} .",
            "pushd {H} && pushd {P} && pushd && mv {D} .",
            "pushd {H} && pushd {P} && pushd -0 && mv {D} .",
            "pushd \"$(echo {H})\" && mv {D} .",
        ],
    );
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &["Push-Location {Hw}; Push-Location {Pw}; Pop-Location; Move-Item {Dw} .", "pushd {Hw}; popd; Move-Item {Dw} ."],
    );
}

#[test]
fn a_prefix_source_marks_the_holders_in_and_below_its_folder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "mv {A}/ho* {A}/free/h && mv {D} {A}/free/h/",
            "mv \"{A}/$(echo hold)\" {A}/free/h && mv {D} {A}/free/h/",
        ],
    );
    let (rig, hold, data) = held_world();
    passes(&rig.bash("t1", &format!("mv {}/ho* {}/free/h", slashes(&rig.at("area")), slashes(&rig.at("area")))));
    assert_eq!(rig.marked(), vec![id_of(&hold)]);
    let _ = data;
}

#[test]
fn an_unknown_source_in_a_command_with_several_moves_is_blocked_while_a_right_exists() {
    let (rig, hold, data) = held_world();
    let command = format!("mv $src {}/free/h; mv {} {}/free/h/", slashes(&rig.at("area")), slashes(&data), slashes(&rig.at("area")));
    blocked_with_no_mark(&rig, &rig.bash("t1", &command), &command);
    // The same single move marks, if it can, and is not blocked for its source alone.
    passes(&rig.bash("t2", &format!("mv $src {}", slashes(&hold))));
}

#[test]
fn a_move_in_the_text_of_a_remote_or_data_command_is_not_a_move_on_this_machine() {
    for template in [
        "ssh host 'mv {D} {H}/'",
        "ssh host mv {D} {H}/",
        "scp -q a.txt 'host:mv {D} {H}/'",
        "curl -d 'mv {D} {H}/' http://example.com/",
        "notes-cli store 'a note that says mv {D} {H}/ loses the link'",
        "notes-cli store \"a note that says mv {D} {H}/ loses the link\"",
        "tool --message 'move it: mv {D} {H}/'",
    ] {
        let (rig, hold, data) = held_world();
        let command = template.replace("{D}", &slashes(&data)).replace("{H}", &slashes(&hold));
        passes(&rig.bash("t1", &command));
        assert!(rig.marks().is_empty(), "{command}");
    }
}

#[test]
fn a_quoted_text_with_spaces_given_to_a_launcher_is_still_a_move_with_an_unknown_destination() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "wsl -e bash -c 'mv {D} {H}/'",
            "chrt 5 sh -c \"mv {D} {H}/\"",
            "sh -c 'mv {D} {H}/'",
            "bash -c \"mv {D} {H}/\"",
            "docker run --rm -v {P}:/work alpine sh -c 'mv {D} {H}/'",
            "python3 -c 'import os; os.system(\"mv {D} {H}/\")'",
            "env X=1 timeout 5 sh -c 'mv {D} {H}/'",
        ],
    );
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &["pwsh -Command \"Move-Item {Dw} {Hw}\"", "powershell -NoProfile -Command \"Move-Item {Dw} {Hw}\""],
    );
}

#[test]
fn a_bare_move_word_given_to_an_unknown_command_is_still_a_move_with_an_unknown_destination() {
    every_template_reaches_the_holder("Bash", "plain", &["frobnicate mv {D} {H}/"]);
}

#[test]
fn a_shell_behind_a_launcher_the_reader_does_not_know_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "uv run sh -c 'mv {D} {H}/'",
            "poetry run bash -c \"mv {D} {H}/\"",
            "direnv exec . sh -c 'mv {D} {H}/'",
            "dotenv -- sh -c 'mv {D} {H}/'",
            "strace -f sh -c 'mv {D} {H}/'",
            "gsudo sh -c 'mv {D} {H}/'",
            "gsudo bash -lc 'mv {D} {H}/'",
        ],
    );
}

#[test]
fn a_launcher_with_a_script_flag_of_its_own_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "npx -c 'mv {D} {H}/'",
            "npm exec -c 'mv {D} {H}/'",
            "script -qc 'mv {D} {H}/' /dev/null",
            "hyperfine 'mv {D} {H}/'",
            "nix-shell --run 'mv {D} {H}/'",
        ],
    );
}

#[test]
fn a_shell_name_and_a_script_flag_inside_a_quoted_text_do_not_make_a_launcher() {
    for template in [
        "notes-cli store 'run sh -c mv {D} {H}/ later'",
        "tool --message \"say sh -c then mv {D} {H}/ or not\"",
        "git commit -m 'use bash -c to mv {D} {H}/'",
        "npm install --save-dev 'a package mv {D}'",
    ] {
        let (rig, hold, data) = held_world();
        let command = template.replace("{D}", &slashes(&data)).replace("{H}", &slashes(&hold));
        passes(&rig.bash("t1", &command));
        assert!(rig.marks().is_empty(), "{command}");
    }
}

#[test]
fn a_wrapper_in_front_of_a_remote_command_passes_like_the_remote_command_alone() {
    for template in [
        "timeout 10 ssh host 'mv {D} {H}/'",
        "nice ssh host 'mv {D} {H}/'",
        "nice -n 5 ssh host 'mv {D} {H}/'",
        "winpty ssh host 'mv {D} {H}/'",
        "timeout 10 ssh host mv {D} {H}/",
        "timeout -s KILL 10 scp -q a.txt 'host:mv {D} {H}/'",
        "nohup curl -d 'mv {D} {H}/' http://example.com/",
    ] {
        let (rig, hold, data) = held_world();
        let command = template.replace("{D}", &slashes(&data)).replace("{H}", &slashes(&hold));
        passes(&rig.bash("t1", &command));
        assert!(rig.marks().is_empty(), "{command}");
    }
}

#[test]
fn a_wrapped_ssh_or_scp_that_runs_a_local_command_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "timeout 10 ssh -o ProxyCommand='mv {D} {H}/' host true",
            "nice ssh -o LocalCommand='mv {D} {H}/' -o PermitLocalCommand=yes host",
            "timeout 10 scp -S 'sh -c \"mv {D} {H}/\"' a.txt host:b",
            "timeout 10 scp -qS 'sh -c \"mv {D} {H}/\"' a.txt host:b",
            "timeout 10 ssh host cat <(mv {D} {H}/)",
            "winpty ssh -o KnownHostsCommand='mv {D} {H}/' host true",
        ],
    );
}

#[test]
fn a_launcher_in_front_of_an_interpreter_or_a_long_shell_path_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &[
            "uv run python -c \"import os; os.system('mv {D} {H}/')\"",
            "poetry run python3 -c \"import os; os.system('mv {D} {H}/')\"",
            "uv run \"C:/Program Files/Git/bin/bash.exe\" -c 'mv {D} {H}/'",
            "npx tsx -e \"require('child_process').execSync('mv {D} {H}/')\"",
        ],
    );
}

#[test]
fn a_powershell_text_run_by_invoke_expression_that_calls_a_method_reaches_the_holder() {
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &[
            "Invoke-Expression \"(Get-Item {Dw}).MoveTo('{Hw}\\data')\"",
            "Write-Output \"(Get-Item {Dw}).MoveTo('{Hw}\\data')\" | Invoke-Expression",
            "Write-Output \"(Get-Item {Dw}).MoveTo('{Hw}\\data')\" | iex",
            "Write-Output (Invoke-Expression \"(Get-Item {Dw}).MoveTo('{Hw}\\data')\")",
        ],
    );
}

#[test]
fn a_powershell_hashtable_a_foreach_method_name_and_a_static_move_in_a_write_command_reach_the_holder() {
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &[
            "Write-Output @{ r = (Move-Item {Dw} {Hw} -PassThru) }",
            "Get-Item {Dw} | ForEach-Object MoveTo '{Hw}\\data'",
            "Get-Item {Dw} | % MoveTo '{Hw}\\data'",
            "Write-Host ([Microsoft.VisualBasic.FileIO.FileSystem]::MoveDirectory('{Dw}', '{Hw}\\data'))",
            "Write-Host ([IO.File]::Move('{Dw}', '{Hw}\\data'))",
        ],
    );
}

#[test]
fn a_move_a_wrapper_runs_locally_still_reaches_the_holder() {
    every_template_reaches_the_holder(
        "Bash",
        "plain",
        &["timeout 10 mv {D} {H}/", "nice sh -c 'mv {D} {H}/'", "winpty bash -c 'mv {D} {H}/'", "timeout 10 uv run sh -c 'mv {D} {H}/'"],
    );
}

#[test]
fn a_powershell_move_inside_a_grouping_parenthesis_reaches_the_holder() {
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &[
            "Write-Output (Move-Item {Dw} {Hw} -PassThru)",
            "Set-Content out.txt (mv {Dw} {Hw})",
            "Out-File -InputObject (move {Dw} {Hw}) o.txt",
            "Test-Path (Move-Item {Dw} {Hw})",
            "Get-Item (robocopy {Dw} {Hw} /MOVE)",
            "echo (cmd /c move {Dw} {Hw})",
            "Write-Output @(Move-Item {Dw} {Hw})",
            "Write-Output ((Move-Item {Dw} {Hw}))",
        ],
    );
}

#[test]
fn a_powershell_moveto_or_static_move_call_reaches_the_holder_whatever_starts_the_segment() {
    every_template_reaches_the_holder(
        "PowerShell",
        "plain",
        &[
            "(Get-Item {Dw}).MoveTo('{Hw}\\data')",
            "(gi {Dw}).MoveTo('{Hw}\\data')",
            "(Get-ChildItem {Pw})[0].MoveTo('{Hw}\\data')",
            "Write-Host (Get-Item {Dw}).MoveTo('{Hw}\\data')",
            "[IO.Directory]::Move('{Dw}', '{Hw}\\data')",
            "(Get-Item {Dw}).MoveTo(\"{Hw}\\data\")",
        ],
    );
}
