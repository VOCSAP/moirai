//! `moira hook` for Bash and PowerShell calls: the folders a command may make
//! without naming them, and the working folder, are read flat before and after
//! the call. A right is granted for the single new folder of a zone and only
//! when no other session was at work; the working folder only ever renews. The
//! harness creates the folders itself between the Pre and the Post; no command
//! of a payload is ever run. The binary tests run with a cleared environment
//! and the test redirections, on folders under a fresh temporary folder they own.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{real_now, sandbox, RealTrash, Sandbox};
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{JournalRow, Origin, Registry, Right};
use moira::windows::{self, NewWindow, State, WindowStore};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
const S2: &str = "22222222-2222-4222-8222-222222222222";
const DAY: i64 = 86_400;
const COUNTED_BUDGET: &str = "hook_budget_spent:1000000";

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

fn slashes(p: &Path) -> String {
    p.to_str().unwrap().replace('\\', "/")
}

fn paths(list: &[PathBuf]) -> Vec<String> {
    let mut v: Vec<String> = list.iter().map(|p| p.to_str().unwrap().to_string()).collect();
    v.sort();
    v
}

impl Rig {
    /// A main database and a configuration with a `touched` location, a
    /// `created` one and a `protected` one. Elsewhere the default is `created`.
    fn new() -> Rig {
        let sb = sandbox();
        let rig = Rig { home: sb.root.join("home"), _real: RealTrash::watch(&sb.root), sb };
        Registry::create(&rig.home).unwrap();
        for d in ["touch", "created", "prot", "plain", "tz", "tmpz"] {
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
        // A windows database created in the minutes before a call counts as lost windows.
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

    fn payload_of(&self, session: &str, event: &str, tool: &str, id: &str, cwd: &Path, command: &str) -> Value {
        let mut p = json!({
            "hook_event_name": event,
            "session_id": session,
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

    fn payload(&self, event: &str, tool: &str, id: &str, cwd: &Path, command: &str) -> Value {
        self.payload_of(S1, event, tool, id, cwd, command)
    }

    fn pre(&self, extra: &[(&str, String)], tool: &str, id: &str, cwd: &Path, command: &str) {
        silent(&self.send_with(extra, "PreToolUse", &self.payload("PreToolUse", tool, id, cwd, command)));
    }

    fn post(&self, extra: &[(&str, String)], tool: &str, id: &str, cwd: &Path, command: &str) {
        silent(&self.send_with(extra, "PostToolUse", &self.payload("PostToolUse", tool, id, cwd, command)));
    }

    /// Pre, the effect the command would have, Post; every output is silent.
    fn call(&self, extra: &[(&str, String)], tool: &str, id: &str, cwd: &Path, command: &str, effect: impl FnOnce()) {
        self.pre(extra, tool, id, cwd, command);
        effect();
        self.post(extra, tool, id, cwd, command);
    }

    fn bash(&self, id: &str, cwd: &Path, command: &str, effect: impl FnOnce()) {
        self.call(&[], "Bash", id, cwd, command, effect);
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

    fn store(&self) -> WindowStore {
        WindowStore::open(&self.home).unwrap()
    }

    /// The database file and what its log holds: any reader leaves an empty log behind.
    fn main_db(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let log = std::fs::read(self.home.join("moira.db-wal")).ok().filter(|b| !b.is_empty());
        (std::fs::read(self.home.join("moira.db")).unwrap(), log)
    }
}

fn junction(link: &Path, target: &Path) {
    let status = Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap().status;
    assert!(status.success());
}

// ------------------------------------------------------------ what a Pre reads

#[test]
fn the_pre_of_a_call_that_may_write_reads_its_working_folder_and_a_read_only_one_reads_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.pre(&[], "Bash", "t1", &plain, "cargo build");
    rig.pre(&[], "Bash", "t2", &plain, "ls -la");
    rig.pre(&[], "Bash", "t3", &plain, "mktemp -d");
    let mut store = rig.store();
    let one = store.take_inventories(S1, "t1").unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!((one[0].cwd, one[0].zone, one[0].complete), (true, false, true));
    assert_eq!(one[0].root, plain.to_str().unwrap());
    assert!(store.take_inventories(S1, "t2").unwrap().is_empty());
    let three = store.take_inventories(S1, "t3").unwrap();
    assert_eq!(three.iter().map(|i| (i.cwd, i.zone)).collect::<Vec<_>>(), [(true, false), (false, true)]);
}

#[test]
fn a_working_folder_that_is_also_the_zone_is_read_once_with_both_roles() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.pre(&[], "Bash", "t1", &zone, "mktemp -d");
    let rows = rig.store().take_inventories(S1, "t1").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].cwd, rows[0].zone), (true, true));
}

#[test]
fn a_background_call_reads_no_folder() {
    let rig = Rig::new();
    let mut pre = rig.payload("PreToolUse", "Bash", "bg", &rig.at("plain"), "mktemp -d");
    pre["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PreToolUse", &pre));
    assert!(rig.store().take_inventories(S1, "bg").unwrap().is_empty());
}

#[test]
fn the_inventories_of_a_window_are_deleted_by_a_post_whatever_the_outcome() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("ok", &plain, "mktemp -d", || {});
    rig.pre(&[], "Bash", "bad", &plain, "mktemp -d");
    let mut failed = rig.payload("PostToolUseFailure", "Bash", "bad", &plain, "mktemp -d");
    failed["error"] = json!("Exit code 1");
    silent(&rig.send("PostToolUseFailure", &failed));
    rig.pre(&[], "Bash", "int", &plain, "mktemp -d");
    let mut interrupted = rig.payload("PostToolUse", "Bash", "int", &plain, "mktemp -d");
    interrupted["tool_response"] = json!({"stdout": "", "interrupted": true});
    silent(&rig.send("PostToolUse", &interrupted));
    let mut store = rig.store();
    for id in ["ok", "bad", "int"] {
        assert!(store.take_inventories(S1, id).unwrap().is_empty(), "{id}");
    }
}

// ------------------------------------------------------------ zone grants

#[test]
fn mktemp_d_grants_the_single_new_folder_of_the_temporary_folder_and_journals_it() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.AbCdE12345"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.AbCdE12345")]));
    let right = &rig.rights()[0];
    assert_eq!((right.origin, right.scope.as_str()), (Origin::Hook, format!("session:{S1}").as_str()));
    assert!(right.moved_in_floor.is_some(), "a created folder carries a floor");
    assert_eq!(rig.windows_state("t1"), Some(State::Closed));
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].file.as_str(), rows[0].folder.as_str()), (zone.join("tmp.AbCdE12345").to_str().unwrap(), right.path.as_str()));
}

#[test]
fn a_folder_made_by_a_generator_in_an_assignment_and_filled_afterwards_is_granted() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "D=$(mktemp -d); touch $D/f", || {
        put(&zone.join("tmp.X1y2Z3w4V5").join("f"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.X1y2Z3w4V5")]));
}

#[test]
fn mktemp_d_with_a_directory_grants_the_new_folder_under_it() {
    let rig = Rig::new();
    let tz = rig.at("tz");
    rig.bash("t1", &rig.at("plain"), &format!("mktemp -d -p {}", slashes(&tz)), || {
        mk(&tz.join("tmp.Y2a1b2c3d4"));
    });
    rig.bash("t2", &rig.at("plain"), &format!("mktemp --directory --tmpdir={}", slashes(&tz)), || {
        mk(&tz.join("tmp.Y3a1b2c3d4"));
    });
    rig.bash("t3", &rig.at("plain"), &format!("mktemp -d {}/pre.XXXX", slashes(&tz)), || {
        mk(&tz.join("pre.Z4k9"));
    });
    assert_eq!(rig.right_paths(), paths(&[tz.join("tmp.Y2a1b2c3d4"), tz.join("tmp.Y3a1b2c3d4"), tz.join("pre.Z4k9")]));
}

#[test]
fn a_new_folder_of_another_place_than_the_one_the_generator_names_grants_nothing() {
    let rig = Rig::new();
    let tz = rig.at("tz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&tz.join("elsewhere"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn tmpdir_of_the_hook_environment_is_the_zone_of_mktemp_d_and_temp_is_then_left_alone() {
    let rig = Rig::new();
    let (tmpz, tz) = (rig.at("tmpz"), rig.at("tz"));
    let env = [("TMPDIR", tz.to_str().unwrap().to_string())];
    rig.call(&env, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&tz.join("tmp.viatmpdir1"));
        mk(&tmpz.join("tmp.viatemp123"));
    });
    assert_eq!(rig.right_paths(), paths(&[tz.join("tmp.viatmpdir1")]));
}

#[test]
fn a_zone_named_without_a_generator_never_grants_whatever_the_new_folder() {
    // A single new folder of a plausible shape, in a zone a command names by
    // its own words: nothing says this call made it.
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let plain = rig.at("plain");
    for (n, (tool, command)) in [
        ("Bash", "cp x /tmp"),
        ("Bash", "tar -C $TEMP -xf a.tar"),
        ("Bash", "mkdir /tmp/run-$RANDOM"),
        ("Bash", "mkdir /tmp/$N"),
        ("Bash", "cp x \"${TMPDIR:-/tmp}\""),
        ("PowerShell", "$n = [guid]::NewGuid(); New-Item -ItemType Directory -Path (Join-Path $env:TEMP $n)"),
        ("PowerShell", "New-Item -ItemType Directory -Path $env:TEMP -Name $n"),
        ("PowerShell", "mkdir \"$env:TEMP\\build-$(Get-Random)\""),
    ]
    .iter()
    .enumerate()
    {
        rig.call(&[], tool, &format!("t{n}"), &plain, command, || {
            mk(&zone.join(format!("tmp.plainnamed{n}")));
        });
    }
    assert!(rig.rights().is_empty());
}

#[test]
fn a_zone_named_without_a_generator_renews_the_rights_that_cover_it_and_journals_the_new_child() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &rig.at("plain"), "cp x /tmp", || {
        mk(&zone.join("whatever"));
    });
    let rights = rig.rights();
    assert_eq!(rights.len(), 1, "no right is born");
    assert!(rights[0].expires_at >= real_now() + DAY - 5, "{} from {}", rights[0].expires_at, seeded.expires_at);
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file, zone.join("whatever").to_str().unwrap());
}

#[test]
fn a_zone_named_without_a_generator_and_a_change_nobody_covers_writes_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let before = rig.main_db();
    rig.bash("t1", &rig.at("plain"), "cp x /tmp", || {
        mk(&zone.join("whatever"));
    });
    assert!(rig.rights().is_empty());
    assert_eq!(rig.main_db(), before);
}

#[test]
fn a_zone_named_by_a_reading_verb_renews_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &rig.at("plain"), "ls /tmp", || {
        mk(&zone.join("whatever"));
    });
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
}

#[test]
fn two_new_folders_in_the_zone_grant_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "for i in 1 2; do mktemp -d; done", || {
        mk(&zone.join("tmp.aaaaaaaaaa"));
        mk(&zone.join("tmp.bbbbbbbbbb"));
    });
    assert!(rig.rights().is_empty());
    assert_eq!(rig.windows_state("t1"), Some(State::Closed));
}

#[test]
fn a_new_folder_beside_a_new_junction_grants_nothing() {
    let rig = Rig::new();
    let (zone, tz) = (rig.at("tmpz"), rig.at("tz"));
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.realrealre"));
        junction(&zone.join("tmp.linklinkli"), &tz);
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_single_new_junction_grants_nothing() {
    let rig = Rig::new();
    let (zone, tz) = (rig.at("tmpz"), rig.at("tz"));
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        junction(&zone.join("tmp.linklinkli"), &tz);
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn only_new_files_in_the_zone_grant_nothing_and_a_new_file_beside_one_new_folder_does_not_hinder() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        put(&zone.join("only.txt"), "x");
    });
    assert!(rig.rights().is_empty());
    rig.bash("t2", &rig.at("plain"), "mktemp -d", || {
        put(&zone.join("other.txt"), "x");
        mk(&zone.join("tmp.dirdirdir1"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.dirdirdir1")]));
}

#[test]
fn a_new_folder_that_is_gone_at_the_post_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "d=$(mktemp -d); rmdir $d", || {
        mk(&zone.join("tmp.gonegone12"));
        std::fs::remove_dir(zone.join("tmp.gonegone12")).unwrap();
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_folder_that_was_moved_in_keeps_its_older_creation_date_and_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let source = mk(&rig.at("tz").join("old"));
    std::thread::sleep(Duration::from_millis(100));
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        std::fs::rename(&source, zone.join("tmp.movedmove1")).unwrap();
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_zone_replaced_between_the_pre_and_the_post_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        std::fs::remove_dir(&zone).unwrap();
        mk(&zone.join("tmp.freshfresh"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_zone_that_is_a_junction_is_not_read_and_grants_nothing() {
    let rig = Rig::new();
    let zone = mk(&rig.at("tz").join("real"));
    let link = rig.at("plain").join("zonelink");
    junction(&link, &zone);
    let env = [("TEMP", link.to_str().unwrap().to_string()), ("TMP", link.to_str().unwrap().to_string())];
    rig.call(&env, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_zone_on_a_network_drive_is_not_read_and_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let letter = zone.to_str().unwrap()[..1].to_string();
    let remote = [("MOIRA_FAULT", format!("{COUNTED_BUDGET},hook_remote_drive:{letter}"))];
    rig.call(&remote, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_folder_that_is_both_named_and_new_in_a_generator_zone_is_one_right_and_one_journal_row() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mkdir /tmp/tmp.mmmmmmmmmm; mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join(MADE)]));
    assert_eq!(rig.journal().len(), 1);
}

#[test]
fn a_zone_named_only_by_a_move_verb_grants_nothing_even_with_a_fresh_creation_date() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mv ../tz/src /tmp/", || {
        mk(&zone.join("src"));
    });
    assert!(rig.rights().is_empty());
    assert!(rig.store().take_inventories(S1, "t1").unwrap().is_empty());
}

#[test]
fn a_covering_right_of_the_zone_is_renewed_with_the_grant_in_one_transaction() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.newnewnew1"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.clone(), zone.join("tmp.newnewnew1")]));
    let held = rig.rights().into_iter().find(|r| r.path == zone.to_str().unwrap()).unwrap();
    assert!(held.expires_at >= real_now() + DAY - 5);
    assert_eq!(rig.journal().len(), 2);
}

#[test]
fn a_zone_in_a_protected_location_grants_nothing() {
    let rig = Rig::new();
    let prot = rig.at("prot");
    let env = [("TEMP", prot.to_str().unwrap().to_string()), ("TMP", prot.to_str().unwrap().to_string())];
    rig.call(&env, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&prot.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_call_in_the_temporary_folder_itself_grants_the_new_folder_once() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &zone, "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.mmmmmmmmmm")]));
    assert_eq!(rig.journal().len(), 1);
}

// ------------------------------------------------------------ other sessions

#[test]
fn a_window_of_another_session_that_is_still_open_blocks_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    silent(&rig.send("PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_window_of_another_session_of_any_tool_that_ended_during_the_call_blocks_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let at = |n: i64| [("MOIRA_NOW", (t + n).to_string())];
    let mut write_pre = rig.payload_of(S2, "PreToolUse", "Write", "other", &rig.at("tz"), "");
    write_pre["tool_input"] = json!({"file_path": rig.at("tz").join("f.txt").to_str()});
    silent(&rig.send_with(&at(-50), "PreToolUse", &write_pre));
    rig.pre(&at(0), "Bash", "t1", &rig.at("plain"), "mktemp -d");
    mk(&zone.join("tmp.mmmmmmmmmm"));
    let mut write_post = rig.payload_of(S2, "PostToolUse", "Write", "other", &rig.at("tz"), "");
    write_post["tool_input"] = write_pre["tool_input"].clone();
    silent(&rig.send_with(&at(1), "PostToolUse", &write_post));
    rig.post(&at(2), "Bash", "t1", &rig.at("plain"), "mktemp -d");
    assert!(rig.rights().is_empty());
}

#[test]
fn a_window_of_another_session_closed_in_the_second_the_call_opened_still_blocks_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let at = |n: i64| [("MOIRA_NOW", (t + n).to_string())];
    silent(&rig.send_with(&at(-30), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    silent(&rig.send_with(&at(0), "PostToolUse", &rig.payload_of(S2, "PostToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    rig.call(&at(0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_window_of_another_session_closed_before_the_call_opened_does_not_block_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let at = |n: i64| [("MOIRA_NOW", (t + n).to_string())];
    silent(&rig.send_with(&at(-30), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    silent(&rig.send_with(&at(-20), "PostToolUse", &rig.payload_of(S2, "PostToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    rig.call(&at(0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.mmmmmmmmmm")]));
}

#[test]
fn a_window_of_another_session_opened_in_the_last_second_of_the_call_blocks_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let at = |n: i64| [("MOIRA_NOW", (t + n).to_string())];
    rig.pre(&at(0), "Bash", "t1", &rig.at("plain"), "mktemp -d");
    mk(&zone.join("tmp.mmmmmmmmmm"));
    silent(&rig.send_with(&at(5), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    rig.post(&at(5), "Bash", "t1", &rig.at("plain"), "mktemp -d");
    assert!(rig.rights().is_empty());
}

#[test]
fn a_window_of_a_sub_agent_of_the_same_session_does_not_block_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let mut pre = rig.payload("PreToolUse", "Bash", "sub", &rig.at("tz"), "ls");
    pre["agent_id"] = json!("agent-1");
    silent(&rig.send("PreToolUse", &pre));
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.mmmmmmmmmm")]));
}

#[test]
fn another_session_does_not_block_a_named_candidate() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    silent(&rig.send("PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    rig.bash("t1", &plain, "mkdir out", || {
        mk(&plain.join("out"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("out")]));
}

// ------------------------------------------------------------ the working folder

#[test]
fn a_new_child_of_the_working_folder_renews_the_covering_right_and_never_creates_one() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &zone, "cargo build", || {
        mk(&zone.join("target"));
    });
    let rights = rig.rights();
    assert_eq!(rights.len(), 1, "the new folder is no right");
    assert!(rights[0].expires_at >= real_now() + DAY - 5, "{} from {}", rights[0].expires_at, seeded.expires_at);
    assert_eq!(rights[0].created_at, seeded.created_at);
    let rows = rig.journal();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].file.as_str(), rows[0].origin), (zone.join("target").to_str().unwrap(), Origin::Hook));
}

#[test]
fn a_changed_child_of_the_working_folder_renews_the_right() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    put(&zone.join("log.txt"), "a");
    rig.bash("t1", &zone, "npm install", || {
        put(&zone.join("log.txt"), "a longer content");
    });
    assert!(rig.rights()[0].expires_at >= real_now() + DAY - 5);
    assert_eq!(rig.journal()[0].file, zone.join("log.txt").to_str().unwrap());
}

#[test]
fn a_right_on_an_ancestor_of_the_working_folder_is_renewed() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    let sub = mk(&zone.join("sub"));
    rig.bash("t1", &sub, "make", || {
        put(&sub.join("out.o"), "x");
    });
    assert!(rig.rights()[0].expires_at >= real_now() + DAY - 5);
}

#[test]
fn a_command_that_changes_nothing_in_the_working_folder_renews_nothing_and_leaves_the_database_alone() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    let before = rig.main_db();
    rig.bash("t1", &zone, "cargo build", || {});
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
    assert_eq!(rig.main_db(), before);
}

#[test]
fn a_change_in_a_working_folder_that_no_right_covers_writes_nothing() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let before = rig.main_db();
    rig.bash("t1", &plain, "cargo build", || {
        mk(&plain.join("target"));
    });
    assert!(rig.rights().is_empty());
    assert_eq!(rig.main_db(), before);
}

#[test]
fn an_expired_right_and_a_grant_right_without_renew_grant_are_not_renewed_through_the_working_folder() {
    let rig = Rig::new();
    let (expired, granted) = (rig.at("plain").join("expired"), rig.at("plain").join("granted"));
    let old = rig.seed(&expired, Origin::Hook, real_now() - 10);
    let grant = rig.seed(&granted, Origin::Grant, real_now() + 3_600);
    rig.bash("t1", &expired, "cargo build", || {
        put(&expired.join("a"), "x");
    });
    rig.bash("t2", &granted, "cargo build", || {
        put(&granted.join("a"), "x");
    });
    let rights = rig.rights();
    assert_eq!(rights.iter().find(|r| r.path == old.path).unwrap().expires_at, old.expires_at);
    assert_eq!(rights.iter().find(|r| r.path == grant.path).unwrap().expires_at, grant.expires_at);
    assert!(rig.journal().is_empty());
}

#[test]
fn a_command_whose_verbs_only_read_renews_nothing_through_the_working_folder() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    for (n, command) in ["ls -la", "cat a | grep x", "git status", "git log --oneline", "Get-ChildItem"].iter().enumerate() {
        let tool = if command.starts_with("Get") { "PowerShell" } else { "Bash" };
        rig.call(&[], tool, &format!("t{n}"), &zone, command, || {
            put(&zone.join(format!("appeared{n}")), "x");
        });
    }
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
    assert!(rig.journal().is_empty());
}

#[test]
fn a_move_into_the_working_folder_renews_nothing() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &zone, "mv ../x inside", || {
        put(&zone.join("inside"), "x");
    });
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
}

#[test]
fn a_background_call_renews_nothing_through_the_working_folder() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    let mut pre = rig.payload("PreToolUse", "Bash", "bg", &zone, "cargo build");
    pre["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PreToolUse", &pre));
    put(&zone.join("new.txt"), "x");
    let mut post = rig.payload("PostToolUse", "Bash", "bg", &zone, "cargo build");
    post["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send("PostToolUse", &post));
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
}

#[test]
fn a_failed_call_renews_nothing_through_the_working_folder() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.pre(&[], "Bash", "t1", &zone, "cargo build");
    put(&zone.join("new.txt"), "x");
    let mut failed = rig.payload("PostToolUseFailure", "Bash", "t1", &zone, "cargo build");
    failed["error"] = json!("Exit code 101");
    silent(&rig.send("PostToolUseFailure", &failed));
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
}

#[test]
fn a_working_folder_that_is_a_junction_is_not_read() {
    let rig = Rig::new();
    let real = mk(&rig.at("plain").join("real"));
    let link = rig.at("plain").join("link");
    junction(&link, &real);
    rig.pre(&[], "Bash", "t1", &link, "cargo build");
    let rows = rig.store().take_inventories(S1, "t1").unwrap();
    assert!(rows.iter().all(|r| !r.complete), "{rows:?}");
}

#[test]
fn the_working_folder_is_read_flat_and_never_below() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    let deep = mk(&zone.join("a").join("b"));
    rig.bash("t1", &zone, "make", || {
        // A file two levels down changes the folder `b`, not the direct child `a`.
        put(&deep.join("f"), "x");
    });
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at, "only direct children are compared");
}

// ------------------------------------------------------------ the budget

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
fn folders_past_the_time_budget_are_not_read_and_grant_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let fault = [("MOIRA_FAULT", "hook_budget_spent:0".to_string())];
    rig.call(&fault, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
    assert_eq!(rig.windows_state("t1"), Some(State::Closed));
}

#[test]
fn one_candidate_spends_the_budget_the_folders_would_have_used() {
    let rig = Rig::new();
    let (plain, zone) = (rig.at("plain"), rig.at("tmpz"));
    let fault = [("MOIRA_FAULT", "hook_budget_spent:1".to_string())];
    rig.call(&fault, "Bash", "t1", &plain, "mkdir first; mktemp -d", || {
        mk(&plain.join("first"));
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("first")]));
}

#[test]
fn a_folder_reading_that_outlasts_the_budget_at_the_pre_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let slow = [("MOIRA_FAULT", "hook_slow_inventory:700".to_string())];
    rig.call(&slow, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.mmmmmmmmmm"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_folder_reading_that_outlasts_the_budget_at_the_post_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let plain = rig.at("plain");
    rig.pre(&[], "Bash", "t1", &plain, "mktemp -d");
    mk(&zone.join("tmp.mmmmmmmmmm"));
    let slow = [("MOIRA_FAULT", "hook_slow_inventory:700".to_string())];
    rig.post(&slow, "Bash", "t1", &plain, "mktemp -d");
    assert!(rig.rights().is_empty());
}

// ------------------------------------------------------------ forged and old windows

#[test]
fn a_forged_post_without_a_pre_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    mk(&zone.join("tmp.mmmmmmmmmm"));
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "never-opened", &rig.at("plain"), "mktemp -d")));
    assert!(rig.rights().is_empty());
}

#[test]
fn a_post_of_another_tool_than_its_pre_grants_nothing_and_keeps_the_readings() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let plain = rig.at("plain");
    rig.pre(&[], "Bash", "t1", &plain, "mktemp -d");
    mk(&zone.join("tmp.mmmmmmmmmm"));
    one_line(&rig.send("PostToolUse", &rig.payload("PostToolUse", "PowerShell", "t1", &plain, "mktemp -d")));
    assert!(rig.rights().is_empty());
    assert_eq!(rig.windows_state("t1"), Some(State::Open));
    assert!(!rig.store().take_inventories(S1, "t1").unwrap().is_empty());
}

#[test]
fn the_post_command_cannot_name_a_zone_the_pre_did_not_read() {
    let rig = Rig::new();
    let (zone, tz) = (rig.at("tmpz"), rig.at("tz"));
    let plain = rig.at("plain");
    rig.pre(&[], "Bash", "t1", &plain, "echo hello");
    mk(&zone.join("tmp.mmmmmmmmmm"));
    mk(&tz.join("tmp.yyyyyyyyyy"));
    rig.post(&[], "Bash", "t1", &plain, &format!("mktemp -d -p {}", slashes(&tz)));
    assert!(rig.rights().is_empty());
}

#[test]
fn a_window_opened_without_inventories_is_closed_without_an_error_and_decides_by_its_candidates() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let mut store = rig.store();
    for (id, snapshot) in [("old1", Some(r#"{"spent_ms":3,"candidates":[]}"#)), ("old2", None)] {
        store
            .open_window(
                &NewWindow {
                    session_id: S1,
                    tool_use_id: id,
                    tool_name: "Bash",
                    agent_id: None,
                    cwd: plain.to_str().unwrap(),
                    snapshot,
                    inventories: &[],
                    detached: false,
                },
                real_now(),
            )
            .unwrap();
        mk(&rig.at("tmpz").join(format!("tmp.{id}000000")));
        silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", id, &plain, "mktemp -d")));
        assert_eq!(rig.windows_state(id), Some(State::Closed), "{id}");
    }
    assert!(rig.rights().is_empty());
}

// ------------------------------------------------------------ audit fixes

const MADE: &str = "tmp.mmmmmmmmmm";

fn at(t: i64, n: i64) -> [(&'static str, String); 1] {
    [("MOIRA_NOW", (t + n).to_string())]
}

#[test]
fn a_move_verb_next_to_a_generator_zone_grants_nothing_even_when_the_moved_folder_looks_new() {
    // A move across volumes copies: the folder arrives with a fresh identity and
    // creation date, which the zone cannot tell from a creation. A fresh folder
    // of the generator's shape, made after the Pre, stands for it here.
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, command) in [
        "mktemp -d; mv /d/projects/thesis /tmp/",
        "mktemp -d && mv $SRC /tmp/",
        "mktemp -d; git mv a b",
        "mktemp -d; robocopy a /tmp /MOV",
        "mktemp -d; bash -c 'mv a /tmp'",
        "mktemp -d; sh -c \"cd x; rename a b\"",
    ]
    .iter()
    .enumerate()
    {
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(format!("tmp.arr{n:02}bbbbb")));
        });
    }
    assert!(rig.rights().is_empty());
}

#[test]
fn a_move_verb_hidden_from_the_tokenizer_grants_nothing_either() {
    // Each of these moves, or may move, with a verb the text does not show.
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let long = "a".repeat(70_000);
    let commands: Vec<(&str, String)> = vec![
        ("Bash", "mktemp -d; $V /d/x /tmp/".to_string()),
        ("Bash", "mktemp -d; ${V:-mv} /d/x /tmp/".to_string()),
        ("Bash", "mktemp -d; $'\\x6dv' /d/x /tmp/".to_string()),
        ("Bash", "mktemp -d; m$V /d/x /tmp/".to_string()),
        ("Bash", "mktemp -d; xargs $V < list".to_string()),
        ("Bash", "mktemp -d; eval \"$V /d/x /tmp/\"".to_string()),
        ("Bash", "mktemp -d; alias m=$V".to_string()),
        ("Bash", "mktemp -d; bash <<EOF\n$V /d/x /tmp/\nEOF".to_string()),
        ("Bash", "mktemp -d; python3 -c 'import os; os.rename(a, b)'".to_string()),
        ("Bash", "mktemp -d; node -e 'x()'".to_string()),
        ("Bash", "mktemp -d; perl -e 'x()'".to_string()),
        ("Bash", "mktemp -d; ruby -e 'x()'".to_string()),
        ("Bash", "mktemp -d; echo $(echo $(echo $(echo $(echo $(echo $(echo true))))))".to_string()),
        ("Bash", format!("mktemp -d; echo $({long})")),
        ("Bash", format!("mktemp -d; echo {}", "$(true)".repeat(20))),
        ("Bash", "mktemp -d; cat <(ls)".to_string()),
        ("Bash", "mktemp -d; echo shutil.move".to_string()),
        ("Bash", "mktemp -d; python3 -c 'import shutil'".to_string()),
    ];
    for (n, (tool, command)) in commands.iter().enumerate() {
        rig.call(&[], tool, &format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(format!("tmp.hid{n:02}aaaaa")));
        });
    }
    assert!(rig.rights().is_empty());
}

#[test]
fn a_move_verb_given_to_a_wrapper_or_quoted_as_the_verb_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, command) in [
        "mktemp -d; find . -exec mv {} /tmp \\;",
        "mktemp -d; xargs mv < list",
        "mktemp -d; ls | xargs -I{} mv {} /tmp",
        "mktemp -d; \"mv\" a /tmp/",
        "mktemp -d; 'MV' a /tmp/",
        "mktemp -d; env mv a /tmp/",
        "mktemp -d; sudo nohup time timeout 5 nice mv a /tmp/",
        "mktemp -d; start robocopy a /tmp /MOV",
    ]
    .iter()
    .enumerate()
    {
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(format!("tmp.wrp{n:02}aaaaa")));
        });
    }
    assert!(rig.rights().is_empty());
}

#[test]
fn a_dynamic_command_word_behind_a_wrapper_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, command) in ["mktemp -d; timeout 5 $V a /tmp/", "mktemp -d; xargs $V", "mktemp -d; find . -exec $V {} /tmp \\;"]
        .iter()
        .enumerate()
    {
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(format!("tmp.dyn{n:02}ccccc")));
        });
    }
    assert!(rig.rights().is_empty());
}

#[test]
fn a_dynamic_ordinary_argument_after_a_wrapper_or_an_interpreter_does_not_hinder_a_generator() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, command) in [
        "T=$(mktemp -d) && timeout 100 tool sub \"$T/x\"",
        "mktemp -d && python script.py \"$X\"",
        "mktemp -d && xargs echo \"$X\"",
    ]
    .iter()
    .enumerate()
    {
        let name = format!("tmp.arg{n:02}ddddd");
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(&name));
        });
    }
    assert_eq!(
        rig.right_paths(),
        paths(&[zone.join("tmp.arg00ddddd"), zone.join("tmp.arg01ddddd"), zone.join("tmp.arg02ddddd")])
    );
}

#[test]
fn a_quoted_data_string_that_names_a_move_does_not_hinder_a_generator() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, command) in ["git commit -m 'move the files'; mktemp -d", "echo \"mi casa\"; mktemp -d", "echo 'rename it' && mktemp -d"]
        .iter()
        .enumerate()
    {
        let name = format!("tmp.data{n:02}bbbb");
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(&name));
        });
    }
    assert_eq!(
        rig.right_paths(),
        paths(&[zone.join("tmp.data00bbbb"), zone.join("tmp.data01bbbb"), zone.join("tmp.data02bbbb")])
    );
}

#[test]
fn a_powershell_move_idiom_in_a_script_block_renews_nothing_through_the_working_folder() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    // A move verb in a script block is an unknown move: with a right at hand the call is blocked.
    for (n, command) in [
        "gci D:\\x | % { mi $_.FullName $env:TEMP }",
        "gci D:\\x | ForEach-Object { Move-Item $_ $env:TEMP }",
        "[IO.Directory]::Move($a, $b)",
        "[System.IO.File]::Move($a, $b)",
    ]
    .iter()
    .enumerate()
    {
        let out = rig.send_with(&[], "PreToolUse", &rig.payload("PreToolUse", "PowerShell", &format!("b{n}"), &zone, command));
        assert_eq!(out.status.code(), Some(2), "{command}: {}", String::from_utf8_lossy(&out.stderr));
    }
    for (n, command) in [
        "& { Get-Item x } | % { $_ }",
        "iex $c",
        "Invoke-Expression $c",
        "& $cmd a b",
    ]
    .iter()
    .enumerate()
    {
        rig.call(&[], "PowerShell", &format!("t{n}"), &zone, command, || {
            mk(&zone.join(format!("arrived{n}")));
        });
    }
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at);
    assert!(rig.journal().is_empty());
}

#[test]
fn a_generator_next_to_a_plain_copy_still_grants_the_single_new_folder() {
    // The control of the two tests above: no move verb, no blind spot.
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "cp x /tmp; mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join(MADE)]));
}

#[test]
fn a_folder_made_in_another_stage_of_a_command_that_announces_a_move_is_not_granted() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir made; mv a b", || {
        mk(&plain.join("made"));
    });
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
}

#[test]
fn a_move_verb_reads_no_folder_at_the_pre() {
    let rig = Rig::new();
    rig.pre(&[], "Bash", "t1", &rig.at("plain"), "cp x /tmp; mv a /tmp/");
    assert!(rig.store().take_inventories(S1, "t1").unwrap().is_empty());
}

#[test]
fn a_failed_background_or_uncertain_window_of_another_session_keeps_its_call_alive_for_the_ttl() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let tz = rig.at("tz");
    // A background call is closed as failed at once while its process runs on.
    let mut pre = rig.payload_of(S2, "PreToolUse", "Bash", "bg", &tz, "sleep 60");
    pre["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send_with(&at(t, -100), "PreToolUse", &pre));
    let mut post = rig.payload_of(S2, "PostToolUse", "Bash", "bg", &tz, "sleep 60");
    post["tool_input"]["run_in_background"] = json!(true);
    silent(&rig.send_with(&at(t, -99), "PostToolUse", &post));
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty(), "failed at -99 but alive until -100 + 660");
}

#[test]
fn an_uncertain_window_of_another_session_keeps_its_call_alive_for_the_ttl() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    silent(&rig.send_with(&at(t, -100), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "other", &rig.at("tz"), "ls")));
    let mut stop = rig.payload_of(S2, "Stop", "Bash", "other", &rig.at("tz"), "ls");
    stop["hook_event_name"] = json!("Stop");
    silent(&rig.send_with(&at(t, -90), "Stop", &stop));
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn an_open_window_of_another_session_stops_blocking_after_the_ttl() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    silent(&rig.send_with(&at(t, -(windows::TTL + 5)), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "stale", &rig.at("tz"), "ls")));
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join(MADE)]));
}

#[test]
fn mktemp_in_dry_run_mode_names_no_zone_so_a_folder_made_by_someone_else_grants_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, command) in ["mktemp -d -u", "mktemp --directory --dry-run", "mktemp -du"].iter().enumerate() {
        rig.bash(&format!("t{n}"), &rig.at("plain"), command, || {
            mk(&zone.join(format!("tmp.dryrundry{n}")));
        });
    }
    assert!(rig.rights().is_empty());
}

#[test]
fn a_percent_text_names_no_zone_because_no_shell_expands_it() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "cp x %TEMP%", || {
        mk(&zone.join("arrived"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_percent_text_reads_no_zone_at_the_pre() {
    let rig = Rig::new();
    rig.pre(&[], "Bash", "t1", &rig.at("plain"), "cp x %TEMP%");
    let rows = rig.store().take_inventories(S1, "t1").unwrap();
    assert_eq!(rows.len(), 1, "the working folder only: {rows:?}");
}

#[test]
fn a_generator_zone_grants_only_a_folder_named_as_mktemp_names_it() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for (n, name) in ["foreign", "tmp.short", "tmp.waytoolongname", "tmp.has-dashes", "xtmp.aB3dE6gH9k"].iter().enumerate() {
        rig.bash(&format!("t{n}"), &rig.at("plain"), "mktemp -d", || {
            mk(&zone.join(name));
        });
    }
    assert!(rig.rights().is_empty());
    rig.bash("ok", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.aB3dE6gH9k"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.aB3dE6gH9k")]));
}

#[test]
fn a_template_gives_the_shape_its_last_segment_has() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d \"${TMPDIR:-/tmp}/job-XXXXXX\"", || {
        mk(&zone.join("job-a1B2c"));
    });
    assert!(rig.rights().is_empty(), "five characters for six X");
    rig.bash("t2", &rig.at("plain"), "mktemp -d /tmp/job-XXXXXX", || {
        mk(&zone.join("job-a1B2c3"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("job-a1B2c3")]));
}

#[test]
fn a_plain_word_naming_the_zone_next_to_a_generator_does_not_loosen_the_name_shape() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "cp x $TEMP; mktemp -d", || {
        mk(&zone.join("any name at all"));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn a_replaced_windows_database_refuses_zone_grants_for_the_ttl() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    std::fs::write(rig.home.join("windows.db"), vec![0x5a; 4096]).unwrap();
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty());
    assert_eq!(rig.windows_state("t1"), Some(State::Closed));
    rig.call(&at(t, 200), "Bash", "t2", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.nnnnnnnnnn"));
    });
    assert!(rig.rights().is_empty(), "still within the TTL of the replacement");
    rig.call(&at(t, 2_000), "Bash", "t3", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.oooooooooo"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.oooooooooo")]), "a call that began after the TTL is trusted");
}

fn forget_the_windows_database(rig: &Rig) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(rig.home.join(format!("windows.db{suffix}")));
    }
}

#[test]
fn a_windows_database_created_or_deleted_just_before_the_call_refuses_zone_grants() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    forget_the_windows_database(&rig);
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty(), "the file was created by this call's own Pre");
    let t = real_now();
    rig.call(&at(t, 2_000), "Bash", "t2", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.zzzzzzzzzz"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.zzzzzzzzzz")]), "trusted once the TTL has passed");
}

#[test]
fn an_unreadable_replacement_instant_counts_as_replaced_now() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let c = rusqlite::Connection::open(rig.home.join("windows.db")).unwrap();
    c.execute("UPDATE meta SET value = 'not a number' WHERE key = 'replaced_at'", []).unwrap();
    drop(c);
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn an_ordinary_failed_call_of_another_session_does_not_block_the_grant() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let tz = rig.at("tz");
    silent(&rig.send_with(&at(t, -100), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "exit1", &tz, "false")));
    let mut failed = rig.payload_of(S2, "PostToolUseFailure", "Bash", "exit1", &tz, "false");
    failed["error"] = json!("Exit code 1");
    silent(&rig.send_with(&at(t, -99), "PostToolUseFailure", &failed));
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join(MADE)]));
}

#[test]
fn an_interrupted_or_backgrounded_call_of_another_session_keeps_the_call_alive_for_the_ttl() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    let tz = rig.at("tz");
    silent(&rig.send_with(&at(t, -100), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "intr", &tz, "sleep 600")));
    let mut interrupted = rig.payload_of(S2, "PostToolUse", "Bash", "intr", &tz, "sleep 600");
    interrupted["tool_response"] = json!({"stdout": "", "interrupted": true});
    silent(&rig.send_with(&at(t, -99), "PostToolUse", &interrupted));
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty(), "interrupted at -99, alive until -100 + 660");

    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let tz = rig.at("tz");
    silent(&rig.send_with(&at(t, -100), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "task", &tz, "sleep 600")));
    let mut backgrounded = rig.payload_of(S2, "PostToolUse", "Bash", "task", &tz, "sleep 600");
    backgrounded["tool_response"] = json!({"backgroundTaskId": "b1"});
    silent(&rig.send_with(&at(t, -99), "PostToolUse", &backgrounded));
    rig.call(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty(), "a task id in the response detaches the call");
}

#[test]
fn a_zone_named_without_a_generator_is_read_to_renew_and_a_generator_zone_to_grant() {
    let rig = Rig::new();
    let (plain, zone) = (rig.at("plain"), rig.at("tmpz"));
    rig.pre(&[], "Bash", "t1", &plain, "cp x /tmp");
    rig.pre(&[], "Bash", "t2", &plain, "cp x /tmp; mktemp -d");
    let mut store = rig.store();
    let rows = |store: &mut WindowStore, id: &str| {
        store.take_inventories(S1, id).unwrap().into_iter().map(|r| (r.root, r.cwd, r.zone, r.name.is_some())).collect::<Vec<_>>()
    };
    let (plain_s, zone_s) = (plain.to_str().unwrap().to_string(), zone.to_str().unwrap().to_string());
    assert_eq!(rows(&mut store, "t1"), [(plain_s.clone(), true, false, false), (zone_s.clone(), true, false, false)]);
    assert_eq!(rows(&mut store, "t2"), [(plain_s, true, false, false), (zone_s, false, true, true)]);
}

#[test]
fn a_replaced_windows_database_does_not_hinder_named_candidates() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    std::fs::write(rig.home.join("windows.db"), vec![0x5a; 4096]).unwrap();
    rig.bash("t1", &plain, "mkdir out", || {
        mk(&plain.join("out"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("out")]));
}

#[test]
fn a_window_that_another_session_opens_in_the_second_after_the_clock_read_at_start_still_blocks() {
    // The overlap runs to the clock read after the folders are read, rounded up
    // to the next second: a window opened in that second is not missed.
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    let t = real_now();
    rig.pre(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d");
    mk(&zone.join(MADE));
    silent(&rig.send_with(&at(t, 1), "PreToolUse", &rig.payload_of(S2, "PreToolUse", "Bash", "late", &rig.at("tz"), "ls")));
    rig.post(&at(t, 0), "Bash", "t1", &rig.at("plain"), "mktemp -d");
    assert!(rig.rights().is_empty());
}

#[test]
fn a_name_that_is_not_valid_utf16_stays_opaque_and_does_not_disable_the_zone() {
    use std::os::windows::ffi::OsStringExt;
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    // Read lossily, this name would stand for another entry.
    std::fs::write(zone.join(std::ffi::OsString::from_wide(&[0x74, 0xD800, 0x6d])), "").unwrap();
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join(MADE)]));
}

#[test]
fn an_opaque_name_as_the_single_new_folder_of_a_generator_zone_grants_nothing() {
    use std::os::windows::ffi::OsStringExt;
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        std::fs::create_dir(zone.join(std::ffi::OsString::from_wide(&[0x74, 0x6d, 0x70, 0x2e, 0xD800, 0x61]))).unwrap();
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn an_opaque_new_folder_next_to_a_named_one_makes_two_folders_and_grants_nothing() {
    use std::os::windows::ffi::OsStringExt;
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
        std::fs::create_dir(zone.join(std::ffi::OsString::from_wide(&[0xD800, 0x61]))).unwrap();
    });
    assert!(rig.rights().is_empty());
}

#[test]
fn an_opaque_child_of_the_working_folder_is_skipped_for_the_journal_and_a_named_one_renews() {
    use std::os::windows::ffi::OsStringExt;
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Hook, real_now() + 3_600);
    rig.bash("t1", &zone, "cargo build", || {
        std::fs::write(zone.join(std::ffi::OsString::from_wide(&[0x61, 0xD800])), "x").unwrap();
    });
    assert_eq!(rig.rights()[0].expires_at, seeded.expires_at, "only an entry with no readable name changed");
    rig.bash("t2", &zone, "cargo build", || {
        std::fs::write(zone.join(std::ffi::OsString::from_wide(&[0x62, 0xD800])), "x").unwrap();
        put(&zone.join("named.txt"), "x");
    });
    assert!(rig.rights()[0].expires_at >= real_now() + DAY - 5);
    assert_eq!(rig.journal()[0].file, zone.join("named.txt").to_str().unwrap());
}

#[test]
fn a_replayed_pre_inserts_no_inventory_once_the_window_has_been_taken() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mktemp -d", || {});
    rig.pre(&[], "Bash", "t1", &plain, "mktemp -d");
    assert!(rig.store().take_inventories(S1, "t1").unwrap().is_empty());
}

fn zone_inventory(zone: &Path) -> windows::Inventory {
    let wp = path::normalize(zone.to_str().unwrap(), Path::new(r"C:\")).unwrap();
    let l = moira::inventory::list(&wp, None, usize::MAX).unwrap();
    windows::Inventory {
        root: zone.to_str().unwrap().to_string(),
        cwd: false,
        zone: true,
        identity: l.identity.to_bytes().to_vec(),
        complete: true,
        blob: moira::inventory::encode(&l.entries),
        name: Some(("tmp.".to_string(), 10)),
    }
}

fn open_window_by_hand(rig: &Rig, id: &str, snapshot: Option<&str>, inventories: &[windows::Inventory]) {
    rig.store()
        .open_window(
            &NewWindow {
                session_id: S1,
                tool_use_id: id,
                tool_name: "Bash",
                agent_id: None,
                cwd: rig.at("plain").to_str().unwrap(),
                snapshot,
                inventories,
                detached: false,
            },
            real_now(),
        )
        .unwrap();
}

#[test]
fn a_window_whose_pre_instant_is_zero_makes_no_zone_and_no_cwd_decision() {
    let rig = Rig::new();
    let (plain, zone) = (rig.at("plain"), rig.at("tmpz"));
    let inv = zone_inventory(&zone);
    let opened = moira::acquire::now_filetime();
    open_window_by_hand(&rig, "zero", Some(r#"{"spent_ms":1,"opened":0,"candidates":[]}"#), std::slice::from_ref(&inv));
    open_window_by_hand(&rig, "real", Some(&format!(r#"{{"spent_ms":1,"opened":{opened},"candidates":[]}}"#)), std::slice::from_ref(&inv));
    mk(&zone.join("tmp.arrivedaaa"));
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "zero", &plain, "cp x /tmp")));
    assert!(rig.rights().is_empty());
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "real", &plain, "cp x /tmp")));
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.arrivedaaa")]), "the same reading with its Pre instant grants");
}

#[test]
fn the_inventories_of_a_window_without_a_snapshot_are_deleted_at_its_post() {
    let rig = Rig::new();
    let (plain, zone) = (rig.at("plain"), rig.at("tmpz"));
    open_window_by_hand(&rig, "nosnap", None, &[zone_inventory(&zone)]);
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "nosnap", &plain, "ls")));
    assert!(rig.store().take_inventories(S1, "nosnap").unwrap().is_empty());
}

#[test]
fn a_post_that_finds_its_window_already_uncertain_or_past_the_ttl_deletes_the_inventories() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let t = real_now();
    rig.pre(&at(t, 0), "Bash", "marked", &plain, "mktemp -d");
    silent(&rig.send_with(&at(t, 1), "Stop", &json!({"hook_event_name": "Stop", "session_id": S1, "cwd": plain.to_str()})));
    rig.post(&at(t, 2), "Bash", "marked", &plain, "mktemp -d");
    assert_eq!(rig.windows_state("marked"), Some(State::Uncertain));
    rig.pre(&at(t, 0), "Bash", "late", &plain, "mktemp -d");
    rig.post(&at(t, windows::TTL + 10), "Bash", "late", &plain, "mktemp -d");
    let mut store = rig.store();
    assert!(store.take_inventories(S1, "marked").unwrap().is_empty());
    assert!(store.take_inventories(S1, "late").unwrap().is_empty());
}

#[test]
fn a_post_that_does_not_match_its_window_keeps_the_inventories_for_the_genuine_post() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.pre(&[], "Bash", "t1", &plain, "mktemp -d");
    one_line(&rig.send("PostToolUse", &rig.payload("PostToolUse", "PowerShell", "t1", &plain, "mktemp -d")));
    assert!(!rig.store().take_inventories(S1, "t1").unwrap().is_empty());
}

#[test]
fn a_folder_read_past_the_storage_bound_is_uncertain_and_decides_nothing() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    for i in 0..20 {
        put(&zone.join(format!("filler-with-a-longish-name-{i:02}.dat")), "");
    }
    let low = [("MOIRA_FAULT", format!("{COUNTED_BUDGET},hook_inventory_cap:400"))];
    rig.call(&low, "Bash", "t1", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join(MADE));
    });
    assert!(rig.rights().is_empty());
    rig.pre(&low, "Bash", "t3", &rig.at("plain"), "mktemp -d");
    let rows = rig.store().take_inventories(S1, "t3").unwrap();
    assert!(rows.iter().any(|r| r.zone && !r.complete), "{rows:?}");
    rig.bash("t2", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.bbbbbbbbbb"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.bbbbbbbbbb")]), "the same zone under the real bound");
}

#[test]
fn a_new_child_of_the_working_folder_renews_a_covering_right_of_origin_mktemp() {
    let rig = Rig::new();
    let zone = rig.at("plain").join("zone");
    let seeded = rig.seed(&zone, Origin::Mktemp, real_now() + 3_600);
    rig.bash("t1", &zone, "cargo build", || {
        mk(&zone.join("target"));
    });
    let rights = rig.rights();
    assert_eq!(rights.len(), 1);
    assert_eq!(rights[0].origin, Origin::Mktemp);
    assert!(rights[0].expires_at >= real_now() + DAY - 5, "{} from {}", rights[0].expires_at, seeded.expires_at);
    assert_eq!(rig.journal().len(), 1);
}
