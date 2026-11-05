//! `moira hook` for Bash and PowerShell calls: a command that announced a move
//! at its Pre is granted no creation at its Post, and copies read their
//! destination as the plan says. The harness makes the folders itself between
//! the Pre and the Post, as a move across volumes would; no command of a
//! payload is ever run. The binary tests run with a cleared environment and the
//! test redirections, on folders under a fresh temporary folder they own.

#![cfg(feature = "test-hooks")]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::{real_now, sandbox, RealTrash, Sandbox};
use moira::acquire;
use moira::identity::{self, Identity};
use moira::path;
use moira::registry::{Origin, Registry, Right};
use moira::windows::{NewWindow, WindowStore};
use serde_json::{json, Value};

const S1: &str = "11111111-1111-4111-8111-111111111111";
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

fn silent(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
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
        for d in ["touch", "created", "prot", "plain", "tmpz"] {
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

    fn command(&self) -> Command {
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
            .env("MOIRA_FAULT", COUNTED_BUDGET)
            .env("MOIRA_NOW", real_now().to_string());
        c
    }

    fn send(&self, event: &str, payload: &Value) -> Output {
        let mut c = self.command();
        c.args(["hook", event]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let stdin = serde_json::to_vec(payload).unwrap();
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
        silent(&self.send("PreToolUse", &self.payload("PreToolUse", tool, id, cwd, command)));
        effect();
        silent(&self.send("PostToolUse", &self.payload("PostToolUse", tool, id, cwd, command)));
    }

    fn bash(&self, id: &str, cwd: &Path, command: &str, effect: impl FnOnce()) {
        self.call("Bash", id, cwd, command, effect);
    }

    fn seed(&self, dir: &Path, expires_at: i64) -> Right {
        mk(dir);
        let right = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: format!("session:{S1}"),
            origin: Origin::Hook,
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

    fn open_window_by_hand(&self, id: &str, snapshot: &str) {
        self.store()
            .open_window(
                &NewWindow {
                    session_id: S1,
                    tool_use_id: id,
                    tool_name: "Bash",
                    agent_id: None,
                    cwd: self.at("plain").to_str().unwrap(),
                    snapshot: Some(snapshot),
                    inventories: &[],
                    detached: false,
                },
                real_now(),
            )
            .unwrap();
    }

    fn store(&self) -> WindowStore {
        WindowStore::open(&self.home).unwrap()
    }
}

// ------------------------------------------------ a move announced, then a creation

#[test]
fn a_creation_next_to_an_announced_move_grants_nothing_whatever_the_verb() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    // (tool, command, folder that exists before the call, what the harness makes)
    let cases: [(&str, &str, Option<&str>, &str); 9] = [
        ("Bash", "mv src y1; mkdir -p y1", None, "y1"),
        ("Bash", "mv src y2; touch y2/f", None, "y2/f"),
        ("Bash", "mkdir -p b3; mv src b3", None, "b3"),
        ("Bash", "mv src hold4/; mkdir -p hold4/x", Some("hold4"), "hold4/x"),
        ("Bash", "mv src/* hold5/; mkdir -p hold5/sub", Some("hold5"), "hold5/sub"),
        ("Bash", "git mv src y6; mkdir -p y6", None, "y6"),
        ("PowerShell", "Move-Item src y7; mkdir y7", None, "y7"),
        ("Bash", "sh -c 'mv src y8'; mkdir -p y8", None, "y8"),
        ("Bash", "echo ok; mkdir -p y9; mv src y9", None, "y9"),
    ];
    for (n, (tool, command, existing, made)) in cases.iter().enumerate() {
        if let Some(dir) = existing {
            mk(&plain.join(dir));
        }
        rig.call(tool, &format!("t{n}"), &plain, command, || {
            let target = rig.at(&format!("plain/{made}"));
            if made.ends_with("/f") {
                put(&target, "x");
            } else {
                mk(&target);
            }
        });
    }
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
}

#[test]
fn a_powershell_move_in_a_grouping_or_through_moveto_grants_no_creation() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    let cases: [(&str, &str); 8] = [
        ("mkdir y7; Write-Output (Rename-Item src renamed -PassThru)", "y7"),
        ("mkdir y8; Set-Content o.txt @(Rename-Item src renamed)", "y8"),
        ("mkdir y1; Write-Output (Move-Item src y1 -PassThru)", "y1"),
        ("mkdir y2; Set-Content o.txt (mv src y2)", "y2"),
        ("mkdir y3; Test-Path (robocopy src y3 /MOVE)", "y3"),
        ("mkdir y4; Write-Output @(Move-Item src y4)", "y4"),
        ("mkdir y5; (Get-Item src).MoveTo('y5\\src')", "y5"),
        ("mkdir y6; Write-Host (Get-Item src).MoveTo('y6\\src')", "y6"),
    ];
    for (n, (command, made)) in cases.iter().enumerate() {
        rig.call("PowerShell", &format!("t{n}"), &plain, command, || {
            mk(&plain.join(made));
        });
    }
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
}

#[test]
fn the_same_creation_without_a_move_is_granted() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "mkdir -p y1", || {
        mk(&plain.join("y1"));
    });
    rig.call("PowerShell", "t2", &plain, "mkdir y2", || {
        mk(&plain.join("y2"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("y1"), plain.join("y2")]));
}

#[test]
fn a_blind_move_with_no_move_word_followed_by_a_creation_is_still_granted() {
    // The accepted limit: nothing in the text says the command moves.
    let rig = Rig::new();
    let plain = rig.at("plain");
    let y = plain.join("y");
    let target = slashes(&y);
    rig.bash("t1", &plain, &format!("\"$MOVER\" src {target}; mkdir -p {target}"), || {
        mk(&y);
    });
    assert_eq!(rig.right_paths(), paths(&[y]));
}

#[test]
fn a_mktemp_zone_grants_nothing_when_the_command_announces_a_move_in_opaque_text() {
    let rig = Rig::new();
    let zone = rig.at("tmpz");
    rig.bash("t1", &rig.at("plain"), "mktemp -d; bash <<< 'mv a b'", || {
        mk(&zone.join("tmp.AbCdE12345"));
    });
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
    rig.bash("t2", &rig.at("plain"), "mktemp -d", || {
        mk(&zone.join("tmp.FgHiJ67890"));
    });
    assert_eq!(rig.right_paths(), paths(&[zone.join("tmp.FgHiJ67890")]));
}

#[test]
fn an_announced_move_still_renews_the_rights_that_cover_what_the_command_writes() {
    let rig = Rig::new();
    let touch = rig.at("touch");
    let seeded = rig.seed(&touch.join("p"), real_now() + 3_600);
    put(&touch.join("p").join("f"), "a");
    rig.bash("t1", &touch, "mv a b; echo x > p/f", || {
        put(&touch.join("p").join("f"), "a longer content");
    });
    let rights = rig.rights();
    assert_eq!(rights.len(), 1, "{:?}", rig.right_paths());
    assert!(rights[0].expires_at >= real_now() + DAY - 5, "{} from {}", rights[0].expires_at, seeded.expires_at);
}

#[test]
fn a_window_that_does_not_say_whether_the_move_was_announced_grants_no_creation() {
    let rig = Rig::new();
    let y = rig.at("plain/y");
    let opened = acquire::now_filetime();
    let snap = serde_json::to_value(acquire::snapshot(y.to_str().unwrap(), opened).unwrap()).unwrap();
    let role = json!({"moved": false, "read": false, "writer": true});
    let window = |extra: Value| {
        let mut w = json!({"spent_ms": 1, "opened": opened, "candidates": [{"role": role, "snap": snap}]});
        if let Value::Object(map) = extra {
            w.as_object_mut().unwrap().extend(map);
        }
        w.to_string()
    };
    rig.open_window_by_hand("old", &window(json!({})));
    rig.open_window_by_hand("new", &window(json!({"announced": false})));
    mk(&y);
    let plain = rig.at("plain");
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "old", &plain, "mkdir y")));
    assert!(rig.rights().is_empty(), "a window of an older version counts as announced");
    silent(&rig.send("PostToolUse", &rig.payload("PostToolUse", "Bash", "new", &plain, "mkdir y")));
    assert_eq!(rig.right_paths(), paths(&[y]), "the same window that says nothing was announced grants");
}

// ------------------------------------------------------------------ copies

#[test]
fn a_copy_into_an_existing_folder_of_a_touched_zone_grants_a_modification_on_it() {
    let rig = Rig::new();
    let touch = rig.at("touch");
    for (n, (tool, command)) in [
        ("Bash", "cp a.txt d1/"),
        ("Bash", "cp a.txt d2"),
        ("Bash", "copy a.txt d3"),
        ("PowerShell", "Copy-Item a.txt d4"),
        ("PowerShell", "Copy-Item a.txt -Destination d5"),
    ]
    .iter()
    .enumerate()
    {
        let dir = mk(&touch.join(format!("d{}", n + 1)));
        rig.call(tool, &format!("t{n}"), &touch, command, || {
            put(&dir.join("a.txt"), "x");
        });
    }
    let expected: Vec<PathBuf> = (1..=5).map(|n| touch.join(format!("d{n}"))).collect();
    assert_eq!(rig.right_paths(), paths(&expected));
}

#[test]
fn a_copy_with_several_sources_names_the_leaf_of_each() {
    let rig = Rig::new();
    let touch = rig.at("touch");
    let dir = mk(&touch.join("d"));
    rig.bash("t1", &touch, "cp a.txt sub/b.txt d/", || {
        put(&dir.join("b.txt"), "x");
    });
    assert_eq!(rig.right_paths(), paths(&[dir]));
}

#[test]
fn a_copy_into_an_existing_folder_of_a_created_zone_renews_a_covering_right_and_grants_nothing() {
    let rig = Rig::new();
    let created = rig.at("created");
    let seeded = rig.seed(&created.join("d1"), real_now() + 3_600);
    for (n, (tool, command, dir)) in [
        ("Bash", "cp a.txt d1/", "d1"),
        ("Bash", "copy a.txt d2", "d2"),
        ("PowerShell", "Copy-Item a.txt d3", "d3"),
    ]
    .iter()
    .enumerate()
    {
        let dir = mk(&created.join(dir));
        rig.call(tool, &format!("t{n}"), &created, command, || {
            put(&dir.join("a.txt"), "x");
        });
    }
    let rights = rig.rights();
    assert_eq!(paths(&[PathBuf::from(&rights[0].path)]), paths(&[created.join("d1")]));
    assert_eq!(rights.len(), 1, "{:?}", rig.right_paths());
    assert!(rights[0].expires_at >= real_now() + DAY - 5, "{} from {}", rights[0].expires_at, seeded.expires_at);
}

#[test]
fn a_recursive_copy_to_a_destination_that_does_not_exist_yet_is_a_creation_as_before() {
    let rig = Rig::new();
    let plain = rig.at("plain");
    rig.bash("t1", &plain, "cp -r src newdest", || {
        mk(&plain.join("newdest"));
    });
    assert_eq!(rig.right_paths(), paths(&[plain.join("newdest")]));
}

#[test]
fn robocopy_and_xcopy_into_an_existing_folder_grant_nothing_in_any_zone_mode() {
    let rig = Rig::new();
    let mut n = 0;
    for base in ["touch", "created", "plain"] {
        let base = rig.at(base);
        for command in ["robocopy src r /E", "xcopy src r /E", "xcopy src r /e /y", "robocopy src r *.txt /XD skip /create"] {
            n += 1;
            let dir = mk(&base.join(format!("r{n}")));
            let command = command.replace(" r ", &format!(" r{n} "));
            rig.bash(&format!("t{n}"), &base, &command, || {
                mk(&dir.join("sub"));
                put(&dir.join("f.txt"), "x");
            });
        }
    }
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
}

#[test]
fn robocopy_and_xcopy_renew_a_valid_right_covering_the_destination() {
    let rig = Rig::new();
    let mut seeded = Vec::new();
    for (n, (base, command)) in [
        ("touch", "robocopy src r1 /E"),
        ("created", "xcopy src r2 /E"),
        ("touch", "xcopy src r3 /E"),
        ("created", "robocopy src r4 /E /XD skip"),
    ]
    .iter()
    .enumerate()
    {
        let base = rig.at(base);
        let dir = base.join(format!("r{}", n + 1));
        seeded.push(rig.seed(&dir, real_now() + 3_600).path);
        rig.bash(&format!("t{n}"), &base, command, || {
            mk(&dir.join("sub"));
            put(&dir.join("f.txt"), "x");
        });
    }
    let mut expected = seeded;
    expected.sort();
    assert_eq!(rig.right_paths(), expected, "no right is born");
    for r in rig.rights() {
        assert!(r.expires_at >= real_now() + DAY - 5, "{} was not renewed", r.path);
    }
}

#[test]
fn a_copy_that_keeps_the_creation_dates_grants_nothing() {
    let rig = Rig::new();
    let touch = rig.at("touch");
    let source = mk(&rig.at("plain").join("old"));
    let dest = mk(&touch.join("dest"));
    std::thread::sleep(Duration::from_millis(100));
    rig.bash("t1", &touch, "robocopy src dest /E /DCOPY:T", || {
        std::fs::rename(&source, dest.join("sub")).unwrap();
    });
    assert!(rig.rights().is_empty(), "{:?}", rig.right_paths());
}
