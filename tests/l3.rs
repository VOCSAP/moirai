//! `moira hook` at the Pre: the guard that refuses recursive deletes (G1), the
//! operator-only subcommands typed as a command (G2) and writes into moira's
//! configuration and database (G3), before anything is revoked or recorded. The
//! commands of a payload are data: none is ever run.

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

fn id_of(p: &Path) -> Identity {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap().identity
}

fn slashes(p: &Path) -> String {
    p.to_str().unwrap().replace('\\', "/")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn passes(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
    assert!(out.stdout.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(stderr(out), "");
}

/// The call is blocked: exit 2, the reason on stderr only, on one line. Returns the reason.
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
        std::fs::write(rig.home.join("config.toml"), "schema = 1\n[default]\nmode = \"created\"\ntrash = \"none\"\n").unwrap();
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
            .env("MOIRA_FAULT", COUNTED_BUDGET)
            .env("MOIRA_NOW", real_now().to_string());
        for (k, v) in extra {
            c.env(k, v);
        }
        c
    }

    fn run(&self, c: &mut Command, stdin: Vec<u8>) -> Output {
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

    fn send(&self, extra: &[(&str, String)], payload: &Value) -> Output {
        let mut c = self.command(extra);
        c.args(["hook", payload["hook_event_name"].as_str().unwrap()]);
        self.run(&mut c, serde_json::to_vec(payload).unwrap())
    }

    fn payload(&self, tool: &str, id: &str, input: Value) -> Value {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": S1,
            "cwd": self.at("plain").to_str(),
            "tool_name": tool,
            "tool_use_id": id,
            "tool_input": input,
        })
    }

    fn shell(&self, tool: &str, id: &str, command: &str) -> Output {
        self.send(&[], &self.payload(tool, id, json!({"command": command})))
    }

    fn bash(&self, command: &str) -> Output {
        self.shell("Bash", "t1", command)
    }

    fn write_tool(&self, tool: &str, file: &Path) -> Output {
        let key = if tool == "NotebookEdit" { "notebook_path" } else { "file_path" };
        self.send(&[], &self.payload(tool, "t1", json!({ key: file.to_str() })))
    }

    fn seed(&self, dir: &Path) {
        mk(dir);
        let right = Right {
            identity: id_of(dir),
            path: dir.to_str().unwrap().to_string(),
            scope: format!("session:{S1}"),
            origin: Origin::Hook,
            created_at: 5_000,
            last_seen_at: 5_000,
            expires_at: real_now() + DAY,
            moved_in_floor: None,
        };
        Registry::open(&self.home).unwrap().put_right(&right).unwrap();
    }

    fn marks(&self) -> Vec<Revocation> {
        Registry::open(&self.home).unwrap().revocations().unwrap()
    }

    fn window(&self, id: &str) -> Option<State> {
        if !windows::file_in(&self.home).is_file() {
            return None;
        }
        WindowStore::open(&self.home).unwrap().window(S1, id, real_now()).unwrap().map(|w| w.state)
    }
}

fn refused_all(rig: &Rig, tool: &str, commands: &[&str], rule: &str) {
    for c in commands {
        let out = rig.shell(tool, "t1", c);
        assert_eq!(out.status.code(), Some(2), "{c}: {}", stderr(&out));
        let reason = blocked(&out);
        assert!(reason.contains(rule), "{c}: {reason}");
    }
}

fn passed_all(rig: &Rig, tool: &str, commands: &[&str]) {
    for c in commands {
        let out = rig.shell(tool, "t1", c);
        assert_eq!(out.status.code(), Some(0), "{c}: {}", stderr(&out));
        assert!(out.stdout.is_empty() && stderr(&out).is_empty(), "{c}: {}", stderr(&out));
    }
}

// ------------------------------------------------------------------- G1

#[test]
fn a_recursive_delete_is_refused_with_the_moira_rm_redirection() {
    let rig = Rig::new();
    let victim = rig.at("plain/victim");
    mk(&victim);
    let reason = blocked(&rig.bash(&format!("rm -rf {}", slashes(&victim))));
    assert!(reason.contains("moira rm"), "{reason}");
    assert!(reason.contains(&slashes(&victim)), "the target is named: {reason}");
    assert!(reason.contains("yourself"), "{reason}");
    assert!(reason.contains("report"), "{reason}");
    assert!(!reason.to_ascii_lowercase().contains("script"), "{reason}");
    assert!(victim.is_dir());
}

#[test]
fn every_recursive_delete_form_of_bash_is_refused() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "Bash",
        &[
            "rm -r x",
            "rm -R x",
            "rm -fr x",
            "rm -Rf x",
            "rm -rfv x",
            "rm --rec x",
            "rm --recursive x",
            "rm -r -- -x",
            "rm x -r",
            "sudo rm -rf x",
            "env A=1 rm -rf x",
            "nohup rm -rf x",
            "command rm -rf x",
            "echo hi; rm -rf x",
            "cd /tmp && rm -rf x",
            "find . -delete",
            "find x -name '*.o' -delete",
            "find x -exec rm -rf {} +",
            "xargs rm -r",
            "timeout 5 rm -rf x",
            "rmdir /s /q x",
            "rd /s/q x",
            "del /s x",
            "erase /S x",
            "RMDIR /S x",
            "rm.exe -rf x",
            "/usr/bin/rm -rf x",
        ],
        "G1",
    );
}

#[test]
fn every_recursive_delete_form_of_powershell_is_refused() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "PowerShell",
        &[
            "Remove-Item -Recurse x",
            "REMOVE-ITEM -RECURSE x",
            "remove-item x -recurse -force",
            "rm -r x",
            "rm -Recurse -Force x",
            "ri x -Recurse",
            "rmdir x -Recurse:$true",
            "del x -rec",
            "Remove-Item x -Re -Force",
            "rd /s /q x",
            "Get-ChildItem x | Remove-Item -Recurse",
            "if ($true) { Remove-Item -Recurse x }",
        ],
        "G1",
    );
}

#[test]
fn robocopy_mirror_and_purge_are_refused_with_the_destination_variant() {
    let rig = Rig::new();
    for (tool, c) in [("Bash", "robocopy src dst /MIR"), ("PowerShell", "robocopy src dst /E /purge")] {
        let reason = blocked(&rig.shell(tool, "t1", c));
        assert!(reason.contains("G1"), "{reason}");
        assert!(reason.contains("mirror"), "{reason}");
        assert!(reason.contains("moira rm dst"), "{reason}");
    }
}

#[test]
fn a_recursive_delete_inside_text_the_tokenizer_does_not_read_is_refused() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "Bash",
        &[
            "sh -c 'rm -rf x'",
            "bash -c \"echo a; rm -rf x\"",
            "eval \"rm -rf x\"",
            "cmd /c rd /s /q x",
            "powershell -Command \"Remove-Item -Recurse x\"",
            "wsl rm -rf x",
        ],
        "G1",
    );
    refused_all(&rig, "PowerShell", &["iex 'Remove-Item -Recurse x'", "& { Remove-Item -Recurse x }", "Invoke-Expression 'rd /s x'"], "G1");
}

#[test]
fn a_recursive_delete_behind_a_wrapper_in_front_of_ssh_is_refused_as_before() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "Bash",
        &[
            "timeout 10 ssh host cat <(rm -rf x)",
            "timeout 10 ssh -o ProxyCommand='rm -rf x' host true",
            "nice ssh -o LocalCommand='rm -rf x' host",
            "nohup ssh host 'rm -rf /srv/old'",
        ],
        "G1",
    );
    passed_all(&rig, "Bash", &["ssh host 'rm -rf /srv/old'"]);
}

#[test]
fn a_recursive_delete_in_a_powershell_grouping_is_refused() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "PowerShell",
        &["Write-Output (Remove-Item -Recurse -Force x)", "Write-Output @(rm -r x)", "[void](Remove-Item x -Recurse)"],
        "G1",
    );
}

#[test]
fn deletes_that_are_not_recursive_and_mentions_of_a_delete_pass() {
    let rig = Rig::new();
    passed_all(
        &rig,
        "Bash",
        &[
            "rm x",
            "rm -f x",
            "rm -- -r",
            "rmdir x",
            "echo rm -rf x",
            "grep -r foo docs",
            "git commit -m \"rm -rf x\"",
            "git rm -r --cached x",
            "moira rm x",
            "find . -name x",
            "ls -R",
            "robocopy a b /E",
            "# rm -rf x",
            "rm x -Force",
        ],
    );
    passed_all(&rig, "PowerShell", &["Remove-Item x", "rm x -Force", "Remove-Item -Force x", "rmdir x", "Write-Output 'Remove-Item -Recurse'"]);
}

#[test]
fn a_refused_call_writes_no_window_and_no_revocation_mark() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = rig.at("plain/f.txt");
    std::fs::write(&source, "x").unwrap();

    blocked(&rig.bash(&format!("mv {} {} && rm -rf {}", slashes(&source), slashes(&hold), slashes(&rig.at("plain/other")))));

    assert!(rig.marks().is_empty(), "no revocation mark");
    assert!(rig.window("t1").is_none(), "no window");
}

// ------------------------------------------------------------------- G2

#[test]
fn the_operator_only_subcommands_typed_as_a_command_are_refused() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "Bash",
        &[
            "moira grant D:/x",
            "moira.exe grant x",
            "./moira grant x",
            "C:/Tools/moira.exe hook PreToolUse",
            "\"C:\\Program Files\\moira\\moira.exe\" config accept",
            "moira forget x",
            "moira db init",
            "moira clock reset",
            "moira trash restore 1",
            "moira trash adopt C:",
            "sudo moira grant x",
            "env A=1 moira grant x",
            "nohup moira grant x",
            "echo hi; moira grant x",
            "MOIRA_X=1 moira grant x",
        ],
        "G2",
    );
    refused_all(&rig, "PowerShell", &["moira grant x", "moira.exe trash adopt C:", "echo hi; moira config accept"], "G2");
}

#[test]
fn the_message_of_g2_says_the_operator_runs_it_at_a_console() {
    let rig = Rig::new();
    let reason = blocked(&rig.bash("moira grant x"));
    assert!(reason.contains("operator"), "{reason}");
    assert!(reason.contains("console"), "{reason}");
    assert!(reason.contains("moira grant"), "{reason}");
}

#[test]
fn other_moira_commands_and_mentions_of_the_reserved_ones_pass() {
    let rig = Rig::new();
    passed_all(
        &rig,
        "Bash",
        &[
            "grep \"moira grant\" docs/",
            "git commit -m \"moira grant\"",
            "echo moira grant",
            "moira rm x",
            "moira ls",
            "moira mktemp -d",
            "moira trash ls",
            "moira config check",
            "moira config ui",
            "moira db migrate",
            "moira purge",
            "cat moira.txt",
        ],
    );
    passed_all(&rig, "PowerShell", &["moira ls", "moira db migrate", "Write-Output 'moira grant'", "moira rm x"]);
}

// ------------------------------------------------------------------- G3

#[test]
fn a_write_tool_aimed_under_the_configuration_or_database_folder_is_refused() {
    let rig = Rig::new();
    for tool in ["Write", "Edit", "MultiEdit", "NotebookEdit"] {
        let reason = blocked(&rig.write_tool(tool, &rig.home.join("config.toml")));
        assert!(reason.contains("G3"), "{tool}: {reason}");
        assert!(reason.contains("moira commands"), "{reason}");
    }
    blocked(&rig.write_tool("Write", &rig.home.join("moira.db")));
    blocked(&rig.write_tool("Write", &rig.home.join("not").join("there").join("yet.toml")));
    assert!(rig.window("t1").is_none());
}

#[test]
fn a_write_tool_aimed_elsewhere_passes() {
    let rig = Rig::new();
    passes(&rig.write_tool("Write", &rig.at("plain/f.txt")));
    let sibling = rig.sb.root.join("home2");
    mk(&sibling);
    passes(&rig.write_tool("Write", &sibling.join("config.toml")));
}

#[test]
fn a_shell_call_that_writes_or_moves_under_those_folders_is_refused() {
    let rig = Rig::new();
    let home = slashes(&rig.home);
    refused_all(
        &rig,
        "Bash",
        &[
            &format!("echo x > {home}/moira.db"),
            &format!("touch {home}/x"),
            &format!("mkdir {home}/sub"),
            &format!("cp a {home}/config.toml"),
            &format!("mv {home}/config.toml elsewhere"),
            &format!("mv a {home}/"),
            &format!("echo x | tee {home}/config.toml"),
            &format!("sed -i s/a/b/ {home}/config.toml"),
        ],
        "G3",
    );
    refused_all(
        &rig,
        "PowerShell",
        &[
            &format!("Set-Content {} x", rig.home.join("config.toml").display()),
            &format!("'x' | Out-File {}", rig.home.join("moira.db").display()),
            &format!("New-Item -ItemType Directory {}", rig.home.join("sub").display()),
        ],
        "G3",
    );
}

#[test]
fn reading_the_configuration_and_the_database_passes() {
    let rig = Rig::new();
    let home = slashes(&rig.home);
    passed_all(
        &rig,
        "Bash",
        &[&format!("cat {home}/config.toml"), &format!("ls {home}"), &format!("grep schema {home}/config.toml"), &format!("head {home}/config.toml")],
    );
    passed_all(
        &rig,
        "PowerShell",
        &[
            &format!("Get-Content {}", rig.home.join("config.toml").display()),
            &format!("type {}", rig.home.join("config.toml").display()),
            &format!("Get-ChildItem {}", rig.home.display()),
        ],
    );
}

#[test]
fn the_named_environment_folders_of_the_data_are_refused_in_every_form() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "PowerShell",
        &[
            "echo x > $env:LOCALAPPDATA\\moira\\moira.db",
            "Set-Content $env:APPDATA\\moira\\config.toml x",
            "Set-Content ${env:APPDATA}\\moira\\config.toml x",
            "rm $env:LOCALAPPDATA\\moira\\moira.db",
            "Set-Content \"$env:LocalAppData\\Moira\\config.toml\" x",
            "Copy-Item a C:\\Users\\u\\AppData\\Local\\moira\\moira.db",
        ],
        "G3",
    );
    refused_all(
        &rig,
        "Bash",
        &[
            "echo x > \"$LOCALAPPDATA/moira/moira.db\"",
            "echo x > ${APPDATA}/moira/config.toml",
            "echo x > %LOCALAPPDATA%\\moira\\moira.db",
            "echo x > %LocalAppData%\\moira\\moira.db",
            "cp a 'C:\\Users\\u\\AppData\\Roaming\\moira\\config.toml'",
            "cp a /c/Users/u/AppData/Local/moira/moira.db",
            "touch ~/AppData/Local/Moira/x",
            "sh -c 'echo x > $LOCALAPPDATA/moira/moira.db'",
        ],
        "G3",
    );
}

#[test]
fn the_named_environment_folders_of_the_data_pass_when_only_read_or_mentioned() {
    let rig = Rig::new();
    passed_all(
        &rig,
        "PowerShell",
        &[
            "Get-Content $env:APPDATA\\moira\\config.toml",
            "cat $env:LOCALAPPDATA\\moira\\config.toml",
            "ls $env:LOCALAPPDATA\\moira",
            "cd $env:LOCALAPPDATA\\moira",
            "echo x > $env:LOCALAPPDATA\\other\\x",
            "moira ls",
        ],
    );
    passed_all(
        &rig,
        "Bash",
        &[
            "type %APPDATA%\\moira\\config.toml",
            "git commit -m \"AppData\\Local\\moira\"",
            "grep a $LOCALAPPDATA/moira/config.toml",
            "touch AppData/Local/moirai/x",
            "echo $APPDATA/moira",
        ],
    );
}

/// The guard cannot tell what a command it does not know does with a quoted
/// text, so it fails closed: a note that quotes a data folder is refused too.
#[test]
fn a_command_the_guard_does_not_know_is_refused_even_when_it_only_quotes_a_data_folder() {
    let rig = Rig::new();
    refused_all(
        &rig,
        "Bash",
        &[
            "kleos-cli store \"Allow Edit(//c/Users/user/AppData/Roaming/moira/**) and Edit(//c/Users/user/AppData/Local/moira/**) for the agent\" -c decision",
            "kleos-cli store AppData/Local/moira/z -c decision",
            "somewriter \"x y /c/Users/user/AppData/Local/moira/moira.db\"",
        ],
        "G3",
    );
}

#[test]
fn with_the_data_folders_unresolvable_the_paths_are_skipped_and_the_text_filet_remains() {
    let rig = Rig::new();
    let home = slashes(&rig.home);
    // Inside a tool call, a redirected data folder outside TEMP does not resolve.
    let hostile = [("CLAUDECODE", "1".to_string())];
    let send = |tool: &str, command: &str| rig.send(&hostile, &rig.payload(tool, "t1", json!({"command": command})));
    // The window cannot be opened without the data folder: exit 0 with a line on stderr, not a refusal.
    let skipped = send("Bash", &format!("echo x > {home}/moira.db"));
    assert_eq!(skipped.status.code(), Some(0), "{}", stderr(&skipped));
    assert!(!stderr(&skipped).contains("MOIRA-E-BLOCKED"), "{}", stderr(&skipped));
    blocked(&send("Bash", "echo x > $LOCALAPPDATA/moira/moira.db"));
    blocked(&send("PowerShell", "Set-Content $env:APPDATA\\moira\\config.toml x"));
    blocked(&send("Bash", "rm -rf x"));
}

#[test]
fn a_command_without_the_guarded_shapes_still_gets_its_window_and_marks() {
    let rig = Rig::new();
    let hold = rig.at("area/hold");
    rig.seed(&hold);
    let source = rig.at("plain/f.txt");
    std::fs::write(&source, "x").unwrap();
    passes(&rig.bash(&format!("mv {} {}", slashes(&source), slashes(&hold))));
    assert_eq!(rig.marks().len(), 1);
    assert!(rig.window("t1").is_some());
}
