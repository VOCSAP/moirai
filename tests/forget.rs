//! `moira forget <scope>`: the operator retires a scope and what the registry
//! holds for it. In-process tests drive `cli::run` with an injected
//! environment and confirmer; the binary tests (test-hooks) type the code at a
//! fake console.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use moira::caller::Env;
use moira::cli::{self, Context, Failure};
use moira::confirm::{Action, Confirmer};
use moira::error::{Code, MoiraError};
use moira::identity::{self, Resolved};
use moira::path;
use moira::protect::{ProtectSet, ProtectedKind};
use moira::registry::{Journal, Origin, Registry, Revocation, Right, ScopeRow, Session};
use moira::scope;
use moira::ui::{self, ServeOptions};
use serde_json::Value;

const SESSION_A: &str = "11111111-1111-4111-8111-111111111111";
const SESSION_A2: &str = "aaaaaaaa-1111-4111-8111-111111111111";
const SESSION_B: &str = "22222222-2222-4222-8222-222222222222";
const SESSION_C: &str = "cccccccc-3333-4333-8333-333333333333";

/// Records what was shown and answers with `refuse`.
struct Asked {
    seen: std::cell::RefCell<Vec<Action>>,
    refuse: bool,
}

impl Asked {
    fn new(refuse: bool) -> Asked {
        Asked { seen: Default::default(), refuse }
    }
}

impl Confirmer for Asked {
    fn confirm(&self, a: &Action) -> Result<(), MoiraError> {
        self.seen.borrow_mut().push(a.clone());
        if self.refuse {
            Err(MoiraError::new(Code::NotConfirmed, "refused by the test"))
        } else {
            Ok(())
        }
    }
}

fn resolved(p: &Path) -> Resolved {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

fn env_for(session: &str) -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("CLAUDE_CODE_SESSION_ID".into(), session.into()));
    Env::from_pairs(pairs)
}

fn git(dir: &Path, args: &[&str]) {
    let mut c = Command::new("git");
    c.args(args).current_dir(dir).env_clear();
    for (k, v) in plain_env().iter() {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn repo(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).unwrap();
    git(path, &["init", "-q"]);
    path.to_path_buf()
}

fn forget_as(w: &World, confirmer: &dyn Confirmer, env: &Env, key: &str) -> Result<String, Failure> {
    let ctx = Context {
        env: env.clone(),
        cwd: w.root().to_path_buf(),
        folders: &w.fake,
        dirs: Some(w.dirs.clone()),
        now: w.now,
        ancestors: &operator_chain,
        hosts: &fake_hosts,
        confirmer,
        fault: None,
        trash_root: Some(w.trash_root.clone()),
    };
    cli::run(&["forget".to_string(), key.to_string()], &ctx)
}

fn forget(w: &World, key: &str) -> Result<String, Failure> {
    forget_as(w, &Allow, &plain_env(), key)
}

fn right_in(w: &World, folder: &Path, scope: &str) -> Right {
    let r = resolved(folder);
    Right {
        identity: r.identity,
        path: r.final_path.as_str().to_string(),
        scope: scope.into(),
        origin: Origin::Hook,
        created_at: w.now,
        last_seen_at: w.now,
        expires_at: w.now + 3_600,
        moved_in_floor: None,
    }
}

fn journaled(reg: &mut Registry, w: &World, r: &Right, session: &str) {
    let file = format!("{}\\f.txt", r.path);
    reg.put_right_journaled(r, Some(&Journal { session: Some(session), origin: Origin::Hook, file: &file, now: w.now }))
        .unwrap();
}

fn mark(w: &World, folder: &Path, scope: &str) -> Revocation {
    let r = resolved(folder);
    Revocation {
        identity: r.identity,
        path: r.final_path.as_str().to_string(),
        scope: scope.into(),
        reason: "moved".into(),
        created_at: w.now,
    }
}

/// Two repository scopes, A (two sessions, two rights, one revocation mark)
/// and B (one session, two rights, one mark, one folder shared with A), and
/// a session scope S with a session and one right.
struct Seed {
    repo_a: PathBuf,
    repo_b: PathBuf,
    key_a: String,
    key_b: String,
    key_s: String,
}

fn seed(w: &World) -> Seed {
    let repo_a = repo(&w.dir("repos/a"));
    let repo_b = repo(&w.dir("repos/b"));
    let mut reg = w.registry();
    let mut keys = Vec::new();
    for (cwd, session) in [(&repo_a, SESSION_A), (&repo_a, SESSION_A2), (&repo_b, SESSION_B)] {
        let mut sc = scope::resolve(&reg, cwd, &env_for(session)).unwrap();
        scope::commit(&mut reg, &mut sc, w.now).unwrap();
        keys.push(sc.key);
    }
    assert_eq!(keys[0], keys[1]);
    let (key_a, key_b) = (keys[0].clone(), keys[2].clone());
    let key_s = format!("session:{SESSION_C}");
    reg.put_session(&Session { session_id: SESSION_C.into(), scope: key_s.clone(), resolved_at: w.now }).unwrap();

    let (a1, a2, b1, s1) = (w.dir("work/a1"), w.dir("work/a2"), w.dir("work/b1"), w.dir("work/s1"));
    journaled(&mut reg, w, &right_in(w, &a1, &key_a), SESSION_A);
    journaled(&mut reg, w, &right_in(w, &a2, &key_a), SESSION_A2);
    journaled(&mut reg, w, &right_in(w, &a1, &key_b), SESSION_B);
    journaled(&mut reg, w, &right_in(w, &b1, &key_b), SESSION_B);
    journaled(&mut reg, w, &right_in(w, &s1, &key_s), SESSION_C);
    reg.put_revocation(&mark(w, &a1, &key_a)).unwrap();
    reg.put_revocation(&mark(w, &a1, &key_b)).unwrap();
    Seed { repo_a, repo_b, key_a, key_b, key_s }
}

/// Everything the registry holds that does not belong to `key`.
fn rest(reg: &Registry, key: &str) -> String {
    let scopes: Vec<ScopeRow> = reg.scopes().unwrap().into_iter().filter(|s| s.scope != key).collect();
    let rights: Vec<Right> = reg.rights().unwrap().into_iter().filter(|r| r.scope != key).collect();
    let marks: Vec<Revocation> = reg.revocations().unwrap().into_iter().filter(|v| v.scope != key).collect();
    let sessions: Vec<Session> =
        [SESSION_A, SESSION_A2, SESSION_B, SESSION_C].iter().filter_map(|s| reg.session(s).unwrap()).filter(|s| s.scope != key).collect();
    format!("{scopes:?}\n{rights:?}\n{marks:?}\n{sessions:?}")
}

fn journal_rows_of(w: &World, key: &str) -> usize {
    w.registry().journal_view(w.now).unwrap().rows.iter().filter(|r| r.scope == key).count()
}

fn protected(w: &World, id: &moira::identity::Identity) -> Option<ProtectedKind> {
    let config = moira::startup::start(&w.fake, &w.dirs, w.now).unwrap().config;
    ProtectSet::build(&config, &w.registry(), &w.dirs).unwrap().kind_of(id)
}

// ------------------------------------------------------------------ the gate

#[test]
fn forget_is_refused_from_a_tool_call_before_anything_is_read_or_asked() {
    let w = World::new();
    let s = seed(&w);
    let before = (w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a));
    let asked = Asked::new(false);
    for key in [s.key_a.as_str(), "not a key", "repo:0000"] {
        expect_code(forget_as(&w, &asked, &tool_env(), key), Code::ToolCall, 1);
    }
    assert!(asked.seen.borrow().is_empty(), "the operator was shown a prompt for a tool call");
    assert_eq!((w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a)), before);
}

#[test]
fn forget_is_refused_from_a_tool_call_even_when_the_database_does_not_exist() {
    let w = World::bare();
    expect_code(forget_as(&w, &Asked::new(false), &tool_env(), "session:11111111-1111-4111-8111-111111111111"), Code::ToolCall, 1);
    assert!(!w.dirs.db_dir.exists(), "a refused tool call created state");
}

#[test]
fn the_operator_is_shown_the_scope_the_root_and_the_end_of_its_protection() {
    let w = World::new();
    let s = seed(&w);
    let row = w.registry().scopes().unwrap().into_iter().find(|r| r.scope == s.key_a).unwrap();
    let (root, common) = (row.main_root.unwrap().1, row.common_dir.unwrap().1);
    let asked = Asked::new(false);
    forget_as(&w, &asked, &plain_env(), &s.key_a).unwrap();
    let seen = asked.seen.borrow();
    assert_eq!(seen.len(), 1);
    let a = &seen[0];
    assert_eq!(a.command, "forget");
    assert_eq!(a.scope.as_deref(), Some(s.key_a.as_str()));
    assert_eq!(a.target.as_deref(), Some(root.as_str()));
    assert!(a.effect.contains(&common) && a.effect.contains("protection") && a.effect.contains("ends"), "{}", a.effect);
    assert!(a.effect.contains("2 right(s)") && a.effect.contains("1 revocation(s)"), "{}", a.effect);
}

#[test]
fn a_session_scope_is_shown_without_a_repository_root() {
    let w = World::new();
    let s = seed(&w);
    let asked = Asked::new(false);
    forget_as(&w, &asked, &plain_env(), &s.key_s).unwrap();
    let seen = asked.seen.borrow();
    assert_eq!((seen[0].target.clone(), seen[0].scope.as_deref()), (None, Some(s.key_s.as_str())));
    assert!(!seen[0].effect.contains("protection"), "{}", seen[0].effect);
}

#[test]
fn a_refused_confirmation_changes_nothing() {
    let w = World::new();
    let s = seed(&w);
    let before = (w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a), journal_rows_of(&w, &s.key_a));
    let asked = Asked::new(true);
    expect_code(forget_as(&w, &asked, &plain_env(), &s.key_a), Code::NotConfirmed, 1);
    assert_eq!(asked.seen.borrow().len(), 1);
    let after = (w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a), journal_rows_of(&w, &s.key_a));
    assert_eq!(after, before);
    assert!(!before.0.is_empty());
}

// ------------------------------------------------------------ the transaction

#[test]
fn forgetting_a_repository_scope_removes_its_rows_and_only_its_rows() {
    let w = World::new();
    let s = seed(&w);
    let others = rest(&w.registry(), &s.key_a);
    let b_before = w.registry().scope_holdings(&s.key_b).unwrap();
    let held = w.registry().scope_holdings(&s.key_a).unwrap();
    assert_eq!((held.scope_rows, held.sessions, held.rights, held.revocations), (1, 2, 2, 1));

    let out = forget(&w, &s.key_a).unwrap();
    assert_eq!(out, format!("forgot {}: 1 scope row(s), 2 session(s), 2 right(s), 1 revocation(s)\n", s.key_a));

    let reg = w.registry();
    assert!(reg.scope_holdings(&s.key_a).unwrap().is_empty());
    assert_eq!(rest(&reg, &s.key_a), others, "a row of another scope changed");
    assert_eq!(reg.scope_holdings(&s.key_b).unwrap(), b_before);
    assert_eq!(b_before.revocations, 1, "the shared folder keeps the mark of the other scope");
}

#[test]
fn a_scope_without_rights_is_forgotten_with_its_sessions_and_says_zero_rights() {
    let w = World::new();
    let s = seed(&w);
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    conn.execute("DELETE FROM rights WHERE scope = ?1", [&s.key_b]).unwrap();
    conn.execute("DELETE FROM revocations WHERE scope = ?1", [&s.key_b]).unwrap();
    drop(conn);
    let out = forget(&w, &s.key_b).unwrap();
    assert!(out.contains("1 scope row(s), 1 session(s), 0 right(s), 0 revocation(s)"), "{out}");
    assert!(w.registry().scope_holdings(&s.key_b).unwrap().is_empty());
    assert!(w.registry().session(SESSION_B).unwrap().is_none());
}

#[test]
fn a_session_scope_is_forgotten_the_same_way() {
    let w = World::new();
    let s = seed(&w);
    let others = rest(&w.registry(), &s.key_s);
    let out = forget(&w, &s.key_s).unwrap();
    assert_eq!(out, format!("forgot {}: 0 scope row(s), 1 session(s), 1 right(s), 0 revocation(s)\n", s.key_s));
    assert!(w.registry().scope_holdings(&s.key_s).unwrap().is_empty());
    assert_eq!(rest(&w.registry(), &s.key_s), others);
}

#[test]
fn a_right_carrying_a_revoked_mark_goes_with_its_mark_and_no_other_scope_loses_one() {
    let w = World::new();
    let s = seed(&w);
    let a1 = resolved(&w.dir("work/a1")).identity;
    assert_eq!(w.registry().revocations().unwrap().iter().filter(|v| v.identity == a1).count(), 2);
    forget(&w, &s.key_a).unwrap();
    let marks = w.registry().revocations().unwrap();
    assert_eq!(marks.len(), 1);
    assert_eq!((marks[0].scope.as_str(), marks[0].identity), (s.key_b.as_str(), a1));
}

#[test]
fn the_journal_rows_of_the_forgotten_scope_stay_and_the_page_shows_their_folders_as_deleted() {
    let w = World::new();
    let s = seed(&w);
    let rows = journal_rows_of(&w, &s.key_a);
    assert_eq!(rows, 2);
    forget(&w, &s.key_a).unwrap();
    assert_eq!(journal_rows_of(&w, &s.key_a), rows);
    assert_eq!(journal_rows_of(&w, &s.key_b), 2);

    let srv = Srv::start(w);
    let (status, body) = srv.journal();
    assert_eq!(status, 200, "{body}");
    let j: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(j["status"], "ok");
    let scope = j["scopes"].as_array().unwrap().iter().find(|x| x["scope"] == s.key_a.as_str()).expect("the scope is still listed");
    let mut states = Vec::new();
    for group in scope["sessions"].as_array().unwrap() {
        for folder in group["folders"].as_array().unwrap() {
            states.push(folder["state"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(states, ["deleted", "deleted"]);
    let kept = j["scopes"].as_array().unwrap().iter().find(|x| x["scope"] == s.key_b.as_str()).unwrap();
    let kept_states: Vec<&str> = kept["sessions"][0]["folders"].as_array().unwrap().iter().map(|f| f["state"].as_str().unwrap()).collect();
    assert_eq!(kept_states, ["valid", "valid"]);
}

// ------------------------------------------------------------ protection

#[test]
fn the_root_and_the_git_dir_stop_being_protected_and_a_later_observation_registers_the_scope_again() {
    let w = World::new();
    let s = seed(&w);
    let root = resolved(&s.repo_a).identity;
    let common = resolved(&s.repo_a.join(".git")).identity;
    let other_root = resolved(&s.repo_b).identity;
    assert_eq!(protected(&w, &root), Some(ProtectedKind::MainRepoRoot));
    assert_eq!(protected(&w, &common), Some(ProtectedKind::GitCommonDir));

    forget(&w, &s.key_a).unwrap();
    assert_eq!(protected(&w, &root), None);
    assert_eq!(protected(&w, &common), None);
    assert_eq!(protected(&w, &other_root), Some(ProtectedKind::MainRepoRoot), "another repository stays protected");

    // What a hook Post does for a session whose scope is gone.
    let mut reg = w.registry();
    let mut sc = scope::resolve(&reg, &s.repo_a, &env_for(SESSION_A)).unwrap();
    assert!(!sc.from_record);
    scope::commit(&mut reg, &mut sc, w.now).unwrap();
    assert_eq!(sc.key, s.key_a);
    assert_eq!(protected(&w, &root), Some(ProtectedKind::MainRepoRoot));
}

// ---------------------------------------------------------- unknown and broken

#[test]
fn an_unknown_malformed_or_differently_written_key_is_refused_with_nothing_written() {
    let w = World::new();
    let s = seed(&w);
    let before = (w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a));
    let upper_hex = format!("repo:{}", s.key_a.strip_prefix("repo:").unwrap().to_uppercase());
    let upper_prefix = s.key_a.replacen("repo:", "REPO:", 1);
    let spaced = format!(" {} ", s.key_a);
    let upper_session = format!("session:{}", SESSION_C.to_uppercase());
    let unknown_repo = format!("repo:{}", "0".repeat(48));
    let unknown_session = "session:44444444-4444-4444-8444-444444444444";
    let masked = "session:#0a1b2c3d";
    let asked = Asked::new(false);
    for key in [
        "", "x", "repo:", "repo:abc", upper_hex.as_str(), upper_prefix.as_str(), spaced.as_str(), upper_session.as_str(),
        unknown_repo.as_str(), unknown_session, masked, "session:", "--all",
    ] {
        expect_code(forget_as(&w, &asked, &plain_env(), key), Code::Scope, 1);
    }
    assert!(asked.seen.borrow().is_empty(), "an unknown key reached the operator");
    assert_eq!((w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a)), before);
}

#[test]
fn a_session_key_in_capitals_is_unknown_and_the_lower_case_one_is_forgotten() {
    let w = World::new();
    let s = seed(&w);
    let capitals = format!("session:{}", SESSION_C.to_uppercase());
    expect_code(forget(&w, &capitals), Code::Scope, 1);
    assert!(!w.registry().scope_holdings(&s.key_s).unwrap().is_empty());
    forget(&w, &s.key_s).unwrap();
}

#[test]
fn a_second_forget_of_the_same_scope_reports_an_unknown_scope() {
    let w = World::new();
    let s = seed(&w);
    forget(&w, &s.key_a).unwrap();
    let f = expect_code(forget(&w, &s.key_a), Code::Scope, 1);
    assert!(f.stderr.contains("not a scope the registry holds"), "{}", f.stderr);
}

#[test]
fn two_forgets_at_once_leave_one_success_one_unknown_scope_and_the_other_scopes_whole() {
    let w = World::new();
    let s = seed(&w);
    let others = rest(&w.registry(), &s.key_a);
    let gate = std::sync::Barrier::new(2);
    let results: Vec<Result<_, MoiraError>> = std::thread::scope(|t| {
        let runs: Vec<_> = (0..2)
            .map(|_| {
                t.spawn(|| {
                    let mut reg = Registry::open(&w.dirs.db_dir).unwrap();
                    gate.wait();
                    reg.forget_scope(&s.key_a)
                })
            })
            .collect();
        runs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1, "{results:?}");
    let failed = results.iter().find_map(|r| r.as_ref().err()).unwrap();
    assert_eq!(failed.code(), Code::Scope);
    assert!(w.registry().scope_holdings(&s.key_a).unwrap().is_empty());
    assert_eq!(rest(&w.registry(), &s.key_a), others);
}

#[test]
fn a_missing_database_is_refused_and_not_created() {
    let w = World::bare();
    expect_code(forget(&w, &format!("session:{SESSION_C}")), Code::Db, 1);
    assert!(!w.dirs.db_dir.exists());
}

#[test]
fn an_unreadable_database_is_refused_and_left_as_it_was() {
    let w = World::bare();
    std::fs::create_dir_all(&w.dirs.db_dir).unwrap();
    std::fs::write(w.dirs.db_file(), b"this is not a database at all").unwrap();
    expect_code(forget(&w, &format!("session:{SESSION_C}")), Code::Db, 1);
    assert_eq!(std::fs::read(w.dirs.db_file()).unwrap(), b"this is not a database at all");
}

#[test]
fn a_database_locked_by_a_writer_is_refused_and_nothing_is_written() {
    let w = World::new();
    let s = seed(&w);
    let before = (w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a));
    let holder = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    expect_code(forget(&w, &s.key_a), Code::Db, 1);
    drop(holder);
    assert_eq!((w.registry().scope_holdings(&s.key_a).unwrap(), rest(&w.registry(), &s.key_a)), before);
}

#[test]
fn forget_takes_exactly_one_operand_and_is_listed_in_the_usage() {
    let w = World::new();
    for args in [&["forget"][..], &["forget", "a", "b"]] {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let ctx = Context {
            env: plain_env(),
            cwd: w.root().to_path_buf(),
            folders: &w.fake,
            dirs: Some(w.dirs.clone()),
            now: w.now,
            ancestors: &operator_chain,
            hosts: &fake_hosts,
            confirmer: &Allow,
            fault: None,
            trash_root: None,
        };
        let f = cli::run(&args, &ctx).unwrap_err();
        assert_eq!(f.code, 2, "{args:?}");
        assert!(f.stderr.contains("moira forget <scope>"), "{}", f.stderr);
    }
}

// ----------------------------------------------------------- the journal page

struct Srv {
    w: World,
    port: u16,
    token: String,
    join: Option<std::thread::JoinHandle<Result<(), MoiraError>>>,
}

fn exchange(port: u16, request: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no response head in {text:?}"));
    (head.split(' ').nth(1).unwrap().parse().unwrap(), body.to_string())
}

impl Srv {
    fn start(w: World) -> Srv {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = ui::new_token().unwrap();
        let fake: &'static Fake = Box::leak(Box::new(w.fake.clone()));
        let (dirs, t) = (w.dirs.clone(), token.clone());
        let join = std::thread::spawn(move || {
            ui::serve(ServeOptions {
                listener,
                token: t,
                idle: Duration::from_secs(600),
                dirs,
                folders: fake,
                accept: ui::AcceptOptions::new(false),
            })
        });
        let file = ui::server_file(&w.dirs.db_dir);
        let until = Instant::now() + Duration::from_secs(5);
        while !file.exists() && !join.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        Srv { w, port, token, join: Some(join) }
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn journal(&self) -> (u16, String) {
        let rq = format!("GET /api/journal HTTP/1.1\r\nHost: {}\r\nX-Moira-Token: {}\r\n\r\n", self.host(), self.token);
        exchange(self.port, &rq)
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            let rq = format!(
                "POST /api/stop HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nX-Moira-Token: {}\r\nContent-Length: 0\r\n\r\n",
                self.host(),
                self.host(),
                self.token
            );
            let _ = exchange(self.port, &rq);
            let _ = join.join();
        }
        let _ = &self.w;
    }
}

// --------------------------------------------------------------- the binary

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;

    const TOOL_VARS: [&str; 4] = ["CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID"];

    fn confirm_file(home: &Path) -> PathBuf {
        home.with_file_name("confirm.txt")
    }

    fn type_line(home: &Path, line: &str) {
        let f = confirm_file(home);
        let _ = std::fs::remove_file(PathBuf::from(format!("{}.prompt", f.display())));
        std::fs::write(f, format!("{line}\n")).unwrap();
    }

    fn bin(home: &Path, extra: &[(&str, &str)]) -> Command {
        if !confirm_file(home).exists() {
            type_line(home, "{code}");
        }
        let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
        c.env_clear();
        for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        let explorer = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        c.env("MOIRA_TEST", "1").env("MOIRA_HOME", home).env("MOIRA_FAKE_CHAIN", explorer);
        c.env("MOIRA_FAKE_CONFIRM", confirm_file(home));
        for (k, v) in extra {
            c.env(k, v);
        }
        c
    }

    /// A database holding a session scope with one session and one right.
    fn home_with_a_scope(sb: &Sandbox) -> (PathBuf, String) {
        let home = sb.root.join("home");
        let mut reg = Registry::create(&home).unwrap();
        let key = format!("session:{SESSION_C}");
        reg.put_session(&Session { session_id: SESSION_C.into(), scope: key.clone(), resolved_at: 1 }).unwrap();
        let folder = sb.root.join("work");
        std::fs::create_dir_all(&folder).unwrap();
        let r = resolved(&folder);
        reg.put_right(&Right {
            identity: r.identity,
            path: r.final_path.as_str().to_string(),
            scope: key.clone(),
            origin: Origin::Hook,
            created_at: 1,
            last_seen_at: 1,
            expires_at: i64::MAX / 2,
            moved_in_floor: None,
        })
        .unwrap();
        (home, key)
    }

    fn held(home: &Path, key: &str) -> usize {
        let h = Registry::open_read_only(home).unwrap().scope_holdings(key).unwrap();
        h.sessions + h.rights
    }

    #[test]
    fn the_code_typed_at_the_console_lets_forget_through_and_the_prompt_names_the_scope() {
        let sb = sandbox();
        let (home, key) = home_with_a_scope(&sb);
        let out = bin(&home, &[]).args(["forget", &key]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.matches('\n').count(), 1, "{stdout:?}");
        assert!(stdout.starts_with("forgot "), "{stdout}");
        let prompt = std::fs::read_to_string(format!("{}.prompt", confirm_file(&home).display())).unwrap();
        assert!(prompt.contains("forget") && prompt.contains(&key), "{prompt}");
        assert_eq!(held(&home, &key), 0);
    }

    #[test]
    fn a_wrong_empty_missing_or_timed_out_code_refuses_and_changes_nothing() {
        let sb = sandbox();
        let (home, key) = home_with_a_scope(&sb);
        for typed in ["wrong-99", "", "   ", "{eof}", "{timeout}"] {
            type_line(&home, typed);
            let out = bin(&home, &[]).args(["forget", &key]).output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{typed:?}: {err}");
            assert!(err.contains("MOIRA-E-NOT-CONFIRMED"), "{typed:?}: {err}");
            assert_eq!(held(&home, &key), 2, "{typed:?}: a refused confirmation forgot the scope");
        }
        let absent = sb.root.join("no_such_answer.txt");
        let out = bin(&home, &[("MOIRA_FAKE_CONFIRM", absent.to_str().unwrap())]).args(["forget", &key]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(held(&home, &key), 2);
    }

    #[test]
    fn the_code_and_the_prompt_never_reach_stdout_or_stderr() {
        let sb = sandbox();
        let (home, key) = home_with_a_scope(&sb);
        type_line(&home, "wrong-99");
        let out = bin(&home, &[]).args(["forget", &key]).output().unwrap();
        let prompt = std::fs::read_to_string(format!("{}.prompt", confirm_file(&home).display())).unwrap();
        let code = prompt.lines().last().unwrap().strip_prefix("code: ").unwrap().to_string();
        let streams = format!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!streams.contains(&code) && !streams.contains("asks the operator"), "{streams}");
    }

    #[test]
    fn each_tool_variable_refuses_forget_and_the_scope_stays() {
        let sb = sandbox();
        let (home, key) = home_with_a_scope(&sb);
        for var in TOOL_VARS {
            let out = bin(&home, &[(var, "1")]).args(["forget", &key]).output().unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{var}: {err}");
            assert!(err.contains("MOIRA-E-TOOL-CALL"), "{var}: {err}");
            assert_eq!(held(&home, &key), 2, "{var}");
        }
    }

    #[test]
    fn an_unknown_key_exits_1_with_the_scope_code_before_any_prompt() {
        let sb = sandbox();
        let (home, _) = home_with_a_scope(&sb);
        let out = bin(&home, &[]).args(["forget", "session:44444444-4444-4444-8444-444444444444"]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(err.contains("MOIRA-E-SCOPE"), "{err}");
        assert!(!PathBuf::from(format!("{}.prompt", confirm_file(&home).display())).exists());
    }
}
