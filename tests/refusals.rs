//! The refusal journal: `moira rm` keeps one row per refused target in
//! `moira.db`, and a failed write never changes the refusal. Every folder
//! lives under a temporary folder owned by the test.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use moira::cli::Failure;
use moira::error::Code;
use moira::identity;
use moira::registry::{Origin, RefusalRow, Right};

const S1: &str = "11111111-1111-4111-8111-111111111111";

fn resolved(p: &Path) -> identity::Resolved {
    identity::open(&moira::path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

fn rm(w: &World, operands: &[&Path]) -> Result<String, Failure> {
    let mut args = vec!["rm"];
    let texts: Vec<String> = operands.iter().map(|p| p.display().to_string()).collect();
    args.extend(texts.iter().map(String::as_str));
    w.run_as(&session_env(), &operator_chain, &args)
}

fn right_for(dir: &Path, expires_at: i64) -> Right {
    Right {
        identity: resolved(dir).identity,
        path: dir.display().to_string(),
        scope: format!("session:{S1}"),
        origin: Origin::Grant,
        created_at: real_now() - 10,
        last_seen_at: real_now() - 10,
        expires_at,
        moved_in_floor: None,
    }
}

fn granted(w: &World, rel: &str, expires_at: i64) -> PathBuf {
    let d = w.dir(rel);
    w.registry().put_right(&right_for(&d, expires_at)).unwrap();
    d
}

fn refusals(w: &World) -> Vec<RefusalRow> {
    w.registry().refusals_view(real_now() + 1).unwrap().rows
}

#[test]
fn a_refused_target_writes_a_row_with_the_typed_and_resolved_path_the_code_and_the_session() {
    let w = World::new();
    let nope = w.dir("nope");
    let f = expect_code(rm(&w, &[&nope]), Code::NotGranted, 1);
    let rows = refusals(&w);
    assert_eq!(rows.len(), 1, "{}", f.stderr);
    let row = &rows[0];
    assert_eq!(row.code, "MOIRA-E-NOT-GRANTED");
    assert_eq!(row.operand, nope.display().to_string());
    assert_eq!(row.path, resolved(&nope).final_path.as_str());
    assert_eq!(row.session.as_deref(), Some(S1));
    assert_eq!(row.scope, format!("session:{S1}"));
}

#[test]
fn an_expired_right_and_a_protected_name_each_write_their_own_code() {
    let w = World::new();
    let old = granted(&w, "old", real_now() - 5);
    expect_code(rm(&w, &[&old]), Code::Expired, 1);
    let parent = granted(&w, "parent", real_now() + 3_600);
    let git = parent.join(".git");
    std::fs::create_dir_all(&git).unwrap();
    expect_code(rm(&w, &[&git]), Code::Protected, 1);
    let codes: Vec<String> = refusals(&w).into_iter().map(|r| r.code).collect();
    assert_eq!(codes, ["MOIRA-E-PROTECTED", "MOIRA-E-EXPIRED"]);
}

#[test]
fn only_the_refused_operands_of_a_call_with_several_write_a_row() {
    let w = World::new();
    let fine = granted(&w, "fine", real_now() + 3_600);
    let bad_a = w.dir("bad-a");
    let bad_b = w.dir("bad-b");
    let f = rm(&w, &[&bad_a, &fine, &bad_b]).unwrap_err();
    assert_eq!(f.code, 1);
    let mut got: Vec<String> = refusals(&w).into_iter().map(|r| r.operand).collect();
    got.sort();
    assert_eq!(got, [bad_a.display().to_string(), bad_b.display().to_string()]);
    assert!(fine.exists(), "nothing was removed");
}

#[test]
fn a_refusal_before_any_target_is_looked_at_writes_no_row() {
    let w = World::new();
    let nope = w.dir("nope");
    let no_session = w.run_as(&tool_env(), &tool_chain, &["rm", &nope.display().to_string()]);
    assert!(no_session.is_err());
    assert!(refusals(&w).is_empty(), "no scope is known: no row");
}

#[test]
fn a_usage_error_writes_no_row() {
    let w = World::new();
    let f = w.run_as(&session_env(), &operator_chain, &["rm"]).unwrap_err();
    assert_eq!(f.code, 2, "{}", f.stderr);
    assert!(refusals(&w).is_empty());
}

#[test]
fn a_refusal_whose_row_cannot_be_written_is_the_same_refusal() {
    let w = World::new();
    let nope = w.dir("nope");
    let before = expect_code(rm(&w, &[&nope]), Code::NotGranted, 1);
    assert_eq!(refusals(&w).len(), 1);

    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    conn.execute_batch("CREATE TRIGGER refuse BEFORE INSERT ON rm_refusals BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
        .unwrap();
    let blocked = expect_code(rm(&w, &[&nope]), Code::NotGranted, 1);
    assert_eq!((blocked.code, &blocked.stderr, &blocked.stdout), (before.code, &before.stderr, &before.stdout));
    assert_eq!(refusals(&w).len(), 1, "the failed write stored nothing");

    conn.execute_batch("DROP TRIGGER refuse; DROP TABLE rm_refusals;").unwrap();
    let missing = expect_code(rm(&w, &[&nope]), Code::NotGranted, 1);
    assert_eq!((missing.code, &missing.stderr), (before.code, &before.stderr));
}

#[test]
fn a_path_with_non_ascii_or_control_characters_is_stored_escaped() {
    let w = World::new();
    let odd = w.root().join("d\u{e9}j\u{e0}\u{1b}[31m");
    expect_code(rm(&w, &[&odd]), Code::Path, 1);
    let rows = refusals(&w);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].operand, format!("{}\\x1b[31m", w.root().join("d\u{e9}j\u{e0}").display()));
    assert_eq!(rows[0].path, "", "the operand did not resolve");
}

#[test]
fn an_older_database_is_migrated_with_an_empty_refusal_journal() {
    let w = World::new();
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    conn.execute_batch("DROP TABLE rm_refusals;").unwrap();
    conn.pragma_update(None, "user_version", moira::registry::Registry::latest_schema() - 1).unwrap();
    drop(conn);
    assert!(moira::registry::Registry::open_read_only(&w.dirs.db_dir).is_err(), "a read-only open never migrates");
    let r = w.registry();
    assert_eq!(r.user_version().unwrap(), moira::registry::Registry::latest_schema());
    assert!(r.refusals_view(real_now()).unwrap().rows.is_empty());
}

#[test]
fn a_database_newer_than_the_binary_is_refused_as_before() {
    let w = World::new();
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    conn.pragma_update(None, "user_version", moira::registry::Registry::latest_schema() + 1).unwrap();
    drop(conn);
    assert!(moira::registry::Registry::open(&w.dirs.db_dir).is_err());
}
