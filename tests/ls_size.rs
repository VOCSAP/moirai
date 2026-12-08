//! `moira ls --size`: the size of the content of each folder holding a right.
//! The tests drive `cli::run` with an injected context; the budget tests need
//! the `test-hooks` build, whose fault names stand for a spent budget without
//! waiting on a clock.

mod common;

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use common::*;
use moira::caller::{Env, ProcInfo};
use moira::cli::{self, Context, Failure};
use moira::identity::{self, Resolved};
use moira::path;
use moira::registry::{Origin, Right};
use serde_json::Value;

const SCOPE: &str = "session:11111111-1111-4111-8111-111111111111";
const SCOPE_B: &str = "session:22222222-2222-4222-8222-222222222222";

fn resolved(p: &Path) -> Resolved {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

/// Registers a right on `folder` and returns the path the registry shows.
fn grant(w: &World, folder: &Path, scope: &str) -> String {
    let r = resolved(folder);
    let shown = r.final_path.as_str().to_string();
    w.registry()
        .put_right(&Right {
            identity: r.identity,
            path: shown.clone(),
            scope: scope.into(),
            origin: Origin::Hook,
            created_at: w.now,
            last_seen_at: w.now,
            expires_at: w.now + 3_600,
            moved_in_floor: None,
        })
        .unwrap();
    shown
}

fn ls_with(
    w: &World,
    env: &Env,
    chain: &dyn Fn() -> Option<Vec<ProcInfo>>,
    fault: Option<&str>,
    args: &[&str],
) -> Result<String, Failure> {
    let ctx = Context {
        env: env.clone(),
        cwd: w.root().to_path_buf(),
        folders: &w.fake,
        dirs: Some(w.dirs.clone()),
        now: w.now,
        ancestors: chain,
        hosts: &fake_hosts,
        confirmer: &Allow,
        fault: fault.map(str::to_string),
        trash_root: Some(w.trash_root.clone()),
    };
    let args: Vec<String> = std::iter::once("ls".to_string()).chain(args.iter().map(|s| s.to_string())).collect();
    cli::run(&args, &ctx)
}

fn ls_json(w: &World, fault: Option<&str>, extra: &[&str]) -> Value {
    let mut args = vec!["--all", "--json"];
    args.extend_from_slice(extra);
    let out = ls_with(w, &plain_env(), &operator_chain, fault, &args).unwrap();
    serde_json::from_str(&out).unwrap()
}

fn right_of<'a>(json: &'a Value, shown: &str) -> &'a Value {
    json["rights"].as_array().unwrap().iter().find(|r| r["path"] == shown).unwrap()
}

fn flags_of(r: &Value) -> Vec<String> {
    r["size_flags"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_string()).collect()
}

fn put(p: &Path, n: usize) {
    std::fs::write(p, vec![b'x'; n]).unwrap();
}

fn tool(args: &[&str], cwd: &Path) {
    let mut c = Command::new("cmd");
    c.current_dir(cwd).env_clear();
    for (k, v) in plain_env().iter() {
        c.env(k, v);
    }
    let out = c.raw_arg(format!("/C {}", args.join(" "))).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn junction(w: &World, link: &Path, target: &Path) {
    assert!(target.starts_with(w.root()) && link.starts_with(w.root()), "a test link stays inside the test folder");
    tool(&["mklink", "/J", &format!("\"{}\"", link.display()), &format!("\"{}\"", target.display())], w.root());
}

/// A tree of 3 500 bytes: two files at the top, one in a nested folder, an
/// empty folder.
fn known_tree(w: &World, name: &str) -> std::path::PathBuf {
    let root = w.dir(name);
    put(&root.join("a.bin"), 1_000);
    put(&root.join("b.bin"), 2_000);
    std::fs::create_dir_all(root.join("sub").join("deep")).unwrap();
    std::fs::create_dir_all(root.join("empty")).unwrap();
    put(&root.join("sub").join("deep").join("c.bin"), 500);
    root
}

#[test]
fn the_size_of_a_known_tree_is_exact() {
    let w = World::new();
    let shown = grant(&w, &known_tree(&w, "tree"), SCOPE);
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert_eq!(r["size_bytes"], 3_500);
    assert_eq!(r["size_complete"], true);
    assert!(flags_of(r).is_empty());

    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    let line = text.lines().find(|l| l.ends_with(&shown)).unwrap();
    let cols: Vec<&str> = line.split('\t').collect();
    assert_eq!((cols.len(), cols[4], cols[5]), (6, "3.4 KiB", shown.as_str()), "{line}");
}

#[test]
fn a_hard_link_is_counted_once_within_a_folder() {
    let w = World::new();
    let root = w.dir("hl");
    put(&root.join("one.bin"), 4_000);
    std::fs::hard_link(root.join("one.bin"), root.join("two.bin")).unwrap();
    let shown = grant(&w, &root, SCOPE);
    assert_eq!(right_of(&ls_json(&w, None, &["--size"]), &shown)["size_bytes"], 4_000);
}

#[test]
fn a_junction_inside_is_not_entered_and_the_folder_is_flagged() {
    let w = World::new();
    let outside = w.dir("outside");
    put(&outside.join("big.bin"), 100_000);
    let root = known_tree(&w, "tree");
    junction(&w, &root.join("link"), &outside);
    let shown = grant(&w, &root, SCOPE);
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert_eq!(r["size_bytes"], 3_500);
    assert_eq!(r["size_complete"], true);
    assert_eq!(flags_of(r), ["links"]);
    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    assert!(text.lines().any(|l| l.contains("3.4 KiB [links]")), "{text}");
}

#[test]
fn a_directory_symlink_inside_is_not_entered_and_the_folder_is_flagged() {
    let w = World::new();
    let outside = w.dir("outside");
    put(&outside.join("big.bin"), 100_000);
    let root = known_tree(&w, "tree");
    if let Err(e) = std::os::windows::fs::symlink_dir(&outside, root.join("sym")) {
        eprintln!("skipped: a directory symlink cannot be created here ({e})");
        return;
    }
    let shown = grant(&w, &root, SCOPE);
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert_eq!((r["size_bytes"].as_u64(), flags_of(r)), (Some(3_500), vec!["links".to_string()]));
}

#[test]
fn a_folder_that_is_itself_a_junction_is_not_entered() {
    let w = World::new();
    let outside = w.dir("outside");
    put(&outside.join("big.bin"), 100_000);
    let link = w.root().join("linked");
    junction(&w, &link, &outside);
    let shown = grant(&w, &link, SCOPE);
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert_eq!(r["size_bytes"], 0, "{r}");
    assert_eq!(flags_of(r), ["links"]);
}

#[test]
fn a_folder_that_no_longer_exists_is_unknown_and_flagged_gone() {
    let w = World::new();
    let root = known_tree(&w, "tree");
    let shown = grant(&w, &root, SCOPE);
    let kept = known_tree(&w, "kept");
    let kept_shown = grant(&w, &kept, SCOPE);
    std::fs::remove_dir_all(&root).unwrap();
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert!(r["size_bytes"].is_null());
    assert_eq!((r["size_complete"].clone(), flags_of(r)), (Value::Bool(false), vec!["gone".to_string()]));
    assert_eq!(right_of(&json, &kept_shown)["size_bytes"], 3_500);
    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    assert!(text.lines().any(|l| l.contains("\t? [gone]\t") && l.ends_with(&shown)), "{text}");
}

#[test]
fn a_folder_replaced_by_another_one_is_not_measured() {
    let w = World::new();
    let root = known_tree(&w, "tree");
    let shown = grant(&w, &root, SCOPE);
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    put(&root.join("other.bin"), 9_999);
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert!(r["size_bytes"].is_null(), "{r}");
    assert_eq!(flags_of(r), ["gone"]);
}

/// Denies listing of a folder for everyone and gives it back on drop, so the
/// test folder can be removed.
struct Denied(std::path::PathBuf);

impl Denied {
    fn new(dir: &Path, root: &Path) -> Denied {
        tool(&["icacls", &format!("\"{}\"", dir.display()), "/deny", "*S-1-1-0:(RD)"], root);
        Denied(dir.to_path_buf())
    }
}

impl Drop for Denied {
    fn drop(&mut self) {
        let mut c = Command::new("icacls");
        c.arg(&self.0).arg("/remove:d").arg("*S-1-1-0").env_clear();
        for (k, v) in plain_env().iter() {
            c.env(k, v);
        }
        let _ = c.output();
    }
}

#[test]
fn an_unreadable_subfolder_gives_a_lower_bound_not_an_error() {
    if moira::ui::process_is_elevated() {
        eprintln!("skipped: an elevated test run reads through the deny entry (a CI runner's admin token)");
        return;
    }
    let w = World::new();
    let root = known_tree(&w, "tree");
    std::fs::create_dir_all(root.join("locked")).unwrap();
    put(&root.join("locked").join("hidden.bin"), 777);
    let shown = grant(&w, &root, SCOPE);
    let _denied = Denied::new(&root.join("locked"), w.root());
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert_eq!(r["size_bytes"], 3_500);
    assert_eq!(r["size_complete"], false);
    assert_eq!(flags_of(r), ["unreadable"]);
    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    assert!(text.lines().any(|l| l.contains(">= 3.4 KiB [unreadable]")), "{text}");
}

#[test]
fn nested_and_repeated_folders_each_show_their_size_and_the_total_counts_them_once() {
    let w = World::new();
    let outer = known_tree(&w, "outer");
    let inner = outer.join("sub");
    let sibling = w.dir("sibling");
    put(&sibling.join("s.bin"), 10_000);
    let outer_shown = grant(&w, &outer, SCOPE);
    let inner_shown = grant(&w, &inner, SCOPE);
    grant(&w, &outer, SCOPE_B);
    let sibling_shown = grant(&w, &sibling, SCOPE);
    let json = ls_json(&w, None, &["--size"]);
    assert_eq!(right_of(&json, &outer_shown)["size_bytes"], 3_500);
    assert_eq!(right_of(&json, &inner_shown)["size_bytes"], 500);
    assert_eq!(right_of(&json, &sibling_shown)["size_bytes"], 10_000);

    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    let total = text.lines().find(|l| l.starts_with("total\t")).unwrap();
    assert_eq!(total, "total\t13.2 KiB", "{text}");
}

#[test]
fn a_single_folder_has_no_total_line() {
    let w = World::new();
    grant(&w, &known_tree(&w, "tree"), SCOPE);
    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    assert!(!text.lines().any(|l| l.starts_with("total")), "{text}");
}

#[test]
fn without_size_the_output_is_what_it_was() {
    let w = World::new();
    let shown = grant(&w, &known_tree(&w, "tree"), SCOPE);
    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all"]).unwrap();
    let line = text.lines().find(|l| l.ends_with(&shown)).unwrap();
    assert_eq!(line.split('\t').count(), 5, "{line}");
    assert!(!text.contains("total"));
    let json = ls_json(&w, None, &[]);
    let r = right_of(&json, &shown);
    assert!(r.as_object().unwrap().keys().all(|k| !k.starts_with("size")), "{r}");
    assert!(!serde_json::to_string(&json).unwrap().contains("size_"));
}

#[test]
fn sizes_above_four_gibibytes_do_not_overflow() {
    let w = World::new();
    let root = w.dir("huge");
    let file = root.join("sparse.bin");
    put(&file, 0);
    // A sparse file reads as 5 GiB without taking the disk.
    if Command::new("fsutil")
        .args(["sparse", "setflag"])
        .arg(&file)
        .env_clear()
        .envs(plain_env().iter())
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipped: the file cannot be made sparse here");
        return;
    }
    std::fs::OpenOptions::new().write(true).open(&file).unwrap().set_len(5 << 30).unwrap();
    put(&root.join("small.bin"), 10);
    let shown = grant(&w, &root, SCOPE);
    let json = ls_json(&w, None, &["--size"]);
    let r = right_of(&json, &shown);
    assert_eq!(r["size_bytes"], (5u64 << 30) + 10);
    let text = ls_with(&w, &plain_env(), &operator_chain, None, &["--all", "--size"]).unwrap();
    assert!(text.lines().any(|l| l.contains("\t5.0 GiB\t")), "{text}");
}

#[test]
fn ls_size_is_allowed_from_a_tool_call() {
    let w = World::new();
    let shown = grant(&w, &known_tree(&w, "tree"), SCOPE);
    let out = ls_with(&w, &tool_env(), &tool_chain, None, &["--all", "--json", "--size"]).unwrap();
    let json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(right_of(&json, &shown)["size_bytes"], 3_500);
}

#[test]
fn an_unknown_flag_is_still_a_usage_error() {
    let w = World::new();
    let f = ls_with(&w, &plain_env(), &operator_chain, None, &["--sizes"]).unwrap_err();
    assert_eq!(f.code, 2);
    assert!(f.stderr.contains("[--size]"), "{}", f.stderr);
}

#[cfg(feature = "test-hooks")]
mod budgets {
    use super::*;

    fn flat(w: &World, name: &str, files: usize) -> std::path::PathBuf {
        let root = w.dir(name);
        for i in 0..files {
            put(&root.join(format!("f{i:02}.bin")), 100);
        }
        root
    }

    #[test]
    fn a_spent_folder_budget_gives_a_lower_bound_flagged_budget() {
        let w = World::new();
        let shown = grant(&w, &flat(&w, "flat", 10), SCOPE);
        let json = ls_json(&w, Some("size_folder_spent_after:4"), &["--size"]);
        let r = right_of(&json, &shown);
        assert_eq!(r["size_bytes"], 400);
        assert_eq!(r["size_complete"], false);
        assert_eq!(flags_of(r), ["budget"]);
        let text = ls_with(&w, &plain_env(), &operator_chain, Some("size_folder_spent_after:4"), &["--all", "--size"]).unwrap();
        assert!(text.lines().any(|l| l.contains(">= 400 B [budget]")), "{text}");
    }

    #[test]
    fn the_entry_cap_gives_a_lower_bound_flagged_cap() {
        let w = World::new();
        let shown = grant(&w, &flat(&w, "flat", 10), SCOPE);
        let json = ls_json(&w, Some("size_cap:6"), &["--size"]);
        let r = right_of(&json, &shown);
        assert_eq!(r["size_bytes"], 600);
        assert_eq!(r["size_complete"], false);
        assert_eq!(flags_of(r), ["cap"]);
    }

    #[test]
    fn a_folder_the_total_budget_does_not_reach_is_unknown() {
        let w = World::new();
        let first = grant(&w, &flat(&w, "first", 3), SCOPE);
        let second = grant(&w, &flat(&w, "second", 3), SCOPE);
        let json = ls_json(&w, Some("size_total_spent_after:1"), &["--size"]);
        let sizes: Vec<(&str, &Value)> = [&first, &second].iter().map(|s| (s.as_str(), right_of(&json, s))).collect();
        let unknown: Vec<_> = sizes.iter().filter(|(_, r)| r["size_bytes"].is_null()).collect();
        let known: Vec<_> = sizes.iter().filter(|(_, r)| r["size_bytes"] == 300).collect();
        assert_eq!((unknown.len(), known.len()), (1, 1), "{json}");
        assert_eq!(flags_of(unknown[0].1), ["budget"]);
        assert_eq!(unknown[0].1["size_complete"], false);
        let text = ls_with(&w, &plain_env(), &operator_chain, Some("size_total_spent_after:1"), &["--all", "--size"]).unwrap();
        let total = text.lines().find(|l| l.starts_with("total\t")).unwrap();
        assert_eq!(total, "total\t>= 300 B", "{text}");
    }
}
