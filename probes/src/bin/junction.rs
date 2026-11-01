//! Does `std::fs::remove_dir_all` follow a junction or a directory symlink?
//!
//! Every path lives under a fresh base in %TEMP%, and every link points inside
//! that base: if a link is followed, only a disposable witness is emptied.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

enum LinkKind {
    Junction,
    SymlinkDir,
}

fn make_witness(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir.join("inner"))?;
    fs::write(dir.join("canary.txt"), b"witness")?;
    fs::write(dir.join("inner").join("deep.txt"), b"witness")
}

fn witness_state(dir: &Path) -> String {
    let canary = dir.join("canary.txt").is_file();
    let deep = dir.join("inner").join("deep.txt").is_file();
    format!("canary={} deep={}", yes_no(canary), yes_no(deep))
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn make_link(kind: &LinkKind, link: &Path, target: &Path) -> Result<(), String> {
    match kind {
        LinkKind::Junction => {
            let out = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .map_err(|e| format!("spawn cmd: {e}"))?;
            if out.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "mklink /J exit={:?} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }
        LinkKind::SymlinkDir => std::os::windows::fs::symlink_dir(target, link)
            .map_err(|e| format!("symlink_dir: {e} (os error {:?})", e.raw_os_error())),
    }
}

fn gone(p: &Path) -> bool {
    matches!(fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

/// `link_rel` is relative to the deleted root; an empty `link_rel` makes the
/// deleted root itself the link.
fn run_case(base: &Path, name: &str, kind: LinkKind, link_rel: &str) {
    let witness = base.join(format!("witness-{name}"));
    let root = base.join(format!("D-{name}"));
    if let Err(e) = make_witness(&witness) {
        println!("{name}: SETUP-FAILED witness: {e}");
        return;
    }
    let link = if link_rel.is_empty() {
        root.clone()
    } else {
        if let Err(e) = fs::create_dir_all(&root).and_then(|_| fs::write(root.join("f.txt"), b"tree")) {
            println!("{name}: SETUP-FAILED tree: {e}");
            return;
        }
        let link = link_rel.split('/').fold(root.clone(), |p, c| p.join(c));
        if let Some(parent) = link.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                println!("{name}: SETUP-FAILED parent: {e}");
                return;
            }
        }
        link
    };
    if let Err(e) = make_link(&kind, &link, &witness) {
        println!("{name}: SKIPPED link creation failed: {e}");
        return;
    }
    let through_link = link.join("canary.txt").is_file();
    let result = match fs::remove_dir_all(&root) {
        Ok(()) => "Ok".to_string(),
        Err(e) => format!("Err({e}, os error {:?})", e.raw_os_error()),
    };
    println!(
        "{name}: link_resolves={} remove_dir_all={result} root_gone={} witness: {}",
        yes_no(through_link),
        yes_no(gone(&root)),
        witness_state(&witness)
    );
}

fn main() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base: PathBuf = std::env::temp_dir().join(format!("moira-probe-junction-{}-{stamp}", process::id()));
    if let Err(e) = fs::create_dir(&base) {
        eprintln!("cannot create base {}: {e}", base.display());
        process::exit(2);
    }
    println!("base={}", base.display());

    run_case(&base, "junction-child", LinkKind::Junction, "j");
    run_case(&base, "junction-deep", LinkKind::Junction, "sub/sub2/j");
    run_case(&base, "junction-root", LinkKind::Junction, "");
    run_case(&base, "symlinkdir-child", LinkKind::SymlinkDir, "s");
    run_case(&base, "symlinkdir-root", LinkKind::SymlinkDir, "");

    match fs::remove_dir_all(&base) {
        Ok(()) => println!("cleanup base: Ok"),
        Err(e) => println!("cleanup base: Err({e})"),
    }
}
