use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn git_path(dir: &Path, name: &str) -> Option<PathBuf> {
    git(dir, &["rev-parse", "--git-path", name]).map(|p| dir.join(p))
}

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let commit = git(dir, &["rev-parse", "--short=12", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=MOIRAI_BUILD_COMMIT={commit}");
    println!("cargo:rerun-if-changed=build.rs");

    // On a branch HEAD keeps its text across commits: the branch ref (loose or
    // packed) is what moves. In a worktree `.git` is a file, so ask git for paths.
    let mut watched = vec![git_path(dir, "HEAD"), git_path(dir, "packed-refs")];
    if let Some(branch) = git(dir, &["symbolic-ref", "-q", "HEAD"]) {
        watched.push(git_path(dir, &branch));
    }
    for path in watched.into_iter().flatten() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}
