//! Launch-time measurements, written to `docs/measures.md`. Ignored by
//! default; run it against the release build with the test hooks:
//! `cargo test --release --features test-hooks --test measures -- --ignored --nocapture`.
//! The indicative target is stated in the document and never enforced.

#![cfg(feature = "test-hooks")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const LAUNCHES: usize = 20;
const SESSION: &str = "11111111-1111-4111-8111-111111111111";

struct Rig {
    _dir: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    trash: PathBuf,
    work: PathBuf,
    plain: PathBuf,
}

fn command(rig: &Rig) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
    c.env_clear();
    for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.env("MOIRA_TEST", "1")
        .env("MOIRA_HOME", &rig.home)
        .env("MOIRA_TRASH_ROOT", &rig.trash)
        .env("CLAUDE_CODE_SESSION_ID", SESSION)
        .current_dir(&rig.root);
    c
}

fn run(rig: &Rig, args: &[&std::ffi::OsStr]) -> (Duration, String) {
    let mut c = command(rig);
    c.args(args);
    let t = Instant::now();
    let out = c.output().unwrap();
    let took = t.elapsed();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    (took, String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

fn mktemp_in(rig: &Rig, dir: &Path) -> PathBuf {
    PathBuf::from(run(rig, &[os("mktemp"), os("--in"), dir.as_os_str()]).1)
}

fn fill(dir: &Path, files: usize) {
    for n in 0..files {
        let sub = dir.join(format!("d{}", n / 100));
        if n % 100 == 0 {
            std::fs::create_dir_all(&sub).unwrap();
        }
        std::fs::write(sub.join(format!("f{n}.txt")), "x").unwrap();
    }
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    sorted[((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1]
}

struct Row {
    name: String,
    p50: Duration,
    p95: Duration,
}

fn sample(name: &str, mut one: impl FnMut() -> Duration) -> Row {
    let mut all: Vec<Duration> = (0..LAUNCHES).map(|_| one()).collect();
    all.sort();
    let row = Row {
        name: name.to_string(),
        p50: percentile(&all, 0.50),
        p95: percentile(&all, 0.95),
    };
    println!("{}: p50 {:?} p95 {:?}", row.name, row.p50, row.p95);
    row
}

#[test]
#[ignore = "takes minutes and writes docs/measures.md"]
fn launch_times() {
    let dir = tempfile::Builder::new().prefix("moira-measure-").tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
    let rig = Rig {
        home: root.join("home"),
        trash: root.join("trash-root"),
        work: root.join("work"),
        plain: root.join("plain"),
        root,
        _dir: dir,
    };
    std::fs::create_dir_all(&rig.work).unwrap();
    std::fs::create_dir_all(&rig.plain).unwrap();
    run(&rig, &[os("mktemp"), os("--in"), rig.work.as_os_str()]);
    std::fs::write(
        rig.home.join("config.toml"),
        format!(
            "schema = 1\n[[location]]\npath = '{}'\nmode = \"created\"\ntrash = \"72h\"\n\
             [[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\
             [default]\nmode = \"created\"\ntrash = \"72h\"\n",
            rig.work.display(),
            rig.plain.display()
        ),
    )
    .unwrap();

    let mut rows = vec![
        sample("idle launch (`paths`)", || run(&rig, &[os("paths")]).0),
        sample("`ls`", || run(&rig, &[os("ls")]).0),
        sample("`mktemp`", || run(&rig, &[os("mktemp"), os("--in"), rig.work.as_os_str()]).0),
    ];
    let sizes = [10usize, 1_000, 10_000];
    let removal = |rig: &Rig, in_dir: &Path, files: usize| {
        let d = mktemp_in(rig, in_dir);
        fill(&d, files);
        run(rig, &[os("rm"), d.as_os_str()]).0
    };
    for n in sizes {
        rows.push(sample(&format!("`rm`, deletion mode, {n} files, beside the parent"), || removal(&rig, &rig.plain, n)));
    }
    for n in sizes {
        rows.push(sample(&format!("`rm`, trash mode, {n} files"), || removal(&rig, &rig.work, n)));
    }
    for n in sizes {
        rows.push(sample(&format!("`rm`, deletion mode, {n} files, into the trash"), || removal(&rig, &rig.plain, n)));
    }
    rows.push(sample("`purge` of one entry of 1 000 files", || {
        let d = mktemp_in(&rig, &rig.work);
        fill(&d, 1_000);
        run(&rig, &[os("rm"), d.as_os_str()]);
        let db = rusqlite::Connection::open(rig.home.join("moira.db")).unwrap();
        db.execute("UPDATE trash SET purge_after = 1 WHERE id = (SELECT id FROM trash ORDER BY created_at DESC, id LIMIT 1)", [])
            .unwrap();
        drop(db);
        run(&rig, &[os("purge")]).0
    }));

    let ms = |d: Duration| format!("{:.1}", d.as_secs_f64() * 1000.0);
    let mut doc = String::from(
        "# Mesures de lancement\n\n\
         Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. \
         Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par \
         `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré.\n\n\
         Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution \
         du scope, moins de 25 ms avec la table `sessions`.\n\n\
         | Cas | p50 (ms) | p95 (ms) |\n|---|---|---|\n",
    );
    for r in &rows {
        doc.push_str(&format!("| {} | {} | {} |\n", r.name, ms(r.p50), ms(r.p95)));
    }
    std::fs::write(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs").join("measures.md"), doc).unwrap();
}
