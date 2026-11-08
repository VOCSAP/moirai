//! Launch-time measurements, written to `docs/measures.md`. Ignored by
//! default; run it against the release build with the test hooks:
//! `cargo test --release --features test-hooks --test measures -- --ignored --nocapture`.
//! The indicative target is stated in the document and never enforced.

#![cfg(feature = "test-hooks")]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

/// A hook payload of a `Write` call, with a few kilobytes of file content as
/// the real ones carry.
fn write_payload(rig: &Rig, event: &str, tool_use_id: &str, file: &Path) -> String {
    let mut p = serde_json::json!({
        "session_id": SESSION,
        "transcript_path": rig.root.join("transcript.jsonl").to_str(),
        "cwd": rig.work.to_str(),
        "permission_mode": "acceptEdits",
        "hook_event_name": event,
        "tool_name": "Write",
        "tool_use_id": tool_use_id,
        "tool_input": {"file_path": file.to_str(), "content": "line of text\n".repeat(300)},
    });
    if event == "PostToolUse" {
        p["tool_response"] = serde_json::json!({"type": "create", "filePath": file.to_str(), "structuredPatch": []});
    }
    p.to_string()
}

fn hook(rig: &Rig, event: &str, tool_use_id: &str) -> Duration {
    hook_on(rig, event, tool_use_id, &rig.work.join("notes.txt"))
}

/// One `moira hook` launch by `CreateProcess`, payload on stdin; the time
/// includes writing it.
fn hook_on(rig: &Rig, event: &str, tool_use_id: &str, file: &Path) -> Duration {
    launch_hook(rig, event, &write_payload(rig, event, tool_use_id, file))
}

/// A hook payload of a `Bash` call, as Claude Code sends it.
fn bash_payload_in(rig: &Rig, event: &str, tool_use_id: &str, command: &str, cwd: &Path) -> String {
    let mut p = serde_json::json!({
        "session_id": SESSION,
        "transcript_path": rig.root.join("transcript.jsonl").to_str(),
        "cwd": cwd.to_str(),
        "permission_mode": "acceptEdits",
        "hook_event_name": event,
        "tool_name": "Bash",
        "tool_use_id": tool_use_id,
        "tool_input": {"command": command, "description": "Run the command"},
    });
    if event == "PostToolUse" {
        p["tool_response"] = serde_json::json!({"stdout": "", "stderr": "", "interrupted": false, "isImage": false});
    }
    p.to_string()
}

/// The Pre and the Post of one `Bash` call, `effect` running between them;
/// the time is the two launches together.
fn bash_call(rig: &Rig, tool_use_id: &str, command: &str, effect: impl FnOnce()) -> Duration {
    bash_call_in(rig, tool_use_id, command, &rig.work, None, effect)
}

/// [`bash_call`] from another working folder, with another `TEMP` for the hook.
fn bash_call_in(rig: &Rig, id: &str, command: &str, cwd: &Path, temp: Option<&Path>, effect: impl FnOnce()) -> Duration {
    let pre = launch_hook_with(rig, "PreToolUse", &bash_payload_in(rig, "PreToolUse", id, command, cwd), temp);
    effect();
    pre + launch_hook_with(rig, "PostToolUse", &bash_payload_in(rig, "PostToolUse", id, command, cwd), temp)
}

fn launch_hook(rig: &Rig, event: &str, payload: &str) -> Duration {
    launch_hook_with(rig, event, payload, None)
}

fn launch_hook_with(rig: &Rig, event: &str, payload: &str, temp: Option<&Path>) -> Duration {
    let mut c = command(rig);
    if let Some(t) = temp {
        c.env("TEMP", t).env("TMP", t);
    }
    c.args(["hook", event]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let t = Instant::now();
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let took = t.elapsed();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    took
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

/// Gives `dir` a hard link to each file of `source`, laid out as `fill` lays them out.
fn link_filled(source: &Path, dir: &Path, files: usize) {
    for n in 0..files {
        let sub = format!("d{}", n / 100);
        if n % 100 == 0 {
            std::fs::create_dir_all(dir.join(&sub)).unwrap();
        }
        std::fs::hard_link(source.join(&sub).join(format!("f{n}.txt")), dir.join(&sub).join(format!("f{n}.txt"))).unwrap();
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

fn ms(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64() * 1000.0)
}

const TARGET_RM_MS: f64 = 60.0;
const TARGET_SESSIONS_MS: f64 = 25.0;
const IDLE: &str = "idle launch (`paths`)";
const LS: &str = "`ls`";
const HOOK_PRE: &str = "`hook PreToolUse`, Write payload";
const HOOK_POST: &str = "`hook PostToolUse`, Write payload";
const HOOK_POST_GRANT: &str = "`hook PostToolUse`, Write that created a folder (right granted)";
const HOOK_POST_RENEW: &str = "`hook PostToolUse`, Write of a new file in a folder with a valid right (right renewed)";
const PAIR_WRITE: &str = "`hook` Pre + Post, Write payload, nothing changed";
const PAIR_BASH_NONE: &str = "`hook` Pre + Post, Bash payload naming no candidate (`ls`)";
const PAIR_BASH_ONE: &str = "`hook` Pre + Post, Bash payload naming 1 candidate, not created";
const PAIR_BASH_TEN: &str = "`hook` Pre + Post, Bash payload naming 10 candidates, none created";
const PAIR_BASH_GRANT: &str = "`hook` Pre + Post, Bash `mkdir` that created a folder (right granted)";
const PAIR_BASH_CWD: &str =
    "`hook` Pre + Post, Bash payload naming nothing (`cargo build`), working folder of 100 entries read flat";
const PAIR_BASH_NAMED: &str =
    "`hook` Pre + Post, Bash payload naming 1 candidate (`mkdir out`), working folder of 100 entries read flat";
const PAIR_BASH_ZONE: &str =
    "`hook` Pre + Post, Bash `mktemp -d`, zone of 28 000 entries and working folder of 100 entries read flat";
const PRE_MOVE_MARK: &str = "`hook PreToolUse`, Bash `mv` into a folder with a valid right (mark written)";
const PRE_MOVE_FREE: &str = "`hook PreToolUse`, Bash `mv` into a folder under no right (nothing written)";
const TARGET_BASH_MS: f64 = 40.0;
const BUDGET_MS: f64 = 500.0;
const ZONE_ENTRIES: usize = 28_000;

/// What the Pre + Post rows say about the 40 ms target of a Bash call that names no
/// candidate, and about the 500 ms ceiling of a call that reads a large zone.
fn bash_paragraph(rows: &[Row]) -> String {
    let (none, cwd, write) = (row(rows, PAIR_BASH_NONE), row(rows, PAIR_BASH_CWD), row(rows, PAIR_WRITE));
    let (named, zone) = (row(rows, PAIR_BASH_NAMED), row(rows, PAIR_BASH_ZONE));
    let held = !over(none.p50, TARGET_BASH_MS) && !over(cwd.p50, TARGET_BASH_MS);
    let verdict = if held { "**La cible est tenue.**" } else { "**La cible n'est pas tenue.**" };
    let ceiling = if over(zone.p95, BUDGET_MS) { "dépasse" } else { "reste sous" };
    format!(
        "{verdict} Pour un appel Bash qui ne nomme aucun candidat, le Pre et le Post réunis coûtent {} ms (p50) et {} ms (p95) \
         quand il ne fait que lire (`ls` : aucun dossier lu) et {} ms (p50) et {} ms (p95) quand il peut écrire (`cargo build` : \
         dossier de travail de 100 entrées lu à plat), contre {TARGET_BASH_MS} ms visés au p50 ; avec un candidat nommé, {} ms (p50) \
         et {} ms (p95). Un Write dont rien ne change coûte {} ms (p50) et {} ms (p95) dans la même génération de mesures. \
         Avec une zone de 28 000 entrées nommée (`mktemp -d`), le coût réuni est de {} ms (p50) et {} ms (p95), qui {ceiling} le \
         plafond de {BUDGET_MS} ms par appel.",
        ms(none.p50),
        ms(none.p95),
        ms(cwd.p50),
        ms(cwd.p95),
        ms(named.p50),
        ms(named.p95),
        ms(write.p50),
        ms(write.p95),
        ms(zone.p50),
        ms(zone.p95)
    )
}
/// The `rm` rows of 10 files, with how the paragraph names each.
const RM_10: [(&str, &str); 3] = [
    ("`rm`, deletion mode, 10 files, beside the parent", "en mode suppression, à côté du parent"),
    ("`rm`, trash mode, 10 files", "en mode corbeille"),
    ("`rm`, deletion mode, 10 files, into the trash", "en mode suppression vers la corbeille"),
];

fn row<'a>(rows: &'a [Row], name: &str) -> &'a Row {
    rows.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("no measured row named {name}"))
}

fn over(d: Duration, limit_ms: f64) -> bool {
    d.as_secs_f64() * 1000.0 > limit_ms
}

/// What the measured rows say about the indicative target, computed from them.
fn target_paragraph(rows: &[Row]) -> String {
    let rm: Vec<(&Row, &str)> = RM_10.iter().map(|(name, label)| (row(rows, name), *label)).collect();
    let missed: Vec<&(&Row, &str)> = rm.iter().filter(|(r, _)| over(r.p95, TARGET_RM_MS)).collect();
    let figures = |list: Vec<&(&Row, &str)>| {
        let items: Vec<String> =
            list.iter().map(|(r, label)| format!("{} ms {label} (p50 {} ms)", ms(r.p95), ms(r.p50))).collect();
        match items.split_last() {
            Some((last, head)) if !head.is_empty() => format!("de {} et de {last}", head.join(", de ")),
            _ => format!("de {}", items[0]),
        }
    };
    let target = TARGET_RM_MS;
    let mut text = if missed.is_empty() {
        format!(
            "**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est {}, sous les {target} ms visés.",
            figures(rm.iter().collect())
        )
    } else {
        let p50_over = missed.iter().filter(|(r, _)| over(r.p50, TARGET_RM_MS)).count();
        let n = missed.len();
        let cases = match n {
            1 => "ce cas".to_string(),
            2 => "ces deux cas".to_string(),
            3 => "ces trois cas".to_string(),
            _ => format!("ces {n} cas"),
        };
        let p50 = if p50_over == n {
            format!("Même le p50 dépasse {target} ms dans {cases}.")
        } else if p50_over == 0 {
            format!("Le p50 reste sous {target} ms dans {cases}.")
        } else {
            format!("Le p50 dépasse {target} ms dans {p50_over} de {cases}.")
        };
        format!(
            "**La cible n'est pas tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est {}, contre {target} ms visés. {p50}",
            figures(missed)
        )
    };
    let (idle, ls) = (row(rows, IDLE).p95, row(rows, LS).p95);
    let verdict = if over(idle, TARGET_SESSIONS_MS) || over(ls, TARGET_SESSIONS_MS) { "ne restent pas sous" } else { "restent sous" };
    let sessions = TARGET_SESSIONS_MS;
    text.push_str(&format!(
        " Le lancement à vide (p95 {} ms) et `ls` (p95 {} ms) {verdict} la cible de {sessions} ms ; la cible de {sessions} ms \
         avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).",
        ms(idle),
        ms(ls)
    ));
    text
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
    common::accept_config(&rig.home);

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
    let sources: Vec<(usize, PathBuf)> = [1_000usize, 10_000]
        .into_iter()
        .map(|n| {
            let source = rig.root.join(format!("older-{n}"));
            std::fs::create_dir_all(&source).unwrap();
            fill(&source, n);
            (n, source)
        })
        .collect();
    // The files must predate the right of the folder they are linked into by more than its 2 s slack.
    std::thread::sleep(Duration::from_secs(3));
    for (n, source) in &sources {
        rows.push(sample(&format!("`rm`, deletion mode, {n} older files with a name outside, beside the parent"), || {
            let d = mktemp_in(&rig, &rig.plain);
            link_filled(source, &d, *n);
            run(&rig, &[os("rm"), d.as_os_str()]).0
        }));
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

    let (mut pre_n, mut post_n) = (0u32, 0u32);
    rows.push(sample(HOOK_PRE, || {
        pre_n += 1;
        hook(&rig, "PreToolUse", &format!("toolu_pre_{pre_n}"))
    }));
    rows.push(sample(HOOK_POST, || {
        post_n += 1;
        let id = format!("toolu_post_{post_n}");
        hook(&rig, "PreToolUse", &id);
        hook(&rig, "PostToolUse", &id)
    }));
    let mut grant_n = 0u32;
    rows.push(sample(HOOK_POST_GRANT, || {
        grant_n += 1;
        let id = format!("toolu_grant_{grant_n}");
        let file = rig.plain.join(format!("granted-{grant_n}")).join("sub").join("notes.txt");
        hook_on(&rig, "PreToolUse", &id, &file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "x").unwrap();
        hook_on(&rig, "PostToolUse", &id, &file)
    }));
    let granted = run(&rig, &[os("ls")]).1.lines().filter(|l| l.contains("\thook\t")).count();
    assert_eq!(granted, LAUNCHES, "every sampled Post granted its folder");

    let renewed = PathBuf::from(mktemp_in(&rig, &rig.plain).to_str().unwrap().replace('/', "\\"));
    let db = rusqlite::Connection::open(rig.home.join("moira.db")).unwrap();
    db.execute("UPDATE rights SET last_seen_at = 0 WHERE path = ?1", [renewed.to_str().unwrap()]).unwrap();
    let mut renew_n = 0u32;
    rows.push(sample(HOOK_POST_RENEW, || {
        renew_n += 1;
        let id = format!("toolu_renew_{renew_n}");
        let file = renewed.join(format!("renewed-{renew_n}.txt"));
        hook_on(&rig, "PreToolUse", &id, &file);
        std::fs::write(&file, "x").unwrap();
        hook_on(&rig, "PostToolUse", &id, &file)
    }));
    let seen: i64 = db
        .query_row("SELECT last_seen_at FROM rights WHERE path = ?1", [renewed.to_str().unwrap()], |r| r.get(0))
        .unwrap();
    assert!(seen > 0, "the sampled Posts renewed the right of their folder");
    drop(db);

    let mut pair_n = 0u32;
    let mut next_id = |tag: &str| {
        pair_n += 1;
        format!("toolu_{tag}_{pair_n}")
    };
    rows.push(sample(PAIR_WRITE, || {
        let id = next_id("pw");
        hook(&rig, "PreToolUse", &id) + hook(&rig, "PostToolUse", &id)
    }));
    rows.push(sample(PAIR_BASH_NONE, || bash_call(&rig, &next_id("pn"), "ls", || {})));
    rows.push(sample(PAIR_BASH_ONE, || bash_call(&rig, &next_id("p1"), "mkdir out", || {})));
    let ten = "mkdir c0 c1 c2 c3 c4 c5 c6 c7 c8 c9";
    rows.push(sample(PAIR_BASH_TEN, || bash_call(&rig, &next_id("p10"), ten, || {})));
    let hooked = |rig: &Rig| run(rig, &[os("ls")]).1.lines().filter(|l| l.contains("\thook\t")).count();
    let before = hooked(&rig);
    let mut made = 0u32;
    rows.push(sample(PAIR_BASH_GRANT, || {
        made += 1;
        let dir = rig.plain.join(format!("bash-made-{made}"));
        bash_call(&rig, &next_id("pg"), &format!("mkdir '{}'", dir.to_str().unwrap().replace('\\', "/")), || {
            std::fs::create_dir(&dir).unwrap();
        })
    }));
    assert_eq!(hooked(&rig) - before, LAUNCHES, "every sampled Bash Post granted its folder");

    let cwd100 = rig.root.join("cwd100");
    std::fs::create_dir_all(&cwd100).unwrap();
    for n in 0..100 {
        std::fs::write(cwd100.join(format!("entry{n:03}.txt")), "x").unwrap();
    }
    let zone = rig.root.join("zone28k");
    std::fs::create_dir_all(&zone).unwrap();
    for n in 0..ZONE_ENTRIES {
        std::fs::write(zone.join(format!("f{n:06}.tmp")), "").unwrap();
    }
    rows.push(sample(PAIR_BASH_CWD, || bash_call_in(&rig, &next_id("pc"), "cargo build", &cwd100, None, || {})));
    rows.push(sample(PAIR_BASH_NAMED, || bash_call_in(&rig, &next_id("pq"), "mkdir out", &cwd100, None, || {})));
    rows.push(sample(PAIR_BASH_ZONE, || bash_call_in(&rig, &next_id("pz"), "mktemp -d", &cwd100, Some(&zone), || {})));

    let holder = PathBuf::from(mktemp_in(&rig, &rig.plain).to_str().unwrap().replace('/', "\\"));
    let source = rig.plain.join("mv-source.txt");
    std::fs::write(&source, "x").unwrap();
    let free = rig.root.join("mv-free");
    std::fs::create_dir_all(&free).unwrap();
    let slashed = |p: &Path| p.to_str().unwrap().replace('\\', "/");
    let into = |dest: &Path| format!("mv {} {}", slashed(&source), slashed(dest));
    let pre_only = |rig: &Rig, id: &str, command: &str| {
        launch_hook(rig, "PreToolUse", &bash_payload_in(rig, "PreToolUse", id, command, &rig.work))
    };
    rows.push(sample(PRE_MOVE_MARK, || pre_only(&rig, &next_id("pm"), &into(&holder))));
    let db = rusqlite::Connection::open(rig.home.join("moira.db")).unwrap();
    let marks: i64 = db.query_row("SELECT count(*) FROM revocations", [], |r| r.get(0)).unwrap();
    assert!(marks >= 1, "the sampled Pre wrote its mark");
    drop(db);
    rows.push(sample(PRE_MOVE_FREE, || pre_only(&rig, &next_id("pf"), &into(&free))));

    let mut doc = String::from(
        "# Mesures de lancement\n\n\
         Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. \
         Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par \
         `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. \
         Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms \
         que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la \
         charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la \
         fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` \
         qui constate la création d'un dossier et inscrit le droit dans `moira.db` ; la ligne « right renewed » \
         mesure un `PostToolUse` qui constate un nouveau fichier dans un dossier déjà couvert par un droit valide \
         et en prolonge l'échéance dans `moira.db`. Les lignes « Pre + Post » additionnent deux lancements : un `Write` \
         dont rien ne change, puis un appel `Bash` (charge utile de moins de 1 Ko, `cwd` dans une zone en mode \
         `created`) qui ne nomme aucun candidat (`ls`), en nomme un (`mkdir out`) ou dix, sans que le harnais crée \
         quoi que ce soit entre le Pre et le Post, et un `mkdir` dont le dossier est créé entre les deux, ce qui \
         inscrit un droit. Trois lignes ajoutent la lecture à plat : un appel Bash qui peut écrire (`cargo build`) \
         depuis un dossier de travail de 100 entrées, un `mkdir out` depuis le même dossier, et un `mktemp -d` dont \
         le dossier temporaire (`TEMP` du hook) compte 28 000 entrées, en plus du dossier de 100 entrées ; rien n'est \
         créé entre le Pre et le Post. Un appel qui ne fait que lire (`ls`) ne lit aucun dossier. Deux lignes mesurent un \
         seul `PreToolUse` Bash qui annonce un déplacement (`mv`) vers un dossier, le fichier source étant ailleurs, \
         sans rien exécuter : l'une vers le dossier d'un droit valide, d'où une marque `revoked` écrite dans \
         `moira.db` à chaque lancement, l'autre vers un dossier que nul droit ne couvre, où `moira.db` est lue \
         sans être écrite.\n\n\
         Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution \
         du scope, moins de 25 ms avec la table `sessions`.\n\n",
    );
    doc.push_str(&target_paragraph(&rows));
    doc.push_str("\n\n");
    doc.push_str(&bash_paragraph(&rows));
    doc.push_str("\n\n| Cas | p50 (ms) | p95 (ms) |\n|---|---|---|\n");
    for r in &rows {
        doc.push_str(&format!("| {} | {} | {} |\n", r.name, ms(r.p50), ms(r.p95)));
    }
    std::fs::write(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs").join("measures.md"), doc).unwrap();
}

#[cfg(test)]
mod paragraph {
    use super::*;

    fn table(values: &[(&str, f64, f64)]) -> Vec<Row> {
        values
            .iter()
            .map(|(name, p50, p95)| Row {
                name: name.to_string(),
                p50: Duration::from_micros((p50 * 1000.0).round() as u64),
                p95: Duration::from_micros((p95 * 1000.0).round() as u64),
            })
            .collect()
    }

    #[test]
    fn rows_above_the_target_are_listed_with_their_figures() {
        let rows = table(&[
            (IDLE, 17.8, 18.9),
            (LS, 19.9, 23.7),
            (RM_10[0].0, 82.3, 127.6),
            (RM_10[1].0, 160.1, 281.3),
            (RM_10[2].0, 161.1, 283.5),
        ]);
        assert_eq!(
            target_paragraph(&rows),
            "**La cible n'est pas tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 127.6 ms en mode suppression, \
             à côté du parent (p50 82.3 ms), de 281.3 ms en mode corbeille (p50 160.1 ms) et de 283.5 ms en mode \
             suppression vers la corbeille (p50 161.1 ms), contre 60 ms visés. Même le p50 dépasse 60 ms dans ces trois \
             cas. Le lancement à vide (p95 18.9 ms) et `ls` (p95 23.7 ms) restent sous la cible de 25 ms ; la cible de \
             25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md)."
        );
    }

    #[test]
    fn only_the_rows_above_the_target_are_listed() {
        let rows = table(&[
            (IDLE, 10.0, 12.0),
            (LS, 11.0, 13.0),
            (RM_10[0].0, 30.0, 40.0),
            (RM_10[1].0, 50.0, 90.5),
            (RM_10[2].0, 20.0, 30.0),
        ]);
        let text = target_paragraph(&rows);
        assert!(
            text.starts_with(
                "**La cible n'est pas tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 90.5 ms en mode corbeille \
                 (p50 50.0 ms), contre 60 ms visés. Le p50 reste sous 60 ms dans ce cas."
            ),
            "{text}"
        );
        assert!(!text.contains("suppression"), "{text}");
    }

    #[test]
    fn a_table_that_meets_the_target_says_so() {
        let rows = table(&[
            (IDLE, 10.0, 12.0),
            (LS, 11.0, 26.0),
            (RM_10[0].0, 30.0, 40.0),
            (RM_10[1].0, 35.0, 59.9),
            (RM_10[2].0, 20.0, 30.0),
        ]);
        let text = target_paragraph(&rows);
        assert!(
            text.starts_with(
                "**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 40.0 ms en mode suppression, \
                 à côté du parent (p50 30.0 ms), de 59.9 ms en mode corbeille (p50 35.0 ms) et de 30.0 ms en mode \
                 suppression vers la corbeille (p50 20.0 ms), sous les 60 ms visés."
            ),
            "{text}"
        );
        assert!(text.contains("ne restent pas sous la cible de 25 ms"), "{text}");
    }
}
