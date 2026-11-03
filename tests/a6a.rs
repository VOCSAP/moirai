//! The document model of the configuration page: parser, canonical emitter,
//! validation, atomic save and the shared check text. No network.

mod common;

use std::path::Path;

use common::*;
use moira::atomic::WriteFailure;
use moira::config::{
    self, Applies, DocDefault, DocLocation, Document, Mode, SaveRefusal, Saved,
};
use moira::error::Code;

fn loc(path: &str, mode: Mode, applies: Option<Applies>, trash: Option<&str>) -> DocLocation {
    DocLocation {
        path: path.to_string(),
        mode,
        applies,
        trash: trash.map(str::to_string),
    }
}

fn doc(locations: Vec<DocLocation>) -> Document {
    Document {
        locations,
        default: DocDefault {
            mode: Mode::Created,
            trash: "72h".into(),
        },
        rights: None,
    }
}

#[test]
fn the_built_in_table_and_awkward_paths_survive_a_round_trip() {
    let awkward = doc(vec![
        loc(r#"C:\with "quotes" and \backslashes\"#, Mode::Touched, None, Some("none")),
        loc("C:/hash # not a comment", Mode::Protected, Some(Applies::Tree), None),
        loc("C:/caf\u{e9}/\u{4e2d}\u{6587}/\u{1f600}", Mode::Created, None, Some("3d")),
        loc("%TEMP%/a%b%USERPROFILE%", Mode::Touched, None, Some("12h")),
        loc("tab\there\nnewline\u{1}\u{7f}\u{8}\u{c}\r", Mode::Touched, None, Some("none")),
        loc("", Mode::Protected, Some(Applies::SelfOnly), None),
    ]);
    for d in [config::builtin_document(), awkward, doc(vec![])] {
        let text = config::emit(&d);
        let back = config::parse_document(&text).unwrap();
        assert_eq!(back, d, "{text}");
        assert_eq!(config::emit(&back), text);
        assert!(text.starts_with("# Written by `moira config ui`"));
        assert!(!text.contains('\r') && !text.starts_with('\u{feff}'));
    }
}

#[test]
fn the_emitted_built_in_table_is_accepted_by_build() {
    let w = World::new();
    let text = config::emit(&config::builtin_document());
    config::validate(&text, &w.fake).unwrap();
}

#[test]
fn the_canonical_form_orders_keys_and_omits_absent_ones() {
    let d = doc(vec![
        loc("a", Mode::Protected, Some(Applies::SelfOnly), None),
        loc("b", Mode::Created, None, Some("1d")),
    ]);
    assert_eq!(
        config::emit(&d),
        "# Written by `moira config ui`; comments in this file are not kept.\nschema = 1\n\n\
         [[location]]\npath = \"a\"\nmode = \"protected\"\napplies = \"self\"\n\n\
         [[location]]\npath = \"b\"\nmode = \"created\"\ntrash = \"1d\"\n\n\
         [default]\nmode = \"created\"\ntrash = \"72h\"\n"
    );
}

#[test]
fn the_parser_checks_shape_only() {
    // Values build would refuse still parse: the page shows them and build judges.
    let d = config::parse_document(
        "schema = 1\n[[location]]\npath = \"x\"\nmode = \"protected\"\ntrash = \"weird\"\n[default]\nmode = \"protected\"\ntrash = \"x\"\n",
    )
    .unwrap();
    assert_eq!(d.locations[0].trash.as_deref(), Some("weird"));
    for bad in [
        "not toml [",
        "schema = 2\n[default]\nmode = \"created\"\ntrash = \"1h\"\n",
        "schema = 1\n",
        "schema = 1\nextra = 1\n[default]\nmode = \"created\"\ntrash = \"1h\"\n",
        "schema = 1\n[[location]]\npath = \"x\"\nmode = \"odd\"\n[default]\nmode = \"created\"\ntrash = \"1h\"\n",
    ] {
        assert_eq!(config::parse_document(bad).unwrap_err().code(), Code::Config, "{bad}");
    }
}

fn save_world() -> (World, Document, String) {
    let w = World::new();
    let temp = w.root().join("temp");
    let keep = w.dir("keep");
    let d = doc(vec![
        loc(temp.to_str().unwrap(), Mode::Touched, None, Some("none")),
        loc(keep.to_str().unwrap(), Mode::Protected, Some(Applies::SelfOnly), None),
    ]);
    let text = config::emit(&d);
    std::fs::write(w.config_file(), &text).unwrap();
    config::accept_locations(&w.fake, &w.dirs, &mut w.registry(), w.now).unwrap();
    let fp = config::content_fingerprint(text.as_bytes());
    (w, d, fp)
}

fn save(w: &World, d: &Document, base: &str) -> Result<(Saved, String), SaveRefusal> {
    config::save_document(&w.fake, &w.dirs, &w.registry(), d, base)
}

#[test]
fn a_document_that_build_refuses_is_not_written() {
    let (w, good, fp) = save_world();
    let before = std::fs::read(w.config_file()).unwrap();
    let mut cases: Vec<(&str, Document)> = Vec::new();
    let mut with = |label, f: &dyn Fn(&mut Document)| {
        let mut d = good.clone();
        f(&mut d);
        cases.push((label, d));
    };
    with("protected with trash", &|d| d.locations[1].trash = Some("1d".into()));
    with("touched without trash", &|d| d.locations[0].trash = None);
    with("created without trash", &|d| {
        d.locations[0].mode = Mode::Created;
        d.locations[0].trash = None;
    });
    with("applies on touched", &|d| d.locations[0].applies = Some(Applies::Tree));
    with("default protected", &|d| d.default.mode = Mode::Protected);
    with("trash over 365 days", &|d| d.locations[0].trash = Some("366d".into()));
    with("two names for one object", &|d| {
        d.locations.push(loc("%TEMP%", Mode::Touched, None, Some("none")));
    });
    with("protected without applies", &|d| d.locations[1].applies = None);
    with("garbage trash", &|d| d.default.trash = "soon".into());
    for (label, d) in cases {
        let expected = config::validate(&config::emit(&d), &w.fake).unwrap_err();
        match save(&w, &d, &fp) {
            Err(SaveRefusal::Invalid(e)) => {
                assert_eq!(e.code(), Code::Config, "{label}");
                assert_eq!(e.to_string(), expected.to_string(), "{label}");
            }
            other => panic!("{label}: {other:?}"),
        }
        assert_eq!(std::fs::read(w.config_file()).unwrap(), before, "{label}");
    }
    assert_eq!(listing(&w.dirs.config_dir).unwrap(), vec!["config.toml".to_string(), "state".to_string()]);
}

#[test]
fn a_save_writes_exactly_the_emitted_text_and_the_same_save_again_changes_nothing() {
    let (w, mut d, fp) = save_world();
    d.default.trash = "5h".into();
    let (outcome, new_fp) = save(&w, &d, &fp).unwrap();
    assert_eq!(outcome, Saved::Written);
    assert_eq!(std::fs::read_to_string(w.config_file()).unwrap(), config::emit(&d));
    assert_eq!(new_fp, config::content_fingerprint(config::emit(&d).as_bytes()));

    let before = std::fs::metadata(w.config_file()).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    let (again, same_fp) = save(&w, &d, &new_fp).unwrap();
    assert_eq!(again, Saved::Unchanged);
    assert_eq!(same_fp, new_fp);
    assert_eq!(std::fs::metadata(w.config_file()).unwrap().modified().unwrap(), before);
}

#[test]
fn a_save_from_a_stale_fingerprint_is_a_conflict_and_keeps_the_other_writers_bytes() {
    let (w, mut d, fp) = save_world();
    std::fs::write(w.config_file(), "# someone else\n").unwrap();
    d.default.trash = "5h".into();
    assert!(matches!(save(&w, &d, &fp), Err(SaveRefusal::Conflict(_))));
    assert_eq!(std::fs::read_to_string(w.config_file()).unwrap(), "# someone else\n");
}

#[test]
fn a_file_on_disk_that_does_not_parse_is_never_replaced() {
    let (w, d, _) = save_world();
    let junk = "schema = [\n";
    std::fs::write(w.config_file(), junk).unwrap();
    let fp = config::content_fingerprint(junk.as_bytes());
    assert!(matches!(save(&w, &d, &fp), Err(SaveRefusal::Invalid(e)) if e.code() == Code::Config));
    assert_eq!(std::fs::read_to_string(w.config_file()).unwrap(), junk);
}

#[test]
fn a_disappeared_file_is_not_replaced_by_a_save_and_a_first_save_creates_it() {
    let (w, d, fp) = save_world();
    // A configuration was accepted: the loader recorded it.
    {
        let mut reg = w.registry();
        config::load_with(&w.fake, &w.dirs, &mut reg, w.now).unwrap();
    }
    std::fs::remove_file(w.config_file()).unwrap();
    let e = match save(&w, &d, "") {
        Err(SaveRefusal::Invalid(e)) => e,
        other => panic!("{other:?}"),
    };
    assert!(e.message().contains("has disappeared"), "{e}");
    assert!(!w.config_file().exists());
    let _ = fp;

    let fresh = World::new();
    assert!(!fresh.config_file().exists());
    let d2 = config::builtin_document();
    let (outcome, _) = config::save_document(&fresh.fake, &fresh.dirs, &fresh.registry(), &d2, "").unwrap();
    assert_eq!(outcome, Saved::Written);
    let mut reg = fresh.registry();
    config::load_with(&fresh.fake, &fresh.dirs, &mut reg, fresh.now).unwrap();
}

#[test]
fn a_link_in_place_of_the_file_or_the_folder_is_refused_and_not_followed() {
    use std::os::windows::process::CommandExt;
    let junction = |w: &World, link: &Path, target: &Path| {
        assert!(link.starts_with(w.root()) && target.starts_with(w.root()), "a test link stays inside the test folder");
        let out = std::process::Command::new("cmd")
            .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
    };

    // A junction in place of config.toml (a file link needs a privilege).
    let (w, d, _) = save_world();
    let real = w.dir("real-file-target");
    std::fs::write(real.join("keep.txt"), "target").unwrap();
    std::fs::remove_file(w.config_file()).unwrap();
    junction(&w, &w.config_file(), &real);
    let r = save(&w, &d, "");
    assert!(matches!(&r, Err(SaveRefusal::Invalid(e)) if e.code() == Code::Reparse), "{r:?}");
    assert_eq!(std::fs::read_to_string(real.join("keep.txt")).unwrap(), "target");
    assert_eq!(listing(&real).unwrap(), vec!["keep.txt".to_string()]);

    // A junction in place of the configuration folder.
    let (w, d, fp) = save_world();
    let moved = w.root().join("cfg-moved");
    std::fs::rename(&w.dirs.config_dir, &moved).unwrap();
    junction(&w, &w.dirs.config_dir, &moved);
    let before = std::fs::read(moved.join("config.toml")).unwrap();
    let r = save(&w, &d, &fp);
    assert!(matches!(&r, Err(SaveRefusal::Invalid(e)) if e.code() == Code::Reparse), "{r:?}");
    assert_eq!(std::fs::read(moved.join("config.toml")).unwrap(), before);
    assert_eq!(listing(&moved).unwrap().len(), 2);
}

#[test]
fn a_vanished_configuration_folder_is_refused_and_not_recreated() {
    let (w, d, fp) = save_world();
    std::fs::remove_dir_all(&w.dirs.config_dir).unwrap();
    assert!(matches!(save(&w, &d, &fp), Err(SaveRefusal::Invalid(_))));
    assert!(!w.dirs.config_dir.exists());
}

fn put_fails(_: &Path, _: &str) -> std::io::Result<()> {
    Err(std::io::Error::other("disk full"))
}

#[test]
fn a_failing_write_or_rename_leaves_the_previous_file_and_no_temporary_file() {
    let (w, mut d, fp) = save_world();
    let before = std::fs::read(w.config_file()).unwrap();
    d.default.trash = "9h".into();

    let reg = w.registry();
    let broken_put = |dir: &Path, name: &str, text: &str| {
        moira::atomic::write_with(dir, name, text, &put_fails, &|a, b| std::fs::rename(a, b))
    };
    let r = config::save_document_with(&w.fake, &w.dirs, &reg, &d, &fp, &broken_put);
    assert!(matches!(&r, Err(SaveRefusal::Unavailable(e)) if e.code() == Code::Io), "{r:?}");
    assert_eq!(std::fs::read(w.config_file()).unwrap(), before);
    assert_eq!(listing(&w.dirs.config_dir).unwrap().len(), 2);

    let denied = |dir: &Path, name: &str, text: &str| -> Result<(), WriteFailure> {
        moira::atomic::write_with(dir, name, text, &|p, t| std::fs::write(p, t), &|_, _| {
            Err(std::io::Error::from_raw_os_error(5))
        })
    };
    let r = config::save_document_with(&w.fake, &w.dirs, &reg, &d, &fp, &denied);
    assert!(matches!(&r, Err(SaveRefusal::Unavailable(e)) if e.code() == Code::Io), "{r:?}");
    assert_eq!(std::fs::read(w.config_file()).unwrap(), before);
    assert_eq!(listing(&w.dirs.config_dir).unwrap().len(), 2);

    let calls = std::cell::Cell::new(0u32);
    let flaky = |dir: &Path, name: &str, text: &str| {
        moira::atomic::write_with(dir, name, text, &|p, t| std::fs::write(p, t), &|a, b| {
            calls.set(calls.get() + 1);
            if calls.get() < 3 {
                Err(std::io::Error::from_raw_os_error(5))
            } else {
                std::fs::rename(a, b)
            }
        })
    };
    let (outcome, _) = config::save_document_with(&w.fake, &w.dirs, &reg, &d, &fp, &flaky).unwrap();
    assert_eq!(outcome, Saved::Written);
    assert_eq!(calls.get(), 3);
}

#[test]
fn the_check_text_is_the_stdout_of_config_check() {
    let (w, _, _) = save_world();
    let reg = w.registry();
    let report = config::check(&w.fake, &w.dirs, &reg).unwrap();
    let stdout = w.run(&["config", "check"]).unwrap();
    assert_eq!(config::check_text(&report), stdout);
    assert!(stdout.starts_with("source: file\n"));
}

#[test]
fn trash_policies_print_back_in_the_configuration_form() {
    use config::{trash_name, TrashPolicy};
    assert_eq!(trash_name(Some(TrashPolicy::Keep(72 * 3_600))), "3d");
    assert_eq!(trash_name(Some(TrashPolicy::Keep(5 * 3_600))), "5h");
    assert_eq!(trash_name(Some(TrashPolicy::None)), "none");
    assert_eq!(trash_name(None), "-");
}
