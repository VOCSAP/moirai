use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use moira::error::Code;
use moira::identity::{self, Kind};
use moira::path::{self, WinPath};
use moira::walk::{self, Limits};
use moira::{ancestry, input_chain};
use windows_sys::Win32::Storage::FileSystem::{GetShortPathNameW, GetVolumeInformationW};

const TAG_MOUNT_POINT: u32 = 0xA000_0003;
const TAG_SYMLINK: u32 = 0xA000_000C;
const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

/// A fresh directory under %TEMP%, addressed by its final path so that the
/// input chain never sees a short name or a redirected prefix in the base.
struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn sandbox() -> Sandbox {
    let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
    let root = PathBuf::from(open(dir.path()).final_path.as_str());
    Sandbox { _dir: dir, root }
}

fn norm(p: &Path) -> WinPath {
    path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()
}

fn open(p: &Path) -> identity::Resolved {
    identity::open(&norm(p)).unwrap()
}

fn junction(link: &Path, target: &Path) {
    let out = Command::new("cmd")
        .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

/// False, with a note on stderr, when the account lacks the symlink privilege.
fn symlink(link: &Path, target: &Path) -> bool {
    match std::os::windows::fs::symlink_dir(target, link) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => {
            eprintln!("skipped: the symbolic link privilege is not held (error 1314)");
            false
        }
        Err(e) => panic!("symlink_dir failed: {e}"),
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[test]
fn every_input_form_and_letter_case_yields_the_same_identity() {
    let sb = sandbox();
    let dir = sb.root.join("MixedCase");
    std::fs::create_dir(&dir).unwrap();
    let reference = open(&dir).identity;

    let s = dir.to_str().unwrap().to_string();
    let letter = s.chars().next().unwrap();
    let rest = &s[3..];
    let lower_letter = letter.to_ascii_lowercase();
    let slashed = rest.replace('\\', "/");
    let forms = [
        s.clone(),
        s.replace('\\', "/"),
        format!("/{lower_letter}/{slashed}"),
        format!("/mnt/{lower_letter}/{slashed}"),
        format!(r"\\?\{s}"),
        format!("{lower_letter}:\\{}", rest.replace("MixedCase", "mixedcase")),
        format!("{lower_letter}:\\{}", rest.replace("MixedCase", "MIXEDCASE")),
    ];
    for form in forms {
        let p = path::normalize(&form, Path::new(r"C:\")).unwrap_or_else(|e| panic!("{form}: {e}"));
        let got = identity::open(&p).unwrap_or_else(|e| panic!("{form}: {e}"));
        assert_eq!(got.identity, reference, "{form}");
    }

    let relative = path::normalize("MixedCase", &sb.root).unwrap();
    assert_eq!(identity::open(&relative).unwrap().identity, reference);
}

#[test]
fn identity_survives_a_byte_round_trip_on_a_real_object() {
    let sb = sandbox();
    let r = open(&sb.root);
    let back = identity::Identity::from_bytes(r.identity.to_bytes());
    assert_eq!(back, r.identity);
    assert_eq!(r.kind, Kind::Directory);
    assert_eq!(r.reparse_tag, None);
}

#[test]
fn volume_serial_matches_the_one_an_independent_api_reports() {
    let sb = sandbox();
    let r = open(&sb.root);
    let root = wide(&format!("{}:\\", r.final_path.drive_letter()));
    let mut serial32 = 0u32;
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    assert_ne!(ok, 0);
    assert_eq!(r.identity.volume_serial() as u32, serial32);
    assert_ne!(r.identity.volume_serial(), 0);
}

#[test]
fn trailing_separator_requires_a_directory() {
    let sb = sandbox();
    let file = sb.root.join("f.txt");
    std::fs::write(&file, b"x").unwrap();
    let dir = sb.root.join("d");
    std::fs::create_dir(&dir).unwrap();

    for sep in ["/", "\\"] {
        let p = path::normalize(&format!("{}{sep}", file.display()), Path::new(r"C:\")).unwrap();
        let err = identity::open(&p).unwrap_err();
        assert_eq!(err.code(), Code::Path, "{err}");

        let p = path::normalize(&format!("{}{sep}", dir.display()), Path::new(r"C:\")).unwrap();
        assert_eq!(identity::open(&p).unwrap().kind, Kind::Directory);
    }
    assert_eq!(identity::open(&norm(&file)).unwrap().kind, Kind::File);
}

#[test]
fn junction_in_the_middle_of_the_input_is_refused_as_reparse() {
    let sb = sandbox();
    let real = sb.root.join("real");
    std::fs::create_dir_all(real.join("x")).unwrap();
    let link = sb.root.join("j");
    junction(&link, &real);

    let err = input_chain::check(&norm(&link.join("x"))).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
    let err = input_chain::check(&norm(&link)).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
}

#[test]
fn directory_symlink_in_the_middle_of_the_input_is_refused_as_reparse() {
    let sb = sandbox();
    let real = sb.root.join("real");
    std::fs::create_dir_all(real.join("x")).unwrap();
    let link = sb.root.join("s");
    if !symlink(&link, &real) {
        return;
    }

    let err = input_chain::check(&norm(&link.join("x"))).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
}

#[test]
fn symlink_to_a_sibling_dir_is_refused_and_the_target_is_untouched() {
    let sb = sandbox();
    let outside = sb.root.join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("f.txt"), b"keep").unwrap();
    let area = sb.root.join("area");
    std::fs::create_dir(&area).unwrap();
    if !symlink(&area.join("s"), &outside) {
        return;
    }

    let err = input_chain::check(&norm(&area.join("s").join("f.txt"))).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
    assert_eq!(std::fs::read(outside.join("f.txt")).unwrap(), b"keep");
}

#[test]
fn plain_path_passes_the_input_chain() {
    let sb = sandbox();
    let d = sb.root.join("a").join("b");
    std::fs::create_dir_all(&d).unwrap();
    input_chain::check(&norm(&d)).unwrap();
}

#[test]
fn ascii_case_difference_passes_the_input_chain() {
    let sb = sandbox();
    std::fs::create_dir(sb.root.join("CaseDir")).unwrap();
    input_chain::check(&norm(&sb.root.join("caseDIR"))).unwrap();
}

#[test]
fn short_8dot3_name_is_refused_as_a_redirection() {
    let sb = sandbox();
    let long = sb.root.join("LongDirectoryName");
    std::fs::create_dir(&long).unwrap();

    let w = wide(long.to_str().unwrap());
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let short = String::from_utf16_lossy(&buf[..n]);
    if n == 0 || short.eq_ignore_ascii_case(long.to_str().unwrap()) {
        eprintln!("skipped: the volume generates no 8.3 names");
        return;
    }

    let err = input_chain::check(&norm(Path::new(&short))).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
    assert!(err.message().contains("redirection"), "{err}");
}

struct SubstGuard(char);

impl Drop for SubstGuard {
    fn drop(&mut self) {
        let _ = Command::new("subst").arg(format!("{}:", self.0)).arg("/D").output();
    }
}

#[test]
fn subst_drive_over_a_path_through_a_junction_is_refused_as_a_redirection() {
    let sb = sandbox();
    let real = sb.root.join("real");
    std::fs::create_dir_all(real.join("sub").join("a")).unwrap();
    junction(&sb.root.join("j"), &real);

    let Some(letter) = ('H'..='Z').rev().find(|c| !Path::new(&format!("{c}:\\")).exists()) else {
        eprintln!("skipped: no free drive letter for subst");
        return;
    };
    let target = sb.root.join("j").join("sub");
    let made = Command::new("subst")
        .arg(format!("{letter}:"))
        .arg(&target)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !made {
        eprintln!("skipped: subst could not create the drive");
        return;
    }
    let _guard = SubstGuard(letter);

    let err = input_chain::check(&norm(Path::new(&format!("{letter}:\\a")))).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
}

#[test]
fn dotdot_components_never_reach_the_filesystem() {
    let sb = sandbox();
    let input = format!("{}\\j\\x\\..", sb.root.display());
    let err = path::normalize(&input, Path::new(r"C:\")).unwrap_err();
    assert!(err.to_string().contains("'..'"), "{err}");
}

#[test]
fn opening_a_junction_reports_its_tag_and_the_link_identity() {
    let sb = sandbox();
    let real = sb.root.join("real");
    std::fs::create_dir(&real).unwrap();
    let link = sb.root.join("j");
    junction(&link, &real);

    let l = open(&link);
    assert_eq!(l.reparse_tag, Some(TAG_MOUNT_POINT));
    assert_ne!(l.identity, open(&real).identity);
}

#[test]
fn hard_link_names_share_an_identity_and_final_path_is_the_opened_name() {
    let sb = sandbox();
    let a = sb.root.join("first.txt");
    let b = sb.root.join("second.txt");
    std::fs::write(&a, b"x").unwrap();
    std::fs::hard_link(&a, &b).unwrap();

    let ra = open(&a);
    let rb = open(&b);
    assert_eq!(ra.identity, rb.identity);
    assert_eq!(ra.final_path.file_name(), Some("first.txt"));
    assert_eq!(rb.final_path.file_name(), Some("second.txt"));
}

#[test]
fn path_beyond_max_path_is_opened_through_the_extended_prefix() {
    let sb = sandbox();
    let mut p = sb.root.clone();
    for c in ["a".repeat(100), "b".repeat(100), "c".repeat(100)] {
        p.push(c);
    }
    let long = format!(r"\\?\{}", p.display());
    std::fs::create_dir_all(&long).unwrap();
    assert!(p.to_str().unwrap().len() > 260);

    let r = open(&p);
    assert_eq!(r.kind, Kind::Directory);
    input_chain::check(&r.final_path).unwrap();
    assert_eq!(ancestry::chain(&r.final_path).unwrap()[0].final_path.file_name(), Some(&*"b".repeat(100)));
}

#[test]
fn ancestry_lists_proper_ancestors_nearest_first_up_to_the_drive_root() {
    let sb = sandbox();
    let child = sb.root.join("child");
    std::fs::create_dir(&child).unwrap();
    let r = open(&child);

    let chain = ancestry::chain(&r.final_path).unwrap();
    assert_eq!(chain[0].identity, open(&sb.root).identity);
    assert!(chain.last().unwrap().final_path.is_root());
    assert!(chain.iter().all(|a| a.identity != r.identity));
    assert!(ancestry::chain(&chain.last().unwrap().final_path).unwrap().is_empty());
}

/// The tree always holds a junction; the symlink is created when the account may.
fn tree_with_links(base: &Path) -> (PathBuf, bool) {
    let witness = base.join("witness");
    std::fs::create_dir(&witness).unwrap();
    std::fs::write(witness.join("w.txt"), b"witness").unwrap();
    let tree = base.join("tree");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("sub").join("f.txt"), b"f").unwrap();
    junction(&tree.join("j"), &witness);
    let has_symlink = symlink(&tree.join("s"), &witness);
    (tree, has_symlink)
}

#[test]
fn walk_reports_links_as_reparse_entries_and_never_enters_them() {
    let sb = sandbox();
    let (tree, has_symlink) = tree_with_links(&sb.root);
    let root = open(&tree);

    let entries = walk::walk(&root, &Limits::default()).unwrap();
    let by_name = |n: &str| entries.iter().find(|e| e.path.file_name() == Some(n)).unwrap();

    assert_eq!(by_name("j").reparse_tag, Some(TAG_MOUNT_POINT));
    if has_symlink {
        assert_eq!(by_name("s").reparse_tag, Some(TAG_SYMLINK));
    }
    assert_eq!(by_name("sub").reparse_tag, None);
    assert_eq!(by_name("f.txt").depth, 2);
    assert!(entries.iter().all(|e| e.path.file_name() != Some("w.txt")));
    assert_eq!(entries.len(), if has_symlink { 4 } else { 3 });
    assert_eq!(std::fs::read(sb.root.join("witness").join("w.txt")).unwrap(), b"witness");
}

#[test]
fn walk_identities_match_the_identity_of_each_opened_entry() {
    let sb = sandbox();
    let (tree, _) = tree_with_links(&sb.root);
    let root = open(&tree);

    for e in walk::walk(&root, &Limits::default()).unwrap() {
        let opened = identity::open(&e.path).unwrap();
        assert_eq!(e.identity, opened.identity, "{}", e.path);
        assert_eq!(e.kind, opened.kind, "{}", e.path);
        assert_eq!(e.reparse_tag, opened.reparse_tag, "{}", e.path);
    }
}

#[test]
fn walk_refuses_a_root_that_is_itself_a_link() {
    let sb = sandbox();
    let real = sb.root.join("real");
    std::fs::create_dir(&real).unwrap();
    let link = sb.root.join("j");
    junction(&link, &real);

    let err = walk::walk(&open(&link), &Limits::default()).unwrap_err();
    assert_eq!(err.code(), Code::Reparse, "{err}");
}

#[test]
fn walk_stops_past_the_entry_limit() {
    let sb = sandbox();
    let tree = sb.root.join("tree");
    std::fs::create_dir(&tree).unwrap();
    for i in 0..5 {
        std::fs::write(tree.join(format!("f{i}")), b"").unwrap();
    }
    let root = open(&tree);

    let at_limit = Limits { max_entries: 5, max_depth: 64 };
    assert_eq!(walk::walk(&root, &at_limit).unwrap().len(), 5);
    let over = Limits { max_entries: 4, max_depth: 64 };
    let err = walk::walk(&root, &over).unwrap_err();
    assert_eq!(err.code(), Code::TooLarge, "{err}");
}

#[test]
fn walk_stops_past_the_depth_limit() {
    let sb = sandbox();
    let tree = sb.root.join("tree");
    std::fs::create_dir_all(tree.join("a").join("b")).unwrap();
    std::fs::write(tree.join("a").join("b").join("f.txt"), b"").unwrap();
    let root = open(&tree);

    let fits = Limits { max_entries: 100, max_depth: 3 };
    assert_eq!(walk::walk(&root, &fits).unwrap().len(), 3);
    let too_deep = Limits { max_entries: 100, max_depth: 2 };
    let err = walk::walk(&root, &too_deep).unwrap_err();
    assert_eq!(err.code(), Code::TooLarge, "{err}");
}

#[test]
fn default_limits_are_the_documented_ones() {
    let l = Limits::default();
    assert_eq!((l.max_entries, l.max_depth), (100_000, 64));
}
