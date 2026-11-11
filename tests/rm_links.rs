//! `moira rm` on a tree that holds symbolic links and junctions: each link
//! object is removed first, by handle, and nothing it points at is touched.
//! Tests drive `cli::run` in process. Every folder, link and target lives under
//! a temporary folder owned by the test, outside sentinels included.

use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use moira::caller::{Env, HostPaths, ProcInfo};
use moira::cli::{self, Context, Failure};
use moira::confirm::{Action, Confirmer};
use moira::error::{Code, MoiraError};
use moira::folders::FolderSource;
use moira::identity;
use moira::path;
use moira::paths::Dirs;
use moira::registry::{Origin, Registry, Right, TrashRow};

const SESSION_A: &str = "11111111-1111-4111-8111-111111111111";
const REPARSE_ATTRIBUTE: u32 = 0x400;

fn real_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn r(p: &Path) -> identity::Resolved {
    identity::open(&path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()).unwrap()
}

struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn sandbox() -> Sandbox {
    let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
    let root = PathBuf::from(r(dir.path()).final_path.as_str());
    Sandbox { _dir: dir, root }
}

#[derive(Clone, Default)]
struct Fake {
    profile: Option<PathBuf>,
    app: Option<PathBuf>,
    local: Option<PathBuf>,
    user_temp: Option<PathBuf>,
    process_temp: Option<PathBuf>,
}

fn unavailable() -> MoiraError {
    MoiraError::new(Code::Config, "folder unavailable")
}

impl FolderSource for Fake {
    fn profile(&self) -> Result<PathBuf, MoiraError> {
        self.profile.clone().ok_or_else(unavailable)
    }
    fn app_data(&self) -> Result<PathBuf, MoiraError> {
        self.app.clone().ok_or_else(unavailable)
    }
    fn local_app_data(&self) -> Result<PathBuf, MoiraError> {
        self.local.clone().ok_or_else(unavailable)
    }
    fn user_temp(&self) -> Result<PathBuf, MoiraError> {
        self.user_temp.clone().ok_or_else(unavailable)
    }
    fn process_temp(&self) -> Option<PathBuf> {
        self.process_temp.clone()
    }
}

fn fake_hosts() -> HostPaths {
    HostPaths {
        windows_dir: Some(r"C:\Windows".into()),
        git_install: Some(r"C:\Program Files\Git".into()),
        program_files: Some(r"C:\Program Files".into()),
        local_app_data: Some(r"C:\Users\u\AppData\Local".into()),
    }
}

struct Accept;
impl Confirmer for Accept {
    fn confirm(&self, _: &Action) -> Result<(), MoiraError> {
        Ok(())
    }
}

fn operator_chain() -> Option<Vec<ProcInfo>> {
    let image = |n: &str| match n {
        "explorer.exe" => r"C:\Windows\explorer.exe".to_string(),
        _ => r"C:\Program Files\Git\usr\bin\mintty.exe".to_string(),
    };
    Some(
        ["mintty.exe", "explorer.exe"]
            .iter()
            .enumerate()
            .map(|(i, n)| ProcInfo { pid: 500 + i as u32, parent: 501 + i as u32, exe: n.to_string(), image: Some(image(n)) })
            .collect(),
    )
}

struct World {
    fake: Fake,
    dirs: Dirs,
    sb: Sandbox,
    now: i64,
}

impl World {
    fn root(&self) -> &Path {
        &self.sb.root
    }
    fn temp(&self) -> PathBuf {
        self.sb.root.join("temp")
    }
    fn trash(&self) -> PathBuf {
        self.sb.root.join("trash-root")
    }
    fn call(&self, fault: Option<&str>, env: &Env, args: &[&str]) -> Result<String, Failure> {
        self.call_at(self.now, fault, env, args)
    }
    fn call_at(&self, now: i64, fault: Option<&str>, env: &Env, args: &[&str]) -> Result<String, Failure> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let ctx = Context {
            env: env.clone(),
            cwd: self.root().to_path_buf(),
            folders: &self.fake,
            dirs: Some(self.dirs.clone()),
            now,
            ancestors: &operator_chain,
            hosts: &fake_hosts,
            confirmer: &Accept,
            fault: fault.map(str::to_string),
            trash_root: Some(self.trash()),
        };
        cli::run(&args, &ctx)
    }
    fn rm(&self, operands: &[&Path]) -> Result<String, Failure> {
        self.rm_with(None, operands)
    }
    fn rm_with(&self, fault: Option<&str>, operands: &[&Path]) -> Result<String, Failure> {
        let texts: Vec<String> = operands.iter().map(|p| p.display().to_string()).collect();
        self.rm_text(fault, &texts)
    }
    fn rm_text(&self, fault: Option<&str>, operands: &[String]) -> Result<String, Failure> {
        let mut args = vec!["rm"];
        args.extend(operands.iter().map(String::as_str));
        self.call(fault, &session_env(), &args)
    }
    fn registry(&self) -> Registry {
        Registry::open(&self.dirs.db_dir).unwrap()
    }
    fn dir(&self, rel: &str) -> PathBuf {
        let p = self.root().join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    /// A folder made by `moira mktemp`: deletion mode.
    fn mktemp(&self) -> PathBuf {
        PathBuf::from(self.call(None, &session_env(), &["mktemp"]).unwrap().trim())
    }
    /// A granted folder outside the temporary zone: trash mode.
    fn kept(&self, rel: &str) -> PathBuf {
        let d = self.dir(rel);
        self.registry()
            .put_right(&Right {
                identity: r(&d).identity,
                path: d.display().to_string(),
                scope: format!("session:{SESSION_A}"),
                origin: Origin::Grant,
                created_at: self.now,
                last_seen_at: self.now,
                expires_at: self.now + 86_400,
                moved_in_floor: None,
            })
            .unwrap();
        d
    }
    fn rows(&self) -> Vec<TrashRow> {
        self.registry().trash_rows().unwrap()
    }
    /// A folder of its own, with a sentinel file, that no right covers.
    fn outside(&self) -> PathBuf {
        let d = self.dir("outside");
        std::fs::write(d.join("keep.txt"), "kept").unwrap();
        d
    }
    fn assert_outside_intact(&self) {
        assert_eq!(std::fs::read_to_string(self.root().join("outside/keep.txt")).unwrap(), "kept");
    }
}

fn world() -> World {
    let sb = sandbox();
    let root = sb.root.clone();
    for d in ["profile/.claude", "temp", "app", "local"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let fake = Fake {
        profile: Some(root.join("profile")),
        app: Some(root.join("app")),
        local: Some(root.join("local")),
        user_temp: Some(root.join("temp")),
        process_temp: Some(root.join("temp")),
    };
    let dirs = Dirs { config_dir: root.join("cfg"), db_dir: root.join("db") };
    let w = World { fake, dirs, sb, now: real_now() };
    moira::startup::start(&w.fake, &w.dirs, w.now).unwrap();
    w
}

fn plain_env() -> Env {
    let keep = ["PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"];
    Env::from_pairs(std::env::vars().filter(|(k, _)| keep.contains(&k.to_ascii_uppercase().as_str())))
}

fn session_env() -> Env {
    let mut pairs: Vec<(String, String)> = plain_env().iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    pairs.push(("CLAUDE_CODE_SESSION_ID".into(), SESSION_A.into()));
    Env::from_pairs(pairs)
}

fn expect_code(res: Result<String, Failure>, code: Code, exit: u8) -> Failure {
    let f = res.expect_err("a refusal was expected");
    assert_eq!(f.code, exit, "{}", f.stderr);
    assert!(f.stderr.contains(code.as_str()), "{} not in {}", code.as_str(), f.stderr);
    f
}

fn junction(root: &Path, link: &Path, target: &Path) {
    assert!(target.starts_with(root) && link.starts_with(root), "a test link stays inside the test folder");
    let out = Command::new("cmd")
        .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

/// False, with a note, when this account may not create symbolic links.
fn file_link(root: &Path, link: &Path, text: &str) -> bool {
    assert!(link.starts_with(root), "a test link stays inside the test folder");
    match std::os::windows::fs::symlink_file(text, link) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("skipped: a file symlink cannot be created here ({e})");
            false
        }
    }
}

fn dir_link(root: &Path, link: &Path, target: &Path) -> bool {
    assert!(link.starts_with(root) && target.starts_with(root), "a test link stays inside the test folder");
    match std::os::windows::fs::symlink_dir(target, link) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("skipped: a directory symlink cannot be created here ({e})");
            false
        }
    }
}

fn is_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & REPARSE_ATTRIBUTE != 0)
}

fn holds_reparse_point(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().any(|e| {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        m.file_attributes() & REPARSE_ATTRIBUTE != 0 || (m.is_dir() && holds_reparse_point(&e.path()))
    })
}

fn filled(dir: &Path) {
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a.txt"), "a").unwrap();
    std::fs::write(dir.join("sub/b.txt"), "b").unwrap();
}

fn detached_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".moira-del-"))
        .collect()
}

fn trashed_id(out: &str) -> String {
    assert!(out.starts_with("trashed "), "{out}");
    out.trim().rsplit(" as ").next().unwrap().to_string()
}

// ---------------------------------------------------------------- inner links

#[test]
fn a_file_link_with_absolute_extended_text_to_a_file_of_the_folder_is_removed() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    std::fs::write(m.join("debug.log"), "log").unwrap();
    if !file_link(w.root(), &m.join("latest"), &format!(r"\\?\{}", m.join("debug.log").display())) {
        return;
    }
    let out = w.rm(&[&m]).unwrap();
    assert!(out.starts_with("removed "), "{out}");
    assert!(!m.exists() && detached_names(&w.temp()).is_empty());
    assert!(w.rows().is_empty());
}

#[test]
fn a_folder_holding_a_link_is_trashed_without_it_and_restored_without_it() {
    let w = world();
    let d = w.kept("kept");
    filled(&d);
    std::fs::write(d.join("debug.log"), "log").unwrap();
    if !file_link(w.root(), &d.join("latest"), &format!(r"\\?\{}", d.join("debug.log").display())) {
        return;
    }
    let id = trashed_id(&w.rm(&[&d]).unwrap());
    assert!(!d.exists());
    let entry = w.trash().join(&id);
    assert!(entry.join("debug.log").exists() && !entry.join("latest").exists());
    assert!(!holds_reparse_point(&entry), "the trash entry holds a reparse point");

    w.call(None, &plain_env(), &["trash", "restore", &id]).unwrap();
    assert_eq!(std::fs::read_to_string(d.join("debug.log")).unwrap(), "log");
    assert!(std::fs::symlink_metadata(d.join("latest")).is_err());
}

#[test]
fn a_file_link_with_relative_text_is_removed_and_its_target_is_not_followed() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    w.outside();
    if !file_link(w.root(), &m.join("up"), r"..\..\outside\keep.txt") {
        return;
    }
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    w.assert_outside_intact();
}

#[test]
fn a_junction_to_a_folder_of_the_tree_is_removed_and_its_target_is_not_emptied_first() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    junction(w.root(), &m.join("again"), &m.join("sub"));
    w.rm(&[&m]).unwrap();
    assert!(!m.exists() && detached_names(&w.temp()).is_empty());
}

#[test]
fn a_directory_symlink_is_removed_and_its_target_is_untouched() {
    let w = world();
    let m = w.mktemp();
    let outside = w.outside();
    if !dir_link(w.root(), &m.join("dirlink"), &outside) {
        return;
    }
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    w.assert_outside_intact();
}

#[test]
fn a_chain_of_links_is_removed_link_by_link() {
    let w = world();
    let m = w.mktemp();
    let outside = w.outside();
    if !file_link(w.root(), &m.join("first"), &format!(r"\\?\{}", m.join("second").display()))
        || !file_link(w.root(), &m.join("second"), &outside.join("keep.txt").display().to_string())
    {
        return;
    }
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    w.assert_outside_intact();
}

#[test]
fn a_dangling_link_is_removed() {
    let w = world();
    let m = w.mktemp();
    if !file_link(w.root(), &m.join("dangling"), r"C:\no\such\file.txt") {
        return;
    }
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
}

// ------------------------------------------------------------- outside targets

#[test]
fn links_to_objects_outside_the_tree_are_removed_and_the_objects_are_intact() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let outside = w.outside();
    std::fs::create_dir_all(outside.join("inner")).unwrap();
    std::fs::write(outside.join("inner/deep.txt"), "deep").unwrap();
    junction(w.root(), &m.join("door"), &outside);
    file_link(w.root(), &m.join("filelink"), &outside.join("keep.txt").display().to_string());
    w.rm(&[&m]).unwrap();
    assert!(!m.exists());
    w.assert_outside_intact();
    assert_eq!(std::fs::read_to_string(outside.join("inner/deep.txt")).unwrap(), "deep");
}

#[test]
fn a_trashed_tree_with_a_junction_to_outside_keeps_no_door_to_it() {
    let w = world();
    let d = w.kept("kept");
    filled(&d);
    let outside = w.outside();
    junction(w.root(), &d.join("door"), &outside);
    let id = trashed_id(&w.rm(&[&d]).unwrap());
    assert!(!holds_reparse_point(&w.trash().join(&id)));
    w.assert_outside_intact();
}

// --------------------------------------------------------------------- refusals

#[test]
fn a_reparse_point_of_another_kind_refuses_the_whole_call_and_changes_nothing() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let odd = m.join("odd.bin");
    std::fs::write(&odd, "").unwrap();
    if !set_foreign_tag(&odd) {
        return;
    }
    let f = expect_code(w.rm(&[&m]), Code::Reparse, 1);
    assert!(f.stderr.contains("odd.bin"), "{}", f.stderr);
    assert!(m.join("sub/b.txt").exists() && detached_names(&w.temp()).is_empty());
    clear_tag(&odd);
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_link_replaced_by_another_link_before_the_unlink_stops_the_call_with_the_tree_untouched() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let outside = w.outside();
    if !file_link(w.root(), &m.join("latest"), &outside.join("keep.txt").display().to_string()) {
        return;
    }
    expect_code(w.rm_with(Some("rm_replace_links"), &[&m]), Code::Changed, 1);
    assert!(m.join("sub/b.txt").exists() && is_link(&m.join("latest")));
    assert!(detached_names(&w.temp()).is_empty());
    w.assert_outside_intact();
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_junction_replaced_by_a_folder_before_the_unlink_stops_the_call_with_the_tree_untouched() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let outside = w.outside();
    junction(w.root(), &m.join("door"), &outside);
    expect_code(w.rm_with(Some("rm_replace_links"), &[&m]), Code::Changed, 1);
    assert!(m.join("sub/b.txt").exists() && m.join("door").is_dir() && !is_link(&m.join("door")));
    assert!(detached_names(&w.temp()).is_empty());
    w.assert_outside_intact();
}

#[test]
fn a_refused_second_operand_removes_no_link_of_the_first() {
    let w = world();
    let m = w.mktemp();
    filled(&m);
    let outside = w.outside();
    junction(w.root(), &m.join("door"), &outside);
    let ungranted = w.dir("ungranted");
    expect_code(w.rm(&[&m, &ungranted]), Code::NotGranted, 1);
    assert!(is_link(&m.join("door")) && m.join("sub/b.txt").exists());
    w.assert_outside_intact();
}

#[test]
fn an_operand_that_is_itself_a_link_is_still_refused() {
    let w = world();
    let outside = w.outside();
    let link = w.temp().join("door");
    junction(w.root(), &link, &outside);
    expect_code(w.rm(&[&link]), Code::Reparse, 1);
    assert!(is_link(&link));
    w.assert_outside_intact();
}

// ------------------------------------------------------------- operand spellings

#[test]
fn a_git_bash_spelling_of_the_operand_removes_the_links_too() {
    let w = world();
    let m = w.mktemp();
    let outside = w.outside();
    junction(w.root(), &m.join("door"), &outside);
    let text = m.display().to_string();
    let (letter, rest) = text.split_at(1);
    let posix = format!("/{}{}", letter.to_ascii_lowercase(), rest[1..].replace('\\', "/"));
    w.rm_text(None, &[posix]).unwrap();
    assert!(!m.exists());
    w.assert_outside_intact();
}

#[test]
fn an_8_3_spelling_of_the_operand_is_refused_and_no_link_is_removed() {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let w = world();
    let d = w.kept("a long folder name");
    let outside = w.outside();
    junction(w.root(), &d.join("door"), &outside);
    let wide: Vec<u16> = d.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), 1024) } as usize;
    let short = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
    if n == 0 || short == d {
        eprintln!("skipped: the volume gives this folder no 8.3 name");
        return;
    }
    expect_code(w.rm(&[&short]), Code::Reparse, 1);
    assert!(is_link(&d.join("door")) && d.join("door").exists());
    w.assert_outside_intact();
}

#[test]
fn a_junction_older_than_the_folder_that_covers_it_is_refused_as_moved_in_and_stays() {
    let w = world();
    let outside = w.outside();
    let old = w.dir("old");
    junction(w.root(), &old.join("door"), &outside);
    let later = w.now + 3_600;
    let m = PathBuf::from(w.call_at(later, None, &session_env(), &["mktemp"]).unwrap().trim());
    std::fs::rename(old.join("door"), m.join("door")).unwrap();
    expect_code(w.call_at(later, None, &session_env(), &["rm", &m.display().to_string()]), Code::MovedIn, 1);
    assert!(is_link(&m.join("door")));
    w.assert_outside_intact();
}

// ----------------------------------------------- a reparse point of a foreign tag

const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
const FOREIGN_TAG: u32 = 0x8000_001B;

fn open_reparse(p: &Path) -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING};
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let h = unsafe {
        CreateFileW(wide.as_ptr(), GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut())
    };
    (h != INVALID_HANDLE_VALUE).then_some(h)
}

/// Gives the empty file `p` a reparse tag that is neither a link nor a junction.
fn set_foreign_tag(p: &Path) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let Some(h) = open_reparse(p) else {
        eprintln!("skipped: the file cannot be opened to set a reparse tag");
        return false;
    };
    let mut buf = Vec::new();
    buf.extend(FOREIGN_TAG.to_le_bytes());
    buf.extend(4u16.to_le_bytes());
    buf.extend(0u16.to_le_bytes());
    buf.extend([7u8; 4]);
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.as_ptr().cast(), buf.len() as u32, std::ptr::null_mut(), 0, &mut got, std::ptr::null_mut())
    };
    let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    unsafe { CloseHandle(h) };
    if ok == 0 {
        eprintln!("skipped: a reparse tag cannot be set here (error {error})");
    }
    ok != 0
}

fn clear_tag(p: &Path) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    if let Some(h) = open_reparse(p) {
        let mut buf = Vec::new();
        buf.extend(FOREIGN_TAG.to_le_bytes());
        buf.extend(0u16.to_le_bytes());
        buf.extend(0u16.to_le_bytes());
        let mut got = 0u32;
        unsafe {
            DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, buf.as_ptr().cast(), 8, std::ptr::null_mut(), 0, &mut got, std::ptr::null_mut());
            CloseHandle(h);
        }
    }
}
