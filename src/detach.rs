//! Moving and deleting objects through handles that were opened and checked
//! first, and the process facts that recovery of an abandoned `rm` depends on.

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{offset_of, size_of, zeroed};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileRenameInformation, NtCreateFile, NtSetInformationFile, FILE_RENAME_INFORMATION, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, FILETIME, HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfoEx, SetFileInformationByHandle, DELETE, FILE_ADD_FILE,
    FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::error::{escape, Code, MoiraError};
use crate::identity::{attribute_tag, handle_identity, Handle, Identity, Kind};
use crate::links;
use crate::path::WinPath;
use crate::walk;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_SHARING_VIOLATION: u32 = 32;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const STILL_ACTIVE: u32 = 259;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043_u32 as i32;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn busy(p: &WinPath) -> MoiraError {
    MoiraError::new(
        Code::Busy,
        format!(
            "{} cannot be moved: a file inside it is open, or a process has its current directory inside, \
             or access is denied; close what uses it (leave it with `cd ..`) and run moira again",
            escape(p.as_str())
        ),
    )
}

fn failed(what: &str, p: &WinPath, code: u32) -> MoiraError {
    match code {
        ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION => busy(p),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => MoiraError::new(
            Code::Changed,
            format!("{} does not exist; it was removed or replaced", escape(p.as_str())),
        ),
        _ => MoiraError::new(
            Code::Io,
            format!("cannot {what} {}: {}", escape(p.as_str()), std::io::Error::from_raw_os_error(code as i32)),
        ),
    }
}

/// Opens a folder or file without following a final link, sharing everything.
fn open_for(p: &WinPath, access: u32, share: u32) -> Result<Handle, MoiraError> {
    let wide = to_wide(&p.to_extended());
    let raw: HANDLE = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(failed("open", p, unsafe { GetLastError() }));
    }
    Ok(Handle(raw))
}

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Opens `p`, which must be a plain object and `expect`.
fn open_checked(p: &WinPath, access: u32, share: u32, expect: &Identity) -> Result<Handle, MoiraError> {
    let h = open_for(p, access, share)?;
    let (attrs, _) = attribute_tag(&h, p)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(MoiraError::new(
            Code::Reparse,
            format!("{} became a reparse point; it is left as it is", escape(p.as_str())),
        ));
    }
    if handle_identity(&h, p)? != *expect {
        return Err(MoiraError::new(
            Code::Changed,
            format!("{} is not the object that was authorised; it was replaced", escape(p.as_str())),
        ));
    }
    Ok(h)
}

/// Opens the link `p` without following it, for deletion. It must be `expect`
/// and still a link that `rm` removes; the attributes and the tag are read on
/// the handle.
pub(crate) fn open_link(p: &WinPath, expect: &Identity) -> Result<Handle, MoiraError> {
    let h = open_for(p, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL)?;
    let (attrs, tag) = attribute_tag(&h, p)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 || handle_identity(&h, p)? != *expect {
        return Err(MoiraError::new(
            Code::Changed,
            format!("{} is not the link that was authorised; it was replaced", escape(p.as_str())),
        ));
    }
    if !links::is_removable(&h, p, tag)? {
        return Err(MoiraError::new(
            Code::Reparse,
            format!("{} became a reparse point that is not removed; nothing is removed", escape(p.as_str())),
        ));
    }
    Ok(h)
}

/// Moves `from` into the folder `parent` under `name`, which must not exist.
/// Both are opened and checked first (`expect`, `parent_expect`) and the
/// rename is made on those handles, with the parent as root directory.
/// `MOIRA-E-BUSY` for a sharing violation or an access error,
/// `MOIRA-E-CHANGED` for another object or a vanished one.
pub fn rename_into(
    from: &WinPath,
    expect: &Identity,
    parent: &WinPath,
    parent_expect: &Identity,
    name: &str,
) -> Result<(), MoiraError> {
    let src = open_checked(from, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, expect)?;
    let root = open_checked(
        parent,
        FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        SHARE_ALL,
        parent_expect,
    )?;

    // The Win32 form of this call refuses a root directory handle.
    const NAME: usize = offset_of!(FILE_RENAME_INFORMATION, FileName);
    let units: Vec<u16> = name.encode_utf16().collect();
    let bytes = units.len() * 2;
    // u64 elements give the 8-byte alignment of the structure.
    let mut buf = vec![0u64; (NAME + bytes + 2).div_ceil(8)];
    let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
    let status = unsafe {
        let base = buf.as_mut_ptr() as *mut u8;
        let info = base as *mut FILE_RENAME_INFORMATION;
        (*info).FileNameLength = bytes as u32;
        (*info).RootDirectory = root.0;
        std::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, base.add(NAME), bytes);
        NtSetInformationFile(src.0, &mut iosb, base as *const c_void, (buf.len() * 8) as u32, FileRenameInformation)
    };
    if status < 0 {
        return Err(match status {
            STATUS_ACCESS_DENIED | STATUS_SHARING_VIOLATION => busy(from),
            _ => nt_failed("move", from.as_str(), status),
        });
    }
    Ok(())
}

fn nt_failed(what: &str, p: &str, status: i32) -> MoiraError {
    match status {
        STATUS_ACCESS_DENIED | STATUS_SHARING_VIOLATION => MoiraError::new(
            Code::Busy,
            format!("{} is in use or access is denied ({what}); it is left as it is", escape(p)),
        ),
        _ => MoiraError::new(Code::Io, format!("cannot {what} {} (status {:#010x})", escape(p), status as u32)),
    }
}

/// Opens the child `name` of the directory behind `dir`, without following a
/// link, with no path to resolve again.
fn open_relative(dir: &Handle, name: &str, shown: &str, is_dir: bool) -> Result<Handle, MoiraError> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let bytes = (units.len() * 2) as u16;
    let us = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_ptr() as *mut u16,
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.0,
        ObjectName: &us,
        Attributes: 0,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE | if is_dir { FILE_LIST_DIRECTORY } else { 0 };
    // A folder stays closed to deletion by others while its content is removed.
    let share = if is_dir { FILE_SHARE_READ | FILE_SHARE_WRITE } else { SHARE_ALL };
    let options = FILE_SYNCHRONOUS_IO_NONALERT
        | FILE_OPEN_REPARSE_POINT
        | if is_dir { FILE_DIRECTORY_FILE } else { FILE_NON_DIRECTORY_FILE };
    let mut h: HANDLE = std::ptr::null_mut();
    let mut iosb: IO_STATUS_BLOCK = unsafe { zeroed() };
    let status = unsafe {
        NtCreateFile(&mut h, access, &oa, &mut iosb, std::ptr::null(), 0, share, FILE_OPEN, options, std::ptr::null(), 0)
    };
    if status < 0 {
        return Err(nt_failed("open", shown, status));
    }
    Ok(Handle(h))
}

/// Marks the object behind `h` for deletion, read-only or not, and gone at
/// once. There is no fallback to deleting by path.
pub(crate) fn dispose(h: &Handle, shown: &str) -> Result<(), MoiraError> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let ok = unsafe {
        SetFileInformationByHandle(
            h.0,
            FileDispositionInfoEx,
            &info as *const _ as *const c_void,
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let code = unsafe { GetLastError() };
    let why = std::io::Error::from_raw_os_error(code as i32);
    Err(match code {
        ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER => MoiraError::new(
            Code::Fs,
            format!("{} cannot be deleted by handle on this volume ({why}); nothing falls back to deleting by path", escape(shown)),
        ),
        _ => MoiraError::new(Code::Io, format!("cannot delete {}: {why}", escape(shown))),
    })
}

/// Deletes the tree at `root`, top down, every object through a handle opened
/// relative to its parent's. An object whose identity is not in `allowed`, or
/// that is a link, stops the removal and is left, with what holds it.
pub fn delete_tree(root: &WinPath, kind: Kind, allowed: &HashSet<Identity>) -> Result<(), MoiraError> {
    let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE | if kind == Kind::Directory { FILE_LIST_DIRECTORY } else { 0 };
    let share = if kind == Kind::Directory { FILE_SHARE_READ | FILE_SHARE_WRITE } else { SHARE_ALL };
    let h = open_for(root, access, share)?;
    let (attrs, _) = attribute_tag(&h, root)?;
    check_entry(&h, attrs, root, root.as_str(), allowed)?;
    if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        remove_children(&h, root, root.as_str(), allowed, 1)?;
    }
    dispose(&h, root.as_str())
}

fn check_entry(h: &Handle, attrs: u32, root: &WinPath, shown: &str, allowed: &HashSet<Identity>) -> Result<(), MoiraError> {
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(MoiraError::new(
            Code::Reparse,
            format!("{} is a junction or a link; it is left as it is", escape(shown)),
        ));
    }
    if !allowed.contains(&handle_identity(h, root)?) {
        return Err(MoiraError::new(
            Code::Changed,
            format!("{} is not among the objects that were authorised; it is left as it is", escape(shown)),
        ));
    }
    Ok(())
}

fn remove_children(dir: &Handle, root: &WinPath, shown: &str, allowed: &HashSet<Identity>, depth: usize) -> Result<(), MoiraError> {
    if depth > walk::Limits::default().max_depth {
        return Err(MoiraError::new(
            Code::TooLarge,
            format!("{} is nested deeper than the removal goes; it is left as it is", escape(shown)),
        ));
    }
    let mut kids = Vec::new();
    walk::list_handle(dir, root, &mut |raw| {
        kids.push(raw);
        Ok(())
    })?;
    for kid in kids {
        let here = format!("{shown}\\{}", kid.name);
        let is_dir = kid.attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let h = open_relative(dir, &kid.name, &here, is_dir)?;
        let (attrs, _) = attribute_tag(&h, root)?;
        check_entry(&h, attrs, root, &here, allowed)?;
        if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            remove_children(&h, root, &here, allowed, depth + 1)?;
        }
        dispose(&h, &here)?;
    }
    Ok(())
}

fn creation_ticks(h: HANDLE) -> Option<i64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut a, mut b, mut c) = (zero, zero, zero, zero);
    let ok = unsafe { GetProcessTimes(h, &mut created, &mut a, &mut b, &mut c) } != 0;
    ok.then(|| ((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)) as i64)
}

/// Creation time of this process: with its id, the identity of its run.
pub fn own_start() -> Result<i64, MoiraError> {
    creation_ticks(unsafe { GetCurrentProcess() })
        .ok_or_else(|| MoiraError::new(Code::Io, "cannot read the start time of this process; nothing is detached"))
}

/// How long this process has existed, from its creation time. `None` when the
/// creation time cannot be read or lies in the future.
pub fn own_age() -> Option<std::time::Duration> {
    let start = creation_ticks(unsafe { GetCurrentProcess() })?;
    let mut now = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    unsafe { GetSystemTimePreciseAsFileTime(&mut now) };
    let now = ((u64::from(now.dwHighDateTime) << 32) | u64::from(now.dwLowDateTime)) as i64;
    let ticks = u64::try_from(now.checked_sub(start)?).ok()?;
    Some(std::time::Duration::from_nanos(ticks.saturating_mul(100)))
}

/// Whether the process `(pid, start)` has exited. A process that cannot be
/// examined counts as running.
pub fn process_gone(pid: i64, start: i64) -> bool {
    let Ok(pid) = u32::try_from(pid) else { return true };
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return unsafe { GetLastError() } == ERROR_INVALID_PARAMETER;
    }
    let ticks = creation_ticks(h);
    let mut code = 0u32;
    let got_code = unsafe { GetExitCodeProcess(h, &mut code) } != 0;
    unsafe { CloseHandle(h) };
    match ticks {
        Some(t) if t == start => got_code && code != STILL_ACTIVE,
        Some(_) => true,
        None => false,
    }
}

/// Ends the process `(pid, start)` and waits up to `wait_ms` for it to be gone.
/// The creation time is read again from the handle that terminates, so a
/// process that reused the id is left alone. `true` when the run is gone.
pub fn terminate(pid: i64, start: i64, wait_ms: u32) -> bool {
    let Ok(id) = u32::try_from(pid) else { return true };
    let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
    let h = unsafe { OpenProcess(access, 0, id) };
    if h.is_null() {
        return process_gone(pid, start);
    }
    let gone = match end_decision(creation_ticks(h), start) {
        End::AlreadyGone => true,
        End::Keep => false,
        End::Terminate => unsafe {
            TerminateProcess(h, 1);
            WaitForSingleObject(h, wait_ms) == WAIT_OBJECT_0
        },
    };
    unsafe { CloseHandle(h) };
    gone
}

#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The id now belongs to another run.
    AlreadyGone,
    Terminate,
    /// The run cannot be told from another one: it is left alone.
    Keep,
}

fn end_decision(ticks: Option<i64>, start: i64) -> End {
    match ticks {
        Some(t) if t != start => End::AlreadyGone,
        Some(_) => End::Terminate,
        None => End::Keep,
    }
}

/// Creation time of the process `pid`, if it can be examined.
pub fn start_of(pid: u32) -> Option<i64> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let ticks = creation_ticks(h);
    unsafe { CloseHandle(h) };
    ticks
}

/// Full path of the image the process `pid` runs.
pub fn image_path(pid: u32) -> Option<String> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0;
    unsafe { CloseHandle(h) };
    ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wp(d: &tempfile::TempDir, n: &str) -> WinPath {
        crate::path::normalize(d.path().join(n).to_str().unwrap(), std::path::Path::new(r"C:\")).unwrap()
    }

    #[test]
    fn a_run_that_cannot_be_identified_is_never_terminated() {
        assert_eq!(end_decision(None, 5), End::Keep);
        assert_eq!(end_decision(Some(6), 5), End::AlreadyGone);
        assert_eq!(end_decision(Some(5), 5), End::Terminate);
    }

    #[test]
    fn this_process_reports_its_start_and_its_image() {
        let pid = std::process::id();
        assert_eq!(start_of(pid), Some(own_start().unwrap()));
        let image = image_path(pid).unwrap();
        assert!(image.to_ascii_lowercase().ends_with(".exe"), "{image}");
        assert_eq!(start_of(4_000_000_000), None);
    }

    #[test]
    fn this_process_has_a_readable_age() {
        let first = own_age().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(own_age().unwrap() > first);
    }

    #[test]
    fn this_process_is_running_and_a_nonexistent_one_is_gone() {
        assert!(!process_gone(i64::from(std::process::id()), own_start().unwrap()));
        assert!(process_gone(i64::from(std::process::id()), own_start().unwrap() + 1));
        assert!(process_gone(4_000_000_000, 1));
        assert!(process_gone(-1, 1));
    }

    #[test]
    fn a_missing_object_is_reported_as_changed() {
        let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let id = Identity::new(1, [1; 16]);
        let e = rename_into(&wp(&d, "none"), &id, &wp(&d, "x"), &id, "other").unwrap_err();
        assert_eq!(e.code(), Code::Changed);
    }

    #[test]
    fn a_folder_is_renamed_into_its_parent_by_handle_and_keeps_its_identity() {
        let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        std::fs::create_dir(d.path().join("a")).unwrap();
        let (a, parent) = (crate::identity::open(&wp(&d, "a")).unwrap(), crate::identity::open(&wp(&d, "")).unwrap());
        rename_into(&a.final_path, &a.identity, &parent.final_path, &parent.identity, "b").unwrap();
        assert!(!d.path().join("a").exists());
        assert_eq!(crate::identity::open(&wp(&d, "b")).unwrap().identity, a.identity);
    }

    #[test]
    fn a_tree_nested_deeper_than_the_walk_limit_is_left_untouched() {
        let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let mut deep = d.path().join("root");
        std::fs::create_dir(&deep).unwrap();
        for _ in 0..70 {
            deep.push("d");
            std::fs::create_dir(&deep).unwrap();
        }
        let root = crate::identity::open(&wp(&d, "root")).unwrap();
        let limits = walk::Limits {
            max_entries: 1000,
            max_depth: 100,
        };
        let mut allowed: HashSet<Identity> = walk::walk(&root, &limits).unwrap().iter().map(|e| e.identity).collect();
        allowed.insert(root.identity);
        let e = delete_tree(&root.final_path, Kind::Directory, &allowed).unwrap_err();
        assert_eq!(e.code(), Code::TooLarge);
        assert!(deep.exists());
    }

    #[test]
    fn a_rename_refuses_another_object_than_the_expected_one() {
        let d = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        std::fs::create_dir(d.path().join("a")).unwrap();
        let a = crate::identity::open(&wp(&d, "a")).unwrap();
        let parent = crate::identity::open(&wp(&d, "")).unwrap();
        let other = Identity::new(1, [2; 16]);
        assert_eq!(rename_into(&a.final_path, &other, &parent.final_path, &parent.identity, "b").unwrap_err().code(), Code::Changed);
        assert_eq!(rename_into(&a.final_path, &a.identity, &parent.final_path, &other, "b").unwrap_err().code(), Code::Changed);
        assert!(d.path().join("a").exists());
    }
}
