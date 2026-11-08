//! What NTFS reports for a file with two names when one name is deleted while
//! a handle is still open: link count, DeletePending, and whether the name is
//! still listed or openable. Also whether an attribute-only open succeeds on a
//! file held without any sharing.
//!
//! Usage: hardlink_pending.exe <empty folder>
//!
//! The folder must be fresh and empty (a `moira mktemp` folder); the probe only
//! creates and deletes single files inside it, and leaves it empty.

use std::ffi::c_void;
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process;
use std::ptr::null;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, FileDispositionInfoEx, FileStandardInfo, GetFileInformationByHandleEx,
    SetFileInformationByHandle, DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING,
};

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn open(p: &Path, access: u32, share: u32) -> Result<Handle, u32> {
    let w = wide(p);
    let h = unsafe { CreateFileW(w.as_ptr(), access, share, null(), OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        Err(unsafe { GetLastError() })
    } else {
        Ok(Handle(h))
    }
}

fn standard(h: &Handle) -> Result<(u32, bool), u32> {
    let mut info: FILE_STANDARD_INFO = unsafe { zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(h.0, FileStandardInfo, &mut info as *mut _ as *mut c_void, size_of::<FILE_STANDARD_INFO>() as u32)
    };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok((info.NumberOfLinks, info.DeletePending))
    }
}

fn listed(dir: &Path, name: &str) -> bool {
    fs::read_dir(dir)
        .map(|it| it.filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)))
        .unwrap_or(false)
}

fn report(label: &str, dir: &Path, keep: &Path, gone: &Path) {
    let via_keep = open(keep, FILE_READ_ATTRIBUTES, SHARE_ALL).and_then(|h| standard(&h));
    let via_gone = open(gone, FILE_READ_ATTRIBUTES, SHARE_ALL).and_then(|h| standard(&h));
    let name = gone.file_name().unwrap().to_string_lossy().into_owned();
    println!(
        "{label}: fresh handle on kept name -> {via_keep:?} (links, delete_pending); deleted name listed = {}; open of deleted name -> {via_gone:?}",
        listed(dir, &name)
    );
}

fn pair(dir: &Path, tag: &str) -> (PathBuf, PathBuf) {
    let a = dir.join(format!("{tag}-a.txt"));
    let b = dir.join(format!("{tag}-b.txt"));
    fs::write(&a, tag).unwrap();
    fs::hard_link(&a, &b).unwrap();
    (a, b)
}

fn main() {
    let dir = match std::env::args().nth(1) {
        Some(d) => PathBuf::from(d),
        None => {
            eprintln!("usage: hardlink_pending.exe <empty folder>");
            process::exit(2);
        }
    };
    if fs::read_dir(&dir).map(|mut it| it.next().is_some()).unwrap_or(true) {
        eprintln!("{} is not an empty folder", dir.display());
        process::exit(2);
    }

    // S1: std::fs::remove_file (DeleteFileW) on one name while a reader holds the other.
    let (a, b) = pair(&dir, "s1");
    {
        let _reader = open(&a, FILE_GENERIC_READ, SHARE_ALL).unwrap();
        report("S1 before delete", &dir, &a, &b);
        println!("S1 remove_file -> {:?}", fs::remove_file(&b).map_err(|e| e.raw_os_error()));
        report("S1 after remove_file, reader on other name open", &dir, &a, &b);
    }
    report("S1 after reader closed", &dir, &a, &b);
    fs::remove_file(&a).unwrap();

    // S2: legacy disposition (FileDispositionInfo) on one name, handle kept open.
    let (a, b) = pair(&dir, "s2");
    {
        let h = open(&b, DELETE | FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap();
        let d = FILE_DISPOSITION_INFO { DeleteFile: true };
        let ok = unsafe {
            SetFileInformationByHandle(h.0, FileDispositionInfo, &d as *const _ as *const c_void, size_of::<FILE_DISPOSITION_INFO>() as u32)
        };
        println!("S2 legacy disposition set -> {}", if ok != 0 { "ok".to_string() } else { format!("error {}", unsafe { GetLastError() }) });
        report("S2 while deleting handle open", &dir, &a, &b);
    }
    report("S2 after deleting handle closed", &dir, &a, &b);
    fs::remove_file(&a).unwrap();

    // S3: POSIX disposition (FileDispositionInfoEx) on one name, handle kept open.
    let (a, b) = pair(&dir, "s3");
    {
        let h = open(&b, DELETE | FILE_READ_ATTRIBUTES, SHARE_ALL).unwrap();
        let d = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS };
        let ok = unsafe {
            SetFileInformationByHandle(h.0, FileDispositionInfoEx, &d as *const _ as *const c_void, size_of::<FILE_DISPOSITION_INFO_EX>() as u32)
        };
        println!("S3 posix disposition set -> {}", if ok != 0 { "ok".to_string() } else { format!("error {}", unsafe { GetLastError() }) });
        report("S3 while deleting handle open", &dir, &a, &b);
    }
    report("S3 after deleting handle closed", &dir, &a, &b);
    fs::remove_file(&a).unwrap();

    // S4: attribute-only open of a file held with no sharing at all.
    let c = dir.join("s4.txt");
    fs::write(&c, "s4").unwrap();
    {
        let _exclusive = open(&c, FILE_GENERIC_READ, 0).unwrap();
        let r = open(&c, FILE_READ_ATTRIBUTES, SHARE_ALL).and_then(|h| standard(&h));
        println!("S4 attribute open while held without sharing -> {r:?}");
    }
    fs::remove_file(&c).unwrap();

    let left = fs::read_dir(&dir).map(|it| it.count()).unwrap_or(usize::MAX);
    println!("entries left in folder: {left}");
    process::exit(if left == 0 { 0 } else { 1 });
}
