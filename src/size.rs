//! Size of the content of a folder, for `moira ls --size`. The walk goes by
//! handle, reads file sizes from the directory enumeration (no per-file open)
//! and never enters a reparse point. A budget or an unreadable part gives a
//! lower bound, never a guess.

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_FILES};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ID_EXTD_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
};

use crate::identity::{self, Handle, Identity};
use crate::path::WinPath;

const BUFFER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Flag {
    /// A reparse point was met: not entered, counted as zero.
    Links,
    Budget,
    Cap,
    Unreadable,
    Gone,
}

impl Flag {
    pub fn as_str(self) -> &'static str {
        match self {
            Flag::Links => "links",
            Flag::Budget => "budget",
            Flag::Cap => "cap",
            Flag::Unreadable => "unreadable",
            Flag::Gone => "gone",
        }
    }

    fn makes_incomplete(self) -> bool {
        self != Flag::Links
    }
}

#[derive(Debug, Clone)]
pub struct Budget {
    pub folder: Duration,
    pub total: Duration,
    /// Entries (files and folders) counted in one folder's walk.
    pub cap: usize,
    /// The folder budget counts as spent once this many entries were read.
    pub folder_spent_after_entries: Option<usize>,
    /// The total budget counts as spent once this many folders were measured.
    pub total_spent_after_folders: Option<usize>,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            folder: Duration::from_secs(2),
            total: Duration::from_secs(10),
            cap: 500_000,
            folder_spent_after_entries: None,
            total_spent_after_folders: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SizeResult {
    /// `None` when nothing could be measured; otherwise the bytes counted,
    /// a lower bound unless `complete`.
    pub bytes: Option<u64>,
    /// No budget, cap or unreadable part cut the count short. A reparse point
    /// is counted as zero by design and does not make it incomplete.
    pub complete: bool,
    pub flags: Vec<Flag>,
    dirs: HashSet<Identity>,
}

impl SizeResult {
    fn unknown(flag: Flag) -> SizeResult {
        SizeResult { bytes: None, complete: false, flags: vec![flag], dirs: HashSet::new() }
    }
}

struct Walk {
    volume: u64,
    bytes: u64,
    flags: HashSet<Flag>,
    files: HashSet<[u8; 16]>,
    dirs: HashSet<Identity>,
    entries: usize,
    deadline: Instant,
    cap: usize,
    spent_after: Option<usize>,
    buf: Vec<u64>,
}

impl Walk {
    fn flag(&mut self, f: Flag) {
        self.flags.insert(f);
    }

    fn expired(&mut self) -> bool {
        if Instant::now() >= self.deadline {
            self.flag(Flag::Budget);
            return true;
        }
        false
    }

    /// Whether one more entry may be read.
    fn admit(&mut self) -> bool {
        if self.entries >= self.cap {
            self.flag(Flag::Cap);
            return false;
        }
        if self.spent_after.is_some_and(|n| self.entries >= n) {
            self.flag(Flag::Budget);
            return false;
        }
        if self.entries.is_multiple_of(64) && self.expired() {
            return false;
        }
        self.entries += 1;
        true
    }

    fn entry(&mut self, dir: &WinPath, stack: &mut Vec<(WinPath, [u8; 16])>, name: Option<String>, id: [u8; 16], attrs: u32, size: i64) {
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            self.flag(Flag::Links);
        } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            self.dirs.insert(Identity::new(self.volume, id));
            match name {
                Some(n) => stack.push((dir.join_trusted(&n), id)),
                None => self.flag(Flag::Unreadable),
            }
        } else if self.files.insert(id) {
            self.bytes = self.bytes.saturating_add(size.max(0) as u64);
        }
    }

    /// Reads every entry of the folder behind `h`. `false` when the walk must
    /// stop (budget or cap); an enumeration error only flags this folder.
    fn scan(&mut self, h: &Handle, dir: &WinPath, stack: &mut Vec<(WinPath, [u8; 16])>) -> bool {
        let mut class = FileIdExtdDirectoryRestartInfo;
        loop {
            if self.expired() {
                return false;
            }
            let ok = unsafe { GetFileInformationByHandleEx(h.0, class, self.buf.as_mut_ptr().cast::<c_void>(), BUFFER as u32) };
            class = FileIdExtdDirectoryInfo;
            if ok == 0 {
                if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
                    self.flag(Flag::Unreadable);
                }
                return true;
            }
            let base = self.buf.as_ptr().cast::<u8>();
            let mut off = 0usize;
            loop {
                if off + size_of::<FILE_ID_EXTD_DIR_INFO>() > BUFFER {
                    self.flag(Flag::Unreadable);
                    return true;
                }
                let at = offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
                let (next, name, id, attrs, size) = unsafe {
                    let p = base.add(off);
                    let next: u32 = std::ptr::read_unaligned(p.add(offset_of!(FILE_ID_EXTD_DIR_INFO, NextEntryOffset)).cast());
                    let bytes: u32 = std::ptr::read_unaligned(p.add(offset_of!(FILE_ID_EXTD_DIR_INFO, FileNameLength)).cast());
                    if off + at + bytes as usize > BUFFER {
                        self.flag(Flag::Unreadable);
                        return true;
                    }
                    let units = std::slice::from_raw_parts(p.add(at).cast::<u16>(), bytes as usize / 2);
                    (
                        next,
                        units.to_vec(),
                        std::ptr::read_unaligned::<[u8; 16]>(p.add(offset_of!(FILE_ID_EXTD_DIR_INFO, FileId)).cast()),
                        std::ptr::read_unaligned::<u32>(p.add(offset_of!(FILE_ID_EXTD_DIR_INFO, FileAttributes)).cast()),
                        std::ptr::read_unaligned::<i64>(p.add(offset_of!(FILE_ID_EXTD_DIR_INFO, EndOfFile)).cast()),
                    )
                };
                if name != [46] && name != [46, 46] {
                    if !self.admit() {
                        return false;
                    }
                    self.entry(dir, stack, String::from_utf16(&name).ok(), id, attrs, size);
                }
                if next == 0 {
                    break;
                }
                off += next as usize;
            }
        }
    }
}

fn root_failure(path: &WinPath) -> SizeResult {
    match std::fs::symlink_metadata(path.as_str()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SizeResult::unknown(Flag::Gone),
        _ => SizeResult::unknown(Flag::Unreadable),
    }
}

/// Total size of the files under `path`, which must still be the folder
/// `expected` (otherwise it is reported gone). The walk stops at the earlier of
/// the folder budget and `total_end`.
pub fn folder_size(path: &WinPath, expected: &Identity, budget: &Budget, total_end: Instant) -> SizeResult {
    let Ok(root) = identity::open_handle(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES) else {
        return root_failure(path);
    };
    let Ok((attrs, _)) = identity::attribute_tag(&root, path) else {
        return SizeResult::unknown(Flag::Unreadable);
    };
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return SizeResult { bytes: Some(0), complete: true, flags: vec![Flag::Links], dirs: HashSet::new() };
    }
    match identity::handle_identity(&root, path) {
        Ok(id) if id == *expected => {}
        Ok(_) => return SizeResult::unknown(Flag::Gone),
        Err(_) => return SizeResult::unknown(Flag::Unreadable),
    }

    let mut w = Walk {
        volume: expected.volume_serial(),
        bytes: 0,
        flags: HashSet::new(),
        files: HashSet::new(),
        dirs: HashSet::new(),
        entries: 0,
        deadline: (Instant::now() + budget.folder).min(total_end),
        cap: budget.cap,
        spent_after: budget.folder_spent_after_entries,
        buf: vec![0u64; BUFFER / 8],
    };
    let mut stack = Vec::new();
    let mut go = w.scan(&root, path, &mut stack);
    drop(root);
    while go {
        let Some((dir, id)) = stack.pop() else { break };
        if w.expired() {
            break;
        }
        let Ok(h) = identity::open_handle(&dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES) else {
            w.flag(Flag::Unreadable);
            continue;
        };
        match identity::attribute_tag(&h, &dir) {
            Ok((a, _)) if a & FILE_ATTRIBUTE_REPARSE_POINT == 0 => {}
            Ok(_) => {
                w.flag(Flag::Links);
                continue;
            }
            Err(_) => {
                w.flag(Flag::Unreadable);
                continue;
            }
        }
        if identity::handle_identity(&h, &dir).ok() != Some(Identity::new(w.volume, id)) {
            w.flag(Flag::Unreadable);
            continue;
        }
        go = w.scan(&h, &dir, &mut stack);
    }
    let mut flags: Vec<Flag> = w.flags.into_iter().collect();
    flags.sort();
    SizeResult { bytes: Some(w.bytes), complete: !flags.iter().any(|f| f.makes_incomplete()), flags, dirs: w.dirs }
}

/// Sizes of several folders in turn under the total budget; a folder the
/// budget does not reach is unknown, flagged `budget`.
pub fn measure_all(targets: &[(WinPath, Identity)], budget: &Budget) -> Vec<SizeResult> {
    let total_end = Instant::now() + budget.total;
    targets
        .iter()
        .enumerate()
        .map(|(i, (path, id))| {
            if Instant::now() >= total_end || budget.total_spent_after_folders.is_some_and(|n| i >= n) {
                SizeResult::unknown(Flag::Budget)
            } else {
                folder_size(path, id, budget, total_end)
            }
        })
        .collect()
}

/// `(bytes, complete)` over the folders, a folder lying inside another one of
/// the list (or the same folder again) counting once.
pub fn total(ids: &[Identity], results: &[SizeResult]) -> (u64, bool) {
    let (mut bytes, mut complete) = (0u64, true);
    for (i, r) in results.iter().enumerate() {
        let repeated = ids[..i].contains(&ids[i]);
        let nested = results.iter().enumerate().any(|(j, o)| j != i && o.dirs.contains(&ids[i]));
        if repeated || nested {
            continue;
        }
        match r.bytes {
            Some(b) => bytes = bytes.saturating_add(b),
            None => complete = false,
        }
        complete &= r.complete;
    }
    (bytes, complete)
}
