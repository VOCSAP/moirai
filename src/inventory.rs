//! Flat reading of one folder: its direct children with identity, attributes,
//! creation and write times, size and name, read through one handle. The text
//! of a command only chooses which folders are read; what appeared or changed
//! between two readings is the disk's own account. A reading that is not
//! complete is an error, never a partial list.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::offset_of;
use std::time::Instant;

use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_FILES};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ID_EXTD_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
};

use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Identity};
use crate::path::WinPath;

const BUFFER: usize = 64 * 1024;

pub const DIRECTORY: u32 = FILE_ATTRIBUTE_DIRECTORY;
pub const REPARSE_POINT: u32 = FILE_ATTRIBUTE_REPARSE_POINT;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: [u8; 16],
    pub attrs: u32,
    /// File system ticks.
    pub created: i64,
    pub written: i64,
    pub size: i64,
    /// Empty for an opaque entry, whose name is not valid UTF-16.
    pub name: String,
}

impl Entry {
    /// An entry that is known by its identity and attributes only.
    pub fn opaque(&self) -> bool {
        self.name.is_empty()
    }
}

#[derive(Debug)]
pub struct Listing {
    /// The identity of the folder, read from the handle that listed it.
    pub identity: Identity,
    pub entries: Vec<Entry>,
    /// What [`encode`] makes of the entries, in bytes.
    pub bytes: usize,
}

/// What one entry takes in the blob, apart from its name.
const ENTRY_BYTES: usize = 46;

fn uncertain(root: &WinPath, why: &str) -> MoiraError {
    MoiraError::new(Code::Io, format!("cannot read {} completely: {why}", escape(root.as_str())))
}

unsafe fn field<T: Copy>(base: *const u8, off: usize) -> T {
    std::ptr::read_unaligned(base.add(off).cast::<T>())
}

/// Lists the direct children of `root`. A root that is a reparse point or not
/// a folder, an enumeration error, a `deadline` that passes between two
/// buffers and a blob that would pass `max_bytes` are errors.
pub fn list(root: &WinPath, deadline: Option<Instant>, max_bytes: usize) -> Result<Listing, MoiraError> {
    let h = identity::open_handle(root, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)?;
    let (attrs, _) = identity::attribute_tag(&h, root)?;
    if attrs & DIRECTORY == 0 || attrs & REPARSE_POINT != 0 {
        return Err(uncertain(root, "it is not a plain folder"));
    }
    let identity = identity::handle_identity(&h, root)?;
    let mut buf = vec![0u64; BUFFER / 8];
    let mut entries = Vec::new();
    let mut stored = 4usize;
    let mut class = FileIdExtdDirectoryRestartInfo;
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(uncertain(root, "the time budget is spent"));
        }
        let ok = unsafe { GetFileInformationByHandleEx(h.0, class, buf.as_mut_ptr().cast::<c_void>(), BUFFER as u32) };
        class = FileIdExtdDirectoryInfo;
        if ok == 0 {
            if unsafe { GetLastError() } == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(uncertain(root, &std::io::Error::last_os_error().to_string()));
        }
        let base = buf.as_ptr().cast::<u8>();
        let mut off = 0usize;
        loop {
            if off + size_of::<FILE_ID_EXTD_DIR_INFO>() > BUFFER {
                return Err(uncertain(root, "an entry runs past the buffer"));
            }
            unsafe {
                let p = base.add(off);
                let next: u32 = field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, NextEntryOffset));
                let bytes: u32 = field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, FileNameLength));
                let at = offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
                if off + at + bytes as usize > BUFFER {
                    return Err(uncertain(root, "a name runs past the buffer"));
                }
                let name = std::slice::from_raw_parts(p.add(at).cast::<u16>(), bytes as usize / 2);
                if name != [46] && name != [46, 46] {
                    // A name that is not valid UTF-16 stays opaque (empty): a
                    // lossy reading would stand for another entry.
                    let name = String::from_utf16(name).unwrap_or_default();
                    stored += ENTRY_BYTES + name.len().min(usize::from(u16::MAX));
                    if stored > max_bytes {
                        return Err(uncertain(root, "its reading is past the storage bound"));
                    }
                    entries.push(Entry {
                        id: field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, FileId)),
                        attrs: field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, FileAttributes)),
                        created: field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, CreationTime)),
                        written: field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, LastWriteTime)),
                        size: field(p, offset_of!(FILE_ID_EXTD_DIR_INFO, EndOfFile)),
                        name,
                    });
                }
                if next == 0 {
                    break;
                }
                off += next as usize;
            }
        }
    }
    Ok(Listing { identity, entries, bytes: stored })
}

/// Count, then per entry: FileId 16 B, attributes 4 B, creation 8 B, last write
/// 8 B, size 8 B, name length 2 B, name in UTF-8; all little-endian.
pub fn encode(entries: &[Entry]) -> Vec<u8> {
    let mut v = Vec::with_capacity(entries.len() * 64 + 4);
    v.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        v.extend_from_slice(&e.id);
        v.extend_from_slice(&e.attrs.to_le_bytes());
        v.extend_from_slice(&e.created.to_le_bytes());
        v.extend_from_slice(&e.written.to_le_bytes());
        v.extend_from_slice(&e.size.to_le_bytes());
        let name = &e.name.as_bytes()[..e.name.len().min(usize::from(u16::MAX))];
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(name);
    }
    v
}

/// `None` for a blob that [`encode`] did not produce.
pub fn decode(b: &[u8]) -> Option<Vec<Entry>> {
    let n = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let mut out = Vec::with_capacity(n.min(b.len() / 46));
    let mut o = 4usize;
    for _ in 0..n {
        let head = b.get(o..o + 46)?;
        let len = usize::from(u16::from_le_bytes(head[44..46].try_into().ok()?));
        let name = b.get(o + 46..o + 46 + len)?;
        out.push(Entry {
            id: head[..16].try_into().ok()?,
            attrs: u32::from_le_bytes(head[16..20].try_into().ok()?),
            created: i64::from_le_bytes(head[20..28].try_into().ok()?),
            written: i64::from_le_bytes(head[28..36].try_into().ok()?),
            size: i64::from_le_bytes(head[36..44].try_into().ok()?),
            name: String::from_utf8_lossy(name).into_owned(),
        });
        o += 46 + len;
    }
    (o == b.len()).then_some(out)
}

/// What the second reading shows beyond the first, in the order it was read.
#[derive(Debug, Default)]
pub struct Delta<'a> {
    /// Identities absent from the first reading.
    pub appeared: Vec<&'a Entry>,
    /// Same identity, other write time, size or attributes. A folder counts
    /// only by its attributes: the system copies its write time into the parent
    /// at its own pace, so that time says what happened below it, late or early.
    pub changed: Vec<&'a Entry>,
}

pub fn diff<'a>(before: &[Entry], after: &'a [Entry]) -> Delta<'a> {
    let known: HashMap<[u8; 16], &Entry> = before.iter().map(|e| (e.id, e)).collect();
    let mut delta = Delta::default();
    for e in after {
        match known.get(&e.id) {
            None => delta.appeared.push(e),
            Some(o) if o.attrs != e.attrs => delta.changed.push(e),
            Some(o) if e.attrs & DIRECTORY == 0 && (o.written != e.written || o.size != e.size) => delta.changed.push(e),
            Some(_) => {}
        }
    }
    delta
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path;
    use std::path::Path;

    fn wp(p: &Path) -> WinPath {
        path::normalize(p.to_str().unwrap(), Path::new(r"C:\")).unwrap()
    }

    fn temp() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap()
    }

    fn entry(id: u8, name: &str) -> Entry {
        Entry { id: [id; 16], attrs: 0x20, created: 5, written: 6, size: 7, name: name.to_string() }
    }

    #[test]
    fn a_listing_has_the_direct_children_only_with_their_attributes() {
        let d = temp();
        std::fs::create_dir_all(d.path().join("sub").join("deep")).unwrap();
        std::fs::write(d.path().join("f.txt"), "abc").unwrap();
        std::fs::write(d.path().join("sub").join("g.txt"), "x").unwrap();
        let l = list(&wp(d.path()), None, usize::MAX).unwrap();
        let mut names: Vec<&str> = l.entries.iter().map(|e| e.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["f.txt", "sub"]);
        let sub = l.entries.iter().find(|e| e.name == "sub").unwrap();
        let file = l.entries.iter().find(|e| e.name == "f.txt").unwrap();
        assert_eq!((sub.attrs & DIRECTORY != 0, file.attrs & DIRECTORY != 0, file.size), (true, false, 3));
        assert!(file.created > 0 && file.written > 0);
    }

    #[test]
    fn the_listing_identity_is_the_one_of_the_folder() {
        let d = temp();
        let root = wp(d.path());
        assert_eq!(list(&root, None, usize::MAX).unwrap().identity, identity::open(&root).unwrap().identity);
    }

    #[test]
    fn a_folder_of_several_buffers_is_listed_whole() {
        let d = temp();
        for i in 0..2000 {
            std::fs::write(d.path().join(format!("a-rather-long-file-name-to-fill-buffers-{i:05}.dat")), "").unwrap();
        }
        assert_eq!(list(&wp(d.path()), None, usize::MAX).unwrap().entries.len(), 2000);
    }

    #[test]
    fn an_empty_folder_lists_nothing() {
        let d = temp();
        assert!(list(&wp(d.path()), None, usize::MAX).unwrap().entries.is_empty());
    }

    #[test]
    fn a_junction_a_file_and_a_missing_folder_are_refused() {
        let d = temp();
        let target = d.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = d.path().join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap()
            .status;
        assert!(status.success());
        std::fs::write(d.path().join("f"), "").unwrap();
        assert!(list(&wp(&link), None, usize::MAX).is_err());
        assert!(list(&wp(&d.path().join("f")), None, usize::MAX).is_err());
        assert!(list(&wp(&d.path().join("absent")), None, usize::MAX).is_err());
    }

    #[test]
    fn a_deadline_already_past_is_an_error_and_not_a_partial_list() {
        let d = temp();
        std::fs::write(d.path().join("f"), "").unwrap();
        assert!(list(&wp(d.path()), Some(Instant::now()), usize::MAX).is_err());
    }

    #[test]
    fn a_listing_past_the_storage_bound_is_an_error_and_the_bound_counts_what_encode_makes() {
        let d = temp();
        for i in 0..50 {
            std::fs::write(d.path().join(format!("file-{i:03}.txt")), "").unwrap();
        }
        let whole = list(&wp(d.path()), None, usize::MAX).unwrap();
        assert_eq!(whole.bytes, encode(&whole.entries).len());
        assert!(list(&wp(d.path()), None, whole.bytes).is_ok());
        assert!(list(&wp(d.path()), None, whole.bytes - 1).is_err());
    }

    #[test]
    fn a_name_that_is_not_valid_utf16_stays_in_the_listing_as_an_opaque_entry() {
        use std::os::windows::ffi::OsStringExt;
        let d = temp();
        std::fs::write(d.path().join("kept.txt"), "").unwrap();
        let lone = std::ffi::OsString::from_wide(&[0x61, 0xD800, 0x62]);
        std::fs::write(d.path().join(lone), "").unwrap();
        let l = list(&wp(d.path()), None, usize::MAX).unwrap();
        assert_eq!(l.entries.len(), 2);
        let opaque: Vec<&Entry> = l.entries.iter().filter(|e| e.opaque()).collect();
        assert_eq!(opaque.len(), 1);
        assert_ne!(opaque[0].id, [0; 16]);
        assert!(l.entries.iter().any(|e| e.name == "kept.txt"));
        assert_eq!(decode(&encode(&l.entries)), Some(l.entries));
    }

    #[test]
    fn the_blob_comes_back_as_encoded() {
        let list = vec![entry(1, "a"), entry(2, "\u{e9}t\u{e9}-\u{65e5}\u{672c}"), entry(3, "")];
        assert_eq!(decode(&encode(&list)), Some(list));
        assert_eq!(decode(&encode(&[])), Some(Vec::new()));
    }

    #[test]
    fn a_damaged_blob_decodes_to_nothing() {
        let blob = encode(&[entry(1, "abc"), entry(2, "def")]);
        assert_eq!(decode(&blob[..blob.len() - 1]), None);
        let mut longer = blob.clone();
        longer.push(0);
        assert_eq!(decode(&longer), None);
        assert_eq!(decode(&[1, 0]), None);
    }

    #[test]
    fn the_diff_names_new_identities_and_changed_entries() {
        let before = vec![entry(1, "kept"), entry(2, "written"), entry(3, "grown"), entry(4, "attr"), entry(5, "gone")];
        let mut after = vec![entry(1, "kept"), entry(2, "written"), entry(3, "grown"), entry(4, "attr"), entry(9, "new")];
        after[1].written += 1;
        after[2].size += 1;
        after[3].attrs |= DIRECTORY;
        let d = diff(&before, &after);
        let names = |v: &[&Entry]| v.iter().map(|e| e.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&d.appeared), ["new"]);
        assert_eq!(names(&d.changed), ["written", "grown", "attr"]);
    }

    #[test]
    fn a_folder_child_changes_by_its_attributes_only() {
        let folder = |written: i64, attrs: u32| Entry { attrs, written, size: 0, ..entry(1, "d") };
        let before = vec![folder(1, DIRECTORY)];
        let later = vec![folder(2, DIRECTORY)];
        assert!(diff(&before, &later).changed.is_empty());
        let hidden = vec![folder(1, DIRECTORY | 0x2)];
        assert_eq!(diff(&before, &hidden).changed.len(), 1);
    }

    #[test]
    fn a_rename_keeps_the_identity_and_is_no_change() {
        let before = vec![entry(1, "old")];
        let after = vec![entry(1, "new")];
        let d = diff(&before, &after);
        assert!(d.appeared.is_empty() && d.changed.is_empty());
    }
}
