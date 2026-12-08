use std::ffi::c_void;
use std::io;
use std::mem::offset_of;

use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Storage::FileSystem::{
    FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, GetFileInformationByHandleEx,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
};

use crate::error::{escape, Code, MoiraError};
use crate::identity::{
    attribute_tag, check_file_id, handle_identity, open_handle, os_error, Handle, Identity, Kind, Resolved,
};
use crate::path::WinPath;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_entries: usize,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: 100_000,
            max_depth: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub path: WinPath,
    pub identity: Identity,
    pub kind: Kind,
    pub attributes: u32,
    /// FILETIME: 100 ns ticks since 1601-01-01 UTC.
    pub created: i64,
    pub reparse_tag: Option<u32>,
    /// 1 for a direct child of the root.
    pub depth: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Raw {
    pub(crate) name: String,
    pub(crate) file_id: i64,
    pub(crate) attributes: u32,
    created: i64,
    ea_size: u32,
}

const BUFFER_BYTES: usize = 64 * 1024;

/// Lists every descendant of `root`, never entering a reparse point (it is
/// reported as an entry with its tag). The root itself is not yielded.
/// `MOIRA-E-TOO-LARGE` past either limit, checked as records arrive so memory
/// stays bounded; `MOIRA-E-REPARSE` if the root is a link; `MOIRA-E-CHANGED`
/// if a directory reopened by path differs from the object that was listed.
pub fn walk(root: &Resolved, limits: &Limits) -> Result<Vec<Entry>, MoiraError> {
    if root.reparse_tag.is_some() {
        return Err(MoiraError::new(
            Code::Reparse,
            format!("{} is a reparse point; it is never walked", escape(root.final_path.as_str())),
        ));
    }
    let mut out: Vec<Entry> = Vec::new();
    if root.kind != Kind::Directory {
        return Ok(out);
    }
    let volume = root.identity.volume_serial();
    let mut stack = vec![(root.final_path.clone(), 0usize, root.identity)];

    while let Some((dir, depth, expected)) = stack.pop() {
        let child_depth = depth + 1;
        list_dir(&dir, &expected, &mut |raw| {
            if child_depth > limits.max_depth {
                return Err(too_large(&root.final_path, format!("deeper than {} levels", limits.max_depth)));
            }
            if out.len() >= limits.max_entries {
                return Err(too_large(&root.final_path, format!("more than {} entries", limits.max_entries)));
            }
            let path = dir.join_trusted(&raw.name);
            let is_reparse = raw.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
            let is_dir = raw.attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
            let identity = entry_identity(volume, raw.file_id, &path)?;
            out.push(Entry {
                path: path.clone(),
                identity,
                kind: if is_dir { Kind::Directory } else { Kind::File },
                attributes: raw.attributes,
                created: raw.created,
                reparse_tag: is_reparse.then_some(raw.ea_size),
                depth: child_depth,
            });
            if is_dir && !is_reparse {
                stack.push((path, child_depth, identity));
            }
            Ok(())
        })?;
    }
    Ok(out)
}

/// NTFS FileIds are 64 bit, stored little-endian in the low half of FILE_ID_128.
/// The only place a listing record becomes an `Identity`; a null id is refused.
fn entry_identity(volume: u64, file_id: i64, path: &WinPath) -> Result<Identity, MoiraError> {
    let mut fid = [0u8; 16];
    fid[..8].copy_from_slice(&file_id.to_le_bytes());
    check_file_id(&fid, path.as_str())?;
    Ok(Identity::new(volume, fid))
}

fn too_large(root: &WinPath, what: String) -> MoiraError {
    MoiraError::new(Code::TooLarge, format!("tree under {} is too large: {what}", escape(root.as_str())))
}

/// Opens `dir`, requires it to be `expected` and not a reparse point, then
/// hands each entry to `each` one buffer at a time.
fn list_dir(
    dir: &WinPath,
    expected: &Identity,
    each: &mut dyn FnMut(Raw) -> Result<(), MoiraError>,
) -> Result<(), MoiraError> {
    let h = open_handle(dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)?;
    let (attrs, tag) = attribute_tag(&h, dir)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(MoiraError::new(
            Code::Reparse,
            format!("{} became a reparse point (tag {:#010x}) during the walk", escape(dir.as_str()), tag),
        ));
    }
    if handle_identity(&h, dir)? != *expected {
        return Err(MoiraError::new(
            Code::Changed,
            format!("{} is not the directory that was being walked; it was replaced during the walk", escape(dir.as_str())),
        ));
    }

    list_handle(&h, dir, each)
}

/// Hands each entry of the directory behind `h` to `each`, one buffer at a
/// time. `dir` only appears in messages.
pub(crate) fn list_handle(
    h: &Handle,
    dir: &WinPath,
    each: &mut dyn FnMut(Raw) -> Result<(), MoiraError>,
) -> Result<(), MoiraError> {
    // u64 elements give the 8-byte alignment the records require.
    let mut buf = vec![0u64; BUFFER_BYTES / 8];
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(h.0, class, buf.as_mut_ptr() as *mut c_void, BUFFER_BYTES as u32)
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                return Ok(());
            }
            return Err(os_error("list", dir));
        }
        class = FileIdBothDirectoryInfo;

        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, BUFFER_BYTES) };
        let batch = parse_buffer(bytes).map_err(|why| {
            MoiraError::new(Code::Io, format!("malformed listing of {}: {why}", escape(dir.as_str())))
        })?;
        for raw in batch {
            if raw.name != "." && raw.name != ".." {
                each(raw)?;
            }
        }
    }
}

/// Decodes the FILE_ID_BOTH_DIR_INFO records of one listing buffer. The API
/// does not report the filled length, so every offset and length is checked
/// against the whole buffer before it is used.
fn parse_buffer(buf: &[u8]) -> Result<Vec<Raw>, &'static str> {
    const NAME: usize = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
    let u32_at = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().expect("4 bytes"));
    let i64_at = |o: usize| i64::from_le_bytes(buf[o..o + 8].try_into().expect("8 bytes"));

    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        match off.checked_add(NAME) {
            Some(end) if end <= buf.len() => {}
            _ => return Err("record header past the end of the buffer"),
        }
        let next = u32_at(off + offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset)) as usize;
        let name_len = u32_at(off + offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength)) as usize;
        let name_end = match (off + NAME).checked_add(name_len) {
            Some(end) if end <= buf.len() => end,
            _ => return Err("file name past the end of the buffer"),
        };
        if name_len == 0 {
            return Err("file name is empty");
        }
        if !name_len.is_multiple_of(2) {
            return Err("file name has an odd byte length");
        }
        let units: Vec<u16> = buf[off + NAME..name_end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let name = String::from_utf16(&units).map_err(|_| "file name is not valid UTF-16")?;
        out.push(Raw {
            name,
            file_id: i64_at(off + offset_of!(FILE_ID_BOTH_DIR_INFO, FileId)),
            attributes: u32_at(off + offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes)),
            created: i64_at(off + offset_of!(FILE_ID_BOTH_DIR_INFO, CreationTime)),
            ea_size: u32_at(off + offset_of!(FILE_ID_BOTH_DIR_INFO, EaSize)),
        });
        if next == 0 {
            return Ok(out);
        }
        if next < NAME {
            return Err("next record offset overlaps the current record");
        }
        off = off.checked_add(next).ok_or("next record offset overflows")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: usize = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);

    fn record(name: &str, next: u32, file_id: i64) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut r = vec![0u8; NAME + units.len()];
        let put = |r: &mut Vec<u8>, o: usize, v: &[u8]| r[o..o + v.len()].copy_from_slice(v);
        put(&mut r, offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset), &next.to_le_bytes());
        put(&mut r, offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength), &(units.len() as u32).to_le_bytes());
        put(&mut r, offset_of!(FILE_ID_BOTH_DIR_INFO, FileId), &file_id.to_le_bytes());
        put(&mut r, NAME, &units);
        r
    }

    #[test]
    fn well_formed_records_are_decoded_in_order() {
        let first = record("ab", 0, 7);
        let mut buf = record("ab", first.len() as u32, 7);
        buf.extend(record("c", 0, 9));
        buf.resize(buf.len() + 64, 0);
        let got = parse_buffer(&buf).unwrap();
        assert_eq!(got.iter().map(|r| (r.name.as_str(), r.file_id)).collect::<Vec<_>>(), [("ab", 7), ("c", 9)]);
    }

    #[test]
    fn next_offset_past_the_buffer_is_an_error_not_a_read() {
        let buf = record("ab", 1_000_000, 7);
        assert!(parse_buffer(&buf).is_err());
        let mut buf = record("ab", u32::MAX, 7);
        buf.resize(256, 0);
        assert!(parse_buffer(&buf).is_err());
    }

    #[test]
    fn next_offset_that_goes_backwards_or_overlaps_is_an_error() {
        let mut buf = record("ab", 4, 7);
        buf.resize(256, 0);
        assert!(parse_buffer(&buf).is_err());
    }

    fn set_name_len(buf: &mut [u8], len: u32) {
        let o = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
        buf[o..o + 4].copy_from_slice(&len.to_le_bytes());
    }

    #[test]
    fn even_name_length_past_the_buffer_is_refused_as_out_of_bounds() {
        let mut buf = record("ab", 0, 7);
        set_name_len(&mut buf, 4096);
        assert_eq!(parse_buffer(&buf).unwrap_err(), "file name past the end of the buffer");
    }

    #[test]
    fn odd_name_length_inside_the_buffer_is_refused_as_odd() {
        let mut buf = record("abcd", 0, 7);
        set_name_len(&mut buf, 3);
        assert_eq!(parse_buffer(&buf).unwrap_err(), "file name has an odd byte length");
    }

    #[test]
    fn empty_name_is_refused() {
        let mut buf = record("ab", 0, 7);
        set_name_len(&mut buf, 0);
        assert_eq!(parse_buffer(&buf).unwrap_err(), "file name is empty");
    }

    #[test]
    fn null_file_id_in_a_record_is_refused_with_the_fs_code() {
        let p = WinPath::from_trusted(r"C:\d\f".to_string());
        assert_eq!(entry_identity(1, 0, &p).unwrap_err().code(), Code::Fs);
        let id = entry_identity(0xC0C4_D9BF_C4D9_B7BC, 5, &p).unwrap();
        assert_eq!(id.volume_serial(), 0xC0C4_D9BF_C4D9_B7BC);
        assert_eq!(id.file_id()[0], 5);
    }

    #[test]
    fn truncated_header_is_an_error() {
        assert!(parse_buffer(&[0u8; 8]).is_err());
    }

    fn resolve(p: &std::path::Path) -> Resolved {
        let n = crate::path::normalize(p.to_str().unwrap(), std::path::Path::new(r"C:\")).unwrap();
        crate::identity::open(&n).unwrap()
    }

    #[test]
    fn directory_that_is_not_the_expected_object_is_reported_as_changed() {
        let base = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let a = base.path().join("a");
        let b = base.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let ra = resolve(&a);
        let rb = resolve(&b);

        let err = list_dir(&ra.final_path, &rb.identity, &mut |_| Ok(())).unwrap_err();
        assert_eq!(err.code(), Code::Changed, "{err}");
        list_dir(&ra.final_path, &ra.identity, &mut |_| Ok(())).unwrap();
    }

    #[test]
    fn listing_stops_as_soon_as_the_callback_refuses() {
        let base = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let dir = base.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        for i in 0..10 {
            std::fs::write(dir.join(format!("f{i}")), b"").unwrap();
        }
        let r = resolve(&dir);
        let mut seen = 0;
        let err = list_dir(&r.final_path, &r.identity, &mut |_| {
            seen += 1;
            if seen == 3 {
                Err(MoiraError::new(Code::TooLarge, "stop"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(err.code(), Code::TooLarge);
        assert_eq!(seen, 3);
    }
}
