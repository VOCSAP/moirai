use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, FileIdInfo, GetDriveTypeW, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, GetVolumePathNameW,
    FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
};

use crate::error::{escape, Code, MoiraError};
use crate::path::WinPath;

const DRIVE_FIXED: u32 = 3;

/// Volume serial (big-endian) followed by the 16-byte FileId. One byte layout
/// everywhere, so a serial above `i64::MAX` never needs a signed conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identity([u8; 24]);

impl Identity {
    pub fn new(volume_serial: u64, file_id: [u8; 16]) -> Self {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&volume_serial.to_be_bytes());
        b[8..].copy_from_slice(&file_id);
        Identity(b)
    }

    pub fn to_bytes(&self) -> [u8; 24] {
        self.0
    }

    pub fn from_bytes(bytes: [u8; 24]) -> Self {
        Identity(bytes)
    }

    pub fn volume_serial(&self) -> u64 {
        u64::from_be_bytes(self.0[..8].try_into().expect("8 bytes"))
    }

    pub fn file_id(&self) -> [u8; 16] {
        self.0[8..].try_into().expect("16 bytes")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ntfs,
}

impl FsKind {
    /// Only NTFS on a fixed drive has stable FileIds; FAT derives them from the
    /// directory-entry position, which a deleted-then-recreated name can reuse.
    pub fn classify(fs_name: &str, drive_type: u32) -> Option<FsKind> {
        if fs_name == "NTFS" && drive_type == DRIVE_FIXED {
            Some(FsKind::Ntfs)
        } else {
            None
        }
    }
}

/// The single place where a volume is accepted or refused `MOIRA-E-FS`.
fn volume_decision(p: &WinPath, fs_name: &str, drive_type: u32) -> Result<FsKind, MoiraError> {
    FsKind::classify(fs_name, drive_type).ok_or_else(|| {
        MoiraError::new(
            Code::Fs,
            format!(
                "{} is on a volume that is not NTFS on a fixed drive (file system {}, drive type {}); object identity is unreliable there",
                escape(p.as_str()),
                escape(fs_name),
                drive_type
            ),
        )
    })
}

/// A null FileId means the volume gives no stable object identity.
pub(crate) fn check_file_id(file_id: &[u8; 16], shown: &str) -> Result<(), MoiraError> {
    if file_id.iter().all(|&b| b == 0) {
        return Err(MoiraError::new(
            Code::Fs,
            format!("{} has a null file id; its volume provides no stable object identity", escape(shown)),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub identity: Identity,
    /// The name the object was opened under, resolved through any directory
    /// links on the way (`\\?\<drive>:\` form stripped of its prefix).
    pub final_path: WinPath,
    pub kind: Kind,
    pub reparse_tag: Option<u32>,
    pub fs: FsKind,
}

pub(crate) struct Handle(pub(crate) HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn os_error(what: &str, p: &WinPath) -> MoiraError {
    MoiraError::new(
        Code::Io,
        format!("cannot {what} {}: {}", escape(p.as_str()), io::Error::last_os_error()),
    )
}

/// Opens without following a final reparse point, sharing read, write and delete.
pub(crate) fn open_handle(p: &WinPath, access: u32) -> Result<Handle, MoiraError> {
    let wide = to_wide(&p.to_extended());
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(os_error("open", p));
    }
    Ok(Handle(h))
}

/// Identity of the object behind an open handle (serial and FileId), refusing a null FileId.
pub(crate) fn handle_identity(h: &Handle, p: &WinPath) -> Result<Identity, MoiraError> {
    let id: FILE_ID_INFO = query(h, FileIdInfo, p)?;
    check_file_id(&id.FileId.Identifier, p.as_str())?;
    Ok(Identity::new(id.VolumeSerialNumber, id.FileId.Identifier))
}

fn query<T>(h: &Handle, class: i32, p: &WinPath) -> Result<T, MoiraError> {
    let mut v: T = unsafe { zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(h.0, class, &mut v as *mut T as *mut c_void, size_of::<T>() as u32)
    };
    if ok == 0 {
        return Err(os_error("query", p));
    }
    Ok(v)
}

/// `(file attributes, reparse tag)`; the tag is 0 when the attribute is clear.
pub(crate) fn attribute_tag(h: &Handle, p: &WinPath) -> Result<(u32, u32), MoiraError> {
    let t: FILE_ATTRIBUTE_TAG_INFO = query(h, FileAttributeTagInfo, p)?;
    Ok((t.FileAttributes, t.ReparseTag))
}

pub(crate) fn final_path_of(h: &Handle, p: &WinPath) -> Result<String, MoiraError> {
    let mut buf = vec![0u16; 512];
    loop {
        let n = unsafe {
            GetFinalPathNameByHandleW(
                h.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } as usize;
        if n == 0 {
            return Err(os_error("resolve final path of", p));
        }
        if n < buf.len() {
            return String::from_utf16(&buf[..n]).map_err(|_| {
                MoiraError::new(
                    Code::Io,
                    format!("final path of {} is not valid UTF-16", escape(p.as_str())),
                )
            });
        }
        buf.resize(n + 1, 0);
    }
}

/// Accepts only `\\?\<letter>:\...`; UNC, Volume GUID and device forms are refused.
pub(crate) fn parse_final(s: &str) -> Option<WinPath> {
    let rest = s.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' || (b.len() > 2 && b[2] != b'\\') {
        return None;
    }
    let tail = rest.get(3..).unwrap_or("");
    let tail = tail.trim_end_matches('\\');
    Some(WinPath::from_trusted(format!(
        "{}:\\{}",
        (b[0] as char).to_ascii_uppercase(),
        tail
    )))
}

fn fs_name_of(h: &Handle, p: &WinPath) -> Result<String, MoiraError> {
    let mut name = [0u16; 261];
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            h.0,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if ok == 0 {
        return Err(os_error("read the volume of", p));
    }
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    Ok(String::from_utf16_lossy(&name[..len]))
}

/// Opens `p` without following a final reparse point and returns its physical
/// identity. Refuses `MOIRA-E-FS` anything outside NTFS on a fixed drive.
pub fn open(p: &WinPath) -> Result<Resolved, MoiraError> {
    let h = open_handle(p, FILE_READ_ATTRIBUTES)?;

    let final_str = final_path_of(&h, p)?;
    let final_path = parse_final(&final_str).ok_or_else(|| {
        MoiraError::new(
            Code::Fs,
            format!(
                "{} resolves to {}, which is not a local drive-letter path (UNC, Volume GUID and device paths are not supported)",
                escape(p.as_str()),
                escape(&final_str)
            ),
        )
    })?;

    let mount = mount_point_of(&final_path, p)?;
    let drive_type = unsafe { GetDriveTypeW(mount.as_ptr()) };
    let fs_name = fs_name_of(&h, p)?;
    let fs = volume_decision(p, &fs_name, drive_type)?;

    let identity = handle_identity(&h, p)?;
    let (attrs, tag) = attribute_tag(&h, p)?;
    let reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let kind = if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Kind::Directory
    } else {
        Kind::File
    };
    if p.requires_directory() && kind != Kind::Directory {
        return Err(MoiraError::new(
            Code::Path,
            format!("{} ends with a separator but is not a directory", escape(p.as_str())),
        ));
    }

    Ok(Resolved {
        identity,
        final_path,
        kind,
        reparse_tag: reparse.then_some(tag),
        fs,
    })
}

/// NUL-terminated mount point of the volume holding `final_path`, which is the
/// drive root or a folder where a volume is mounted.
fn mount_point_of(final_path: &WinPath, p: &WinPath) -> Result<Vec<u16>, MoiraError> {
    let wide = to_wide(&final_path.to_extended());
    let mut buf = vec![0u16; 1024];
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        return Err(os_error("find the volume mount point of", p));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len() - 1);
    buf.truncate(len + 1);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_above_i64_max_round_trips_through_24_bytes() {
        let serial = 0xC0C4_D9BF_C4D9_B7BCu64;
        assert!(serial > i64::MAX as u64);
        let mut fid = [0u8; 16];
        fid[0] = 0x55;
        fid[15] = 0xAB;
        let id = Identity::new(serial, fid);
        let back = Identity::from_bytes(id.to_bytes());
        assert_eq!(back, id);
        assert_eq!(back.volume_serial(), serial);
        assert_eq!(back.file_id(), fid);
        assert_eq!(id.to_bytes()[..8], serial.to_be_bytes());
    }

    #[test]
    fn only_ntfs_on_a_fixed_drive_is_accepted() {
        assert_eq!(FsKind::classify("NTFS", 3), Some(FsKind::Ntfs));
        assert_eq!(FsKind::classify("FAT32", 3), None);
        assert_eq!(FsKind::classify("exFAT", 3), None);
        assert_eq!(FsKind::classify("ReFS", 3), None);
        assert_eq!(FsKind::classify("NTFS", 2), None);
        assert_eq!(FsKind::classify("NTFS", 4), None);
    }

    #[test]
    fn volume_decision_refuses_other_volumes_with_the_fs_code() {
        let p = WinPath::from_trusted(r"E:\x".to_string());
        for (name, drive) in [("FAT32", 3), ("exFAT", 3), ("ReFS", 3), ("NTFS", 2), ("NTFS", 4), ("NTFS", 1)] {
            let e = volume_decision(&p, name, drive).unwrap_err();
            assert_eq!(e.code(), Code::Fs, "{name} {drive}");
        }
        assert_eq!(volume_decision(&p, "NTFS", 3).unwrap(), FsKind::Ntfs);
    }

    #[test]
    fn null_file_id_is_refused_with_the_fs_code() {
        let e = check_file_id(&[0u8; 16], "E:\\x").unwrap_err();
        assert_eq!(e.code(), Code::Fs);
        let mut one = [0u8; 16];
        one[9] = 1;
        check_file_id(&one, "E:\\x").unwrap();
    }

    #[test]
    fn final_path_parser_accepts_only_drive_letter_forms() {
        assert_eq!(parse_final(r"\\?\c:\a\b").unwrap().to_string(), r"C:\a\b");
        assert_eq!(parse_final(r"\\?\C:\").unwrap().to_string(), r"C:\");
        assert!(parse_final(r"\\?\UNC\server\share\x").is_none());
        assert!(parse_final(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\x").is_none());
        assert!(parse_final(r"\\.\C:\x").is_none());
        assert!(parse_final(r"C:\x").is_none());
    }
}
