use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};

use windows_sys::Wdk::Storage::FileSystem::{FileFsDeviceInformation, NtQueryVolumeInformationFile};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ExtendedFileIdType, FileAttributeTagInfo, FileIdInfo,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
    OpenFileById, FILE_ATTRIBUTE_DIRECTORY, FILE_ID_128, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
    FileStandardInfo, FILE_STANDARD_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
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

    /// `None` unless `bytes` is exactly 24 bytes (a database BLOB).
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; 24]>::try_from(bytes).ok().map(Identity)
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
    open_handle_with(p, access, false)
}

fn open_handle_with(p: &WinPath, access: u32, follow: bool) -> Result<Handle, MoiraError> {
    let wide = to_wide(&p.to_extended());
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if !follow {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(os_error("open", p));
    }
    Ok(Handle(h))
}

/// The only place a `FILE_ID_INFO` becomes an `Identity`; a null FileId is refused.
fn identity_from_info(info: &FILE_ID_INFO, shown: &str) -> Result<Identity, MoiraError> {
    check_file_id(&info.FileId.Identifier, shown)?;
    Ok(Identity::new(info.VolumeSerialNumber, info.FileId.Identifier))
}

/// Identity of the object behind an open handle (serial and FileId).
pub(crate) fn handle_identity(h: &Handle, p: &WinPath) -> Result<Identity, MoiraError> {
    let info: FILE_ID_INFO = query(h, FileIdInfo, p)?;
    identity_from_info(&info, p.as_str())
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

/// Number of names of the file at `p`, read through a handle that must carry
/// the identity `expected`; a name being deleted is already not counted.
pub(crate) fn link_count(p: &WinPath, expected: &Identity) -> Result<u32, MoiraError> {
    let h = open_handle(p, FILE_READ_ATTRIBUTES)?;
    if handle_identity(&h, p)? != *expected {
        return Err(MoiraError::new(
            Code::Changed,
            format!("{} is not the object that was listed", escape(p.as_str())),
        ));
    }
    let info: FILE_STANDARD_INFO = query(&h, FileStandardInfo, p)?;
    Ok(info.NumberOfLinks)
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
    open_inner(p, false)
}

/// Opens a drive root and returns `None` when its volume is not NTFS on a fixed
/// local disk, by the same reading of the handle that [`open`] refuses on:
/// nothing on such a volume can be resolved, so its root needs no protection.
/// Virtual drives such as a cloud-sync mount report a fixed FAT32 volume. A
/// volume that fails any other check is an error.
pub fn open_if_fixed(root: &WinPath) -> Result<Option<Resolved>, MoiraError> {
    let h = open_handle(root, FILE_READ_ATTRIBUTES)?;
    let drive_type = drive_type_of_handle(&h, root)?;
    if drive_type != DRIVE_FIXED || FsKind::classify(&fs_name_of(&h, root)?, drive_type).is_none() {
        return Ok(None);
    }
    resolve_open(&h, root).map(Some)
}

/// Like [`open`] but follows a final reparse point: the identity and final path
/// are those of the object the link designates.
pub fn open_following(p: &WinPath) -> Result<Resolved, MoiraError> {
    open_inner(p, true)
}

fn open_inner(p: &WinPath, follow: bool) -> Result<Resolved, MoiraError> {
    let h = open_handle_with(p, FILE_READ_ATTRIBUTES, follow)?;
    resolve_open(&h, p)
}

/// Opens the object with this identity on the volume holding `volume_root`,
/// whatever its path is today. `None` when it is gone or the id is not valid
/// on that volume; any other failure is an error.
pub fn open_by_id(volume_root: &WinPath, id: &Identity) -> Result<Option<Resolved>, MoiraError> {
    let hint = open_handle(volume_root, FILE_READ_ATTRIBUTES)?;
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: ExtendedFileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            ExtendedFileId: FILE_ID_128 {
                Identifier: id.file_id(),
            },
        },
    };
    let h = unsafe {
        OpenFileById(
            hint.0,
            &desc,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let e = io::Error::last_os_error();
        if open_by_id_means_absent(e.raw_os_error()) {
            return Ok(None);
        }
        return Err(MoiraError::new(
            Code::Io,
            format!("cannot open an object by id on {}: {e}", escape(volume_root.as_str())),
        ));
    }
    let h = Handle(h);
    let resolved = resolve_open(&h, volume_root)?;
    Ok((resolved.identity == *id).then_some(resolved))
}

/// Not found (2), path not found (3) and invalid parameter (87, an id that
/// names nothing on the volume) mean the object is gone. Every other failure,
/// access denied included, is not proof of absence.
pub(crate) fn open_by_id_means_absent(os_error: Option<i32>) -> bool {
    matches!(os_error, Some(2) | Some(3) | Some(87))
}

/// Everything known about an open object. `p` only appears in messages and in
/// the trailing-separator rule.
fn resolve_open(h: &Handle, p: &WinPath) -> Result<Resolved, MoiraError> {
    let final_str = final_path_of(h, p)?;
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

    let fs = read_volume(h, p)?;

    let identity = handle_identity(h, p)?;
    let (attrs, tag) = attribute_tag(h, p)?;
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

/// Reads the real volume of an open object (file system name and device
/// characteristics, both from the handle) and applies [`volume_decision`].
fn read_volume(h: &Handle, p: &WinPath) -> Result<FsKind, MoiraError> {
    let drive_type = drive_type_of_handle(h, p)?;
    let fs_name = fs_name_of(h, p)?;
    volume_decision(p, &fs_name, drive_type)
}

const FILE_DEVICE_CD_ROM: u32 = 2;
const FILE_DEVICE_DISK: u32 = 7;
const FILE_DEVICE_NETWORK_FILE_SYSTEM: u32 = 0x14;
const FILE_DEVICE_DVD: u32 = 0x33;
const FILE_REMOVABLE_MEDIA: u32 = 0x01;
const FILE_FLOPPY_DISKETTE: u32 = 0x04;
const FILE_REMOTE_DEVICE: u32 = 0x10;
const FILE_VIRTUAL_VOLUME: u32 = 0x40;

const DRIVE_UNKNOWN: u32 = 0;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// `FILE_FS_DEVICE_INFORMATION`.
#[repr(C)]
struct DeviceInformation {
    device_type: u32,
    characteristics: u32,
}

/// The `GetDriveTypeW` numbering for a volume's device type and
/// characteristics. Only a local disk with none of the removable, remote or
/// virtual characteristics is [`DRIVE_FIXED`]; anything unrecognised is not.
fn drive_type_of(device_type: u32, characteristics: u32) -> u32 {
    if device_type == FILE_DEVICE_NETWORK_FILE_SYSTEM || characteristics & FILE_REMOTE_DEVICE != 0 {
        DRIVE_REMOTE
    } else if device_type == FILE_DEVICE_CD_ROM || device_type == FILE_DEVICE_DVD {
        DRIVE_CDROM
    } else if device_type != FILE_DEVICE_DISK {
        DRIVE_UNKNOWN
    } else if characteristics & (FILE_REMOVABLE_MEDIA | FILE_FLOPPY_DISKETTE) != 0 {
        DRIVE_REMOVABLE
    } else if characteristics & FILE_VIRTUAL_VOLUME != 0 {
        DRIVE_RAMDISK
    } else {
        DRIVE_FIXED
    }
}

/// Drive type of the volume holding an open object, read from the handle: no
/// path is resolved, so a subst drive or a folder mount reports the volume
/// that really holds the object.
fn drive_type_of_handle(h: &Handle, p: &WinPath) -> Result<u32, MoiraError> {
    let mut info = DeviceInformation { device_type: 0, characteristics: 0 };
    let mut status_block: IO_STATUS_BLOCK = unsafe { zeroed() };
    let status = unsafe {
        NtQueryVolumeInformationFile(
            h.0,
            &mut status_block,
            &mut info as *mut DeviceInformation as *mut c_void,
            size_of::<DeviceInformation>() as u32,
            FileFsDeviceInformation,
        )
    };
    if status < 0 {
        return Err(MoiraError::new(
            Code::Io,
            format!("cannot read the device of the volume of {}: status {:#010x}", escape(p.as_str()), status as u32),
        ));
    }
    Ok(drive_type_of(info.device_type, info.characteristics))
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

    fn info(serial: u64, fid: [u8; 16]) -> FILE_ID_INFO {
        FILE_ID_INFO {
            VolumeSerialNumber: serial,
            FileId: windows_sys::Win32::Storage::FileSystem::FILE_ID_128 { Identifier: fid },
        }
    }

    #[test]
    fn identity_conversion_refuses_a_null_file_id_and_keeps_a_large_serial() {
        let e = identity_from_info(&info(7, [0; 16]), "E:\\x").unwrap_err();
        assert_eq!(e.code(), Code::Fs);
        let mut fid = [0u8; 16];
        fid[3] = 1;
        let id = identity_from_info(&info(0xC0C4_D9BF_C4D9_B7BC, fid), "E:\\x").unwrap();
        assert_eq!(id.volume_serial(), 0xC0C4_D9BF_C4D9_B7BC);
        assert_eq!(id.file_id(), fid);
    }

    /// Fails if `link_count` stops comparing the handle's identity with the expected one.
    #[test]
    fn link_count_reads_every_name_and_refuses_a_handle_of_another_object() {
        let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let at = |name: &str| {
            crate::path::normalize(dir.path().join(name).to_str().unwrap(), std::path::Path::new(r"C:\")).unwrap()
        };
        std::fs::write(dir.path().join("a.txt"), "a").unwrap();
        std::fs::write(dir.path().join("b.txt"), "b").unwrap();
        std::fs::hard_link(dir.path().join("a.txt"), dir.path().join("a2.txt")).unwrap();
        let (a, a2, b) = (at("a.txt"), at("a2.txt"), at("b.txt"));
        let id_a = open(&a).unwrap().identity;
        assert_eq!(link_count(&a, &id_a).unwrap(), 2);
        assert_eq!(link_count(&a2, &id_a).unwrap(), 2);
        assert_eq!(link_count(&b, &open(&b).unwrap().identity).unwrap(), 1);
        assert_eq!(link_count(&b, &id_a).unwrap_err().code(), Code::Changed);
    }

    #[test]
    fn real_volume_is_read_as_ntfs_on_a_fixed_drive() {
        let dir = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let p = crate::path::normalize(dir.path().to_str().unwrap(), std::path::Path::new(r"C:\")).unwrap();
        let h = open_handle(&p, FILE_READ_ATTRIBUTES).unwrap();
        assert_eq!(read_volume(&h, &p).unwrap(), FsKind::Ntfs);
    }

    #[test]
    fn only_a_local_disk_without_removable_remote_or_virtual_characteristics_is_fixed() {
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, 0), DRIVE_FIXED);
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, 0x20), DRIVE_FIXED, "an unrelated characteristic");
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, FILE_REMOVABLE_MEDIA), DRIVE_REMOVABLE);
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, FILE_REMOVABLE_MEDIA | FILE_FLOPPY_DISKETTE), DRIVE_REMOVABLE);
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, FILE_REMOTE_DEVICE), DRIVE_REMOTE);
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, FILE_REMOVABLE_MEDIA | FILE_REMOTE_DEVICE), DRIVE_REMOTE);
        assert_eq!(drive_type_of(FILE_DEVICE_NETWORK_FILE_SYSTEM, 0), DRIVE_REMOTE);
        assert_eq!(drive_type_of(FILE_DEVICE_DISK, FILE_VIRTUAL_VOLUME), DRIVE_RAMDISK);
        assert_eq!(drive_type_of(FILE_DEVICE_CD_ROM, 0), DRIVE_CDROM);
        assert_eq!(drive_type_of(FILE_DEVICE_DVD, FILE_REMOVABLE_MEDIA), DRIVE_CDROM);
        for other in [0, 1, 3, 8, 0x22, 0x1234] {
            assert_eq!(drive_type_of(other, 0), DRIVE_UNKNOWN, "device type {other}");
        }
        for (device, characteristics) in [
            (FILE_DEVICE_DISK, FILE_REMOVABLE_MEDIA),
            (FILE_DEVICE_DISK, FILE_REMOTE_DEVICE),
            (FILE_DEVICE_DISK, FILE_VIRTUAL_VOLUME),
            (FILE_DEVICE_CD_ROM, 0),
            (FILE_DEVICE_NETWORK_FILE_SYSTEM, 0),
            (0x1234, 0),
        ] {
            let drive = drive_type_of(device, characteristics);
            let e = volume_decision(&WinPath::from_trusted(r"E:\x".to_string()), "NTFS", drive).unwrap_err();
            assert_eq!(e.code(), Code::Fs, "{device} {characteristics}");
        }
    }

    #[test]
    fn handle_based_drive_verdict_equals_the_mount_point_verdict_on_every_drive() {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumePathNameW};

        // `Some(true)` when both readings agree, `None` when the path cannot be compared.
        let agree = |p: &WinPath| -> Option<bool> {
            let wide = to_wide(&p.to_extended());
            let mut mount = vec![0u16; 1024];
            // A subst drive has no mount point of this form; it is not comparable.
            if unsafe { GetVolumePathNameW(wide.as_ptr(), mount.as_mut_ptr(), mount.len() as u32) } == 0 {
                return None;
            }
            let old = unsafe { GetDriveTypeW(mount.as_ptr()) };
            // A path that cannot be opened (no medium, offline share) is refused either way.
            let h = open_handle(p, FILE_READ_ATTRIBUTES).ok()?;
            let new = drive_type_of_handle(&h, p).unwrap();
            assert_eq!(new == DRIVE_FIXED, old == DRIVE_FIXED, "{p}: handle {new}, mount point {old}");
            Some(true)
        };
        let drives = unsafe { GetLogicalDrives() };
        let (mut roots, mut files) = (0, 0);
        for letter in 'A'..='Z' {
            if drives & (1u32 << (letter as u8 - b'A')) == 0 {
                continue;
            }
            let root = WinPath::from_root(letter);
            roots += usize::from(agree(&root).is_some());
            // The system holds some root files (pagefile.sys, DumpStack.log.tmp) open without sharing: skip to one that opens.
            let first_file = std::fs::read_dir(root.to_extended()).ok().and_then(|d| {
                d.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).find_map(|f| {
                    let p = WinPath::from_trusted(format!("{letter}:\\{}", f.file_name().to_string_lossy()));
                    agree(&p)
                })
            });
            files += usize::from(first_file.is_some());
        }
        // A drive root may hold no file anyone can open (a CI runner's drives): a file of this crate is one.
        let manifest = crate::path::normalize(concat!(env!("CARGO_MANIFEST_DIR"), r"\Cargo.toml"), std::path::Path::new(r"C:\")).unwrap();
        files += usize::from(agree(&manifest).is_some());
        assert!(roots > 0 && files > 0, "roots compared {roots}, files compared {files}");
    }

    #[test]
    fn only_not_found_and_invalid_id_count_as_absence() {
        for gone in [2, 3, 87] {
            assert!(open_by_id_means_absent(Some(gone)), "{gone}");
        }
        for other in [1, 5, 32, 1117, 1314] {
            assert!(!open_by_id_means_absent(Some(other)), "{other}");
        }
        assert!(!open_by_id_means_absent(None));
    }

    #[test]
    fn from_slice_accepts_exactly_24_bytes() {
        let id = Identity::new(1, [2; 16]);
        assert_eq!(Identity::from_slice(&id.to_bytes()), Some(id));
        assert_eq!(Identity::from_slice(&[0u8; 23]), None);
        assert_eq!(Identity::from_slice(&[0u8; 25]), None);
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
