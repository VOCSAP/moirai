//! Which reparse points `moira rm` takes out of a tree before detaching it:
//! symbolic links and junctions, whatever they point at. Nothing is followed
//! or resolved; a volume mount point and every other tag stay refused.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::error::{escape, Code, MoiraError};
use crate::identity::{attribute_tag, open_handle, Handle};
use crate::path::WinPath;

pub const TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const TAG_SYMLINK: u32 = 0xA000_000C;

const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
const MAX_REPARSE_BUFFER: usize = 16 * 1024;
/// `REPARSE_DATA_BUFFER` header, then the four offsets and lengths of a mount point.
const HEADER: usize = 8;
const MOUNT_PATH_BUFFER: usize = 16;
const VOLUME_PREFIX: &str = r"\??\Volume{";

/// The substitute name of a mount-point reparse buffer. Every offset and length
/// is checked against the bytes the call returned.
pub fn mount_substitute_name(buf: &[u8]) -> Result<String, &'static str> {
    let u16_at = |o: usize| u16::from_le_bytes([buf[o], buf[o + 1]]) as usize;
    if buf.len() < MOUNT_PATH_BUFFER {
        return Err("reparse buffer shorter than its header");
    }
    if u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != TAG_MOUNT_POINT {
        return Err("reparse buffer is not a mount point");
    }
    let valid = buf.len().min(HEADER + u16_at(4));
    let (offset, len) = (u16_at(8), u16_at(10));
    let start = MOUNT_PATH_BUFFER + offset;
    let end = start.checked_add(len).ok_or("substitute name overflows")?;
    if end > valid {
        return Err("substitute name past the end of the reparse data");
    }
    if len % 2 != 0 {
        return Err("substitute name has an odd byte length");
    }
    let units: Vec<u16> = buf[start..end].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16(&units).map_err(|_| "substitute name is not valid UTF-16")
}

fn is_volume_name(substitute: &str) -> bool {
    substitute.len() >= VOLUME_PREFIX.len()
        && substitute.is_char_boundary(VOLUME_PREFIX.len())
        && substitute[..VOLUME_PREFIX.len()].eq_ignore_ascii_case(VOLUME_PREFIX)
}

/// Whether a mount-point reparse buffer is a folder junction, not a volume mount point.
fn mount_point_is_removable(buf: &[u8]) -> Result<bool, &'static str> {
    Ok(!is_volume_name(&mount_substitute_name(buf)?))
}

fn read_reparse(h: &Handle, p: &WinPath) -> Result<Vec<u8>, MoiraError> {
    let mut buf = vec![0u8; MAX_REPARSE_BUFFER];
    let mut got = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut got,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let why = std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32);
        return Err(MoiraError::new(Code::Io, format!("cannot read the link {}: {why}", escape(p.as_str()))));
    }
    buf.truncate(got as usize);
    Ok(buf)
}

/// Whether the reparse point behind `h`, of tag `tag`, is one `rm` removes.
/// An unreadable mount point is not.
pub(crate) fn is_removable(h: &Handle, p: &WinPath, tag: u32) -> Result<bool, MoiraError> {
    match tag {
        TAG_SYMLINK => Ok(true),
        TAG_MOUNT_POINT => {
            let buf = read_reparse(h, p)?;
            mount_point_is_removable(&buf).map_err(|why| {
                MoiraError::new(Code::Reparse, format!("{} has an unreadable junction target: {why}", escape(p.as_str())))
            })
        }
        _ => Ok(false),
    }
}

/// [`is_removable`] for an entry the walk reported with `walk_tag`, read again
/// from the object itself.
pub(crate) fn entry_is_removable(p: &WinPath, walk_tag: u32) -> Result<bool, MoiraError> {
    if walk_tag != TAG_SYMLINK && walk_tag != TAG_MOUNT_POINT {
        return Ok(false);
    }
    let h = open_handle(p, FILE_READ_ATTRIBUTES)?;
    let (attrs, tag) = attribute_tag(&h, p)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(false);
    }
    is_removable(&h, p, tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount_buffer(substitute: &str, print: &str) -> Vec<u8> {
        let units = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let (sub, pr) = (units(substitute), units(print));
        let mut data = Vec::new();
        data.extend(0u16.to_le_bytes());
        data.extend((sub.len() as u16).to_le_bytes());
        data.extend((sub.len() as u16).to_le_bytes());
        data.extend((pr.len() as u16).to_le_bytes());
        data.extend(&sub);
        data.extend(&pr);
        let mut buf = Vec::new();
        buf.extend(TAG_MOUNT_POINT.to_le_bytes());
        buf.extend((data.len() as u16).to_le_bytes());
        buf.extend(0u16.to_le_bytes());
        buf.extend(data);
        buf
    }

    #[test]
    fn a_folder_junction_is_read_and_is_not_a_volume() {
        let buf = mount_buffer(r"\??\C:\some\folder", r"C:\some\folder");
        assert_eq!(mount_substitute_name(&buf).unwrap(), r"\??\C:\some\folder");
        assert_eq!(mount_point_is_removable(&buf), Ok(true));
    }

    #[test]
    fn a_volume_mount_point_is_recognised_in_any_letter_case() {
        for s in [r"\??\Volume{01234567-89ab-cdef-0123-456789abcdef}\", r"\??\VOLUME{x}\"] {
            let buf = mount_buffer(s, "");
            assert_eq!(mount_point_is_removable(&buf), Ok(false), "{s}");
        }
    }

    #[test]
    fn a_name_longer_than_the_data_is_refused_not_read() {
        let mut buf = mount_buffer(r"\??\C:\x", "");
        buf[10] = 0xFF;
        assert!(mount_substitute_name(&buf).is_err());
        buf.truncate(10);
        assert!(mount_substitute_name(&buf).is_err());
    }

    #[test]
    fn an_offset_past_the_data_is_refused() {
        let mut buf = mount_buffer(r"\??\C:\x", "");
        buf[8] = 0xFF;
        buf[9] = 0xFF;
        assert!(mount_substitute_name(&buf).is_err());
    }

    #[test]
    fn a_buffer_of_another_tag_is_refused() {
        let mut buf = mount_buffer(r"\??\C:\x", "");
        buf[..4].copy_from_slice(&TAG_SYMLINK.to_le_bytes());
        assert!(mount_substitute_name(&buf).is_err());
    }

    #[test]
    fn an_odd_name_length_is_refused() {
        let mut buf = mount_buffer(r"\??\C:\x", "");
        buf[10] = 3;
        buf[11] = 0;
        assert!(mount_substitute_name(&buf).is_err());
    }

    #[test]
    fn only_symlink_and_mount_point_tags_can_be_removed_without_reading() {
        let dir = tempfile::tempdir().unwrap();
        let p = WinPath::from_trusted(dir.path().to_str().unwrap().trim_start_matches(r"\\?\").to_string());
        for tag in [0x9000_001Au32, 0xA000_001D, 0x8000_0017, 0xA000_0008, 0] {
            assert!(!entry_is_removable(&p, tag).unwrap(), "{tag:#x}");
        }
    }
}
