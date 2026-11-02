//! The trash of a volume, and the commands that read or restore it.

use std::ffi::c_void;
use std::io::{ErrorKind, Write};
use std::mem::{offset_of, size_of};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    NtCreateFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, UNICODE_STRING};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorControl, GetTokenInformation, TokenUser,
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileBasicInfo, GetFileInformationByHandleEx, SetFileInformationByHandle, DELETE, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::ancestry;
use crate::cli::{open_for_reading, started, Context, Failure};
use crate::confirm::Action;
use crate::detach;
use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Handle, Identity, Kind, Resolved};
use crate::input_chain;
use crate::path::{self, WinPath};
use crate::protect::{ProtectSet, ProtectedKind, TRASH_NAME};
use crate::registry::{Registry, TrashRow, TrashState};
use crate::render::{iso_utc, json_str, mask_session_scope};
use crate::rm;
use crate::scope;

/// A folder detached by `rm` that has no trash waits under this name beside its original place.
pub(crate) const DETACHED_PREFIX: &str = ".moira-del-";

const SUBJECT: &str = "trash restore";
const SDDL_REVISION_1: u32 = 1;

/// Where the trash of a volume lives, and what is known about it.
#[derive(Debug, Clone)]
pub struct Site {
    pub path: WinPath,
    /// The identity of the folder when it exists and is the registered one.
    pub identity: Option<Identity>,
    /// The registration to replace when the folder has to be created.
    pub replacing: Option<Identity>,
}

pub struct Dir {
    pub path: WinPath,
    pub identity: Identity,
}

fn no_trash(why: impl std::fmt::Display) -> MoiraError {
    MoiraError::new(Code::NoTrash, format!("{why}; nothing was changed, and nothing is ever removed for good in its place"))
}

fn adopt_hint(path: &WinPath) -> String {
    format!("the operator can register it with `moira trash adopt {}:`", path.drive_letter())
}

fn location(ctx: &Context, target: &WinPath) -> Result<WinPath, MoiraError> {
    match &ctx.trash_root {
        Some(root) => {
            let text = root.to_str().ok_or_else(|| no_trash("the trash root is not valid UTF-8"))?;
            let wp = path::normalize(text, &ctx.cwd).map_err(MoiraError::from)?;
            if wp.drive_letter() == target.drive_letter() {
                Ok(wp)
            } else {
                Err(no_trash(format!("the volume of {} has no trash", escape(target.as_str()))))
            }
        }
        None => Ok(WinPath::from_root(target.drive_letter()).join_trusted(TRASH_NAME)),
    }
}

/// Whether the volume of `target` has a usable trash, or none yet that may be
/// created. Creates nothing.
pub fn check(ctx: &Context, registered: &[(u64, Identity)], target: &WinPath, serial: u64) -> Result<Site, MoiraError> {
    let path = location(ctx, target)?;
    let known = registered.iter().find(|(s, _)| *s == serial).map(|(_, i)| *i);
    match std::fs::symlink_metadata(path.to_extended()) {
        Ok(_) => {
            input_chain::check(&path).map_err(|e| no_trash(e.message()))?;
            let found = identity::open(&path).map_err(|e| no_trash(e.message()))?;
            if found.kind != Kind::Directory || found.reparse_tag.is_some() {
                return Err(no_trash(format!("{} is not a plain folder", escape(path.as_str()))));
            }
            match known {
                Some(k) if k == found.identity => Ok(Site {
                    path,
                    identity: Some(k),
                    replacing: None,
                }),
                Some(_) => Err(no_trash(format!(
                    "{} is not the trash that was registered for its volume; {}",
                    escape(path.as_str()),
                    adopt_hint(&path)
                ))),
                None => Err(no_trash(format!(
                    "{} exists but is not registered as a trash; {}",
                    escape(path.as_str()),
                    adopt_hint(&path)
                ))),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(k) = known {
                let root = WinPath::from_root(path.drive_letter());
                let still = identity::open_by_id(&root, &k).map_err(|e| no_trash(e.message()))?;
                if still.is_some() {
                    return Err(no_trash(format!(
                        "the registered trash of this volume exists, but not at {}",
                        escape(path.as_str())
                    )));
                }
            }
            Ok(Site {
                path,
                identity: None,
                replacing: known,
            })
        }
        Err(e) => Err(no_trash(format!("cannot examine {}: {e}", escape(path.as_str())))),
    }
}

/// The folder of `site`, created and registered when it does not exist yet.
/// A new folder is made and set up through the one handle that created it, so
/// nothing replaced at its path afterwards is touched.
pub fn ensure(reg: &mut Registry, site: &Site, fault: Option<&str>) -> Result<Dir, MoiraError> {
    if let Some(id) = site.identity {
        let found = identity::open(&site.path).map_err(|e| no_trash(e.message()))?;
        if found.identity != id || found.reparse_tag.is_some() {
            return Err(no_trash(format!("{} is no longer the registered trash", escape(site.path.as_str()))));
        }
        return Ok(Dir {
            path: site.path.clone(),
            identity: id,
        });
    }
    if let Some(kind) = crate::fault_arg!(fault, "trash_raced:") {
        race(reg, &site.path, kind);
    }
    let made = match create_dir(&site.path) {
        Ok(h) => h,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return adopt_raced(reg, site),
        Err(e) => return Err(no_trash(format!("cannot create {}: {e}", escape(site.path.as_str())))),
    };
    let set_up = hide(&made, &site.path).and_then(|()| {
        let (attrs, _) = identity::attribute_tag(&made, &site.path)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(MoiraError::new(Code::Reparse, "the new trash folder is a reparse point"));
        }
        let id = identity::handle_identity(&made, &site.path)?;
        if crate::fault_is!(fault, "trash_register_fails") {
            return Err(MoiraError::new(Code::Db, "injected failure while registering the trash"));
        }
        reg.register_trash(&id, site.replacing.as_ref())?;
        Ok(id)
    });
    match set_up {
        Ok(identity) => Ok(Dir {
            path: site.path.clone(),
            identity,
        }),
        Err(e) => {
            let undone = if detach::dispose(&made, site.path.as_str()).is_ok() {
                "the empty folder it had created was removed again"
            } else {
                "the empty folder it created could not be removed and stays unregistered"
            };
            Err(MoiraError::new(
                Code::NoTrash,
                format!(
                    "the trash {} could not be set up ({}); {undone}; nothing is ever removed for good in its place",
                    escape(site.path.as_str()),
                    e.message()
                ),
            ))
        }
    }
}

/// The folder existed when creating it was tried: it is usable only if it is a
/// plain folder that another process has registered.
fn adopt_raced(reg: &Registry, site: &Site) -> Result<Dir, MoiraError> {
    input_chain::check(&site.path).map_err(|e| no_trash(e.message()))?;
    let found = identity::open(&site.path).map_err(|e| no_trash(e.message()))?;
    if found.kind != Kind::Directory || found.reparse_tag.is_some() {
        return Err(no_trash(format!("{} is not a plain folder", escape(site.path.as_str()))));
    }
    if reg.registered_trashes()?.iter().any(|(_, i)| *i == found.identity) {
        return Ok(Dir {
            path: site.path.clone(),
            identity: found.identity,
        });
    }
    Err(no_trash(format!(
        "{} was created by another process and is not registered yet; run the command again",
        escape(site.path.as_str())
    )))
}

/// Test hook: another process wins the creation between the check and the creation.
fn race(reg: &mut Registry, path: &WinPath, kind: &str) {
    let target = path.to_extended();
    match kind {
        "file" => {
            let _ = std::fs::write(&target, "raced");
        }
        _ => {
            let _ = std::fs::create_dir(&target);
            if kind == "registered" {
                if let Ok(found) = identity::open(path) {
                    let _ = reg.register_trash(&found.identity, None);
                }
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_to_string(p: *const u16) -> String {
    let mut len = 0;
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

fn user_sid() -> std::io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    // u64 elements give the alignment of TOKEN_USER.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    let got = unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as *mut c_void, (buf.len() * 8) as u32, &mut needed) };
    let result = if got == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut text: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            let s = wide_to_string(text);
            unsafe { LocalFree(text as *mut c_void) };
            Ok(s)
        }
    };
    unsafe { CloseHandle(token) };
    result
}

const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

/// Creates the folder exclusively and returns the handle that created it. The
/// descriptor goes with the creation: a protected DACL (no inherited entry)
/// allowing the current user and LocalSystem full control over the folder and
/// what it will hold. A link at the last component is not followed.
fn create_dir(path: &WinPath) -> std::io::Result<Handle> {
    let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{})", user_sid()?);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(to_wide(&sddl).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let units: Vec<u16> = format!(r"\??\{}", path.as_str()).encode_utf16().collect();
    let bytes = (units.len() * 2) as u16;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: units.as_ptr() as *mut u16,
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: std::ptr::null_mut(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: sd as *const _,
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut h: HANDLE = std::ptr::null_mut();
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let status = unsafe {
        NtCreateFile(
            &mut h,
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
            &oa,
            &mut iosb,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_CREATE,
            FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    unsafe { LocalFree(sd) };
    match status {
        s if s >= 0 => Ok(Handle(h)),
        STATUS_OBJECT_NAME_COLLISION => Err(ErrorKind::AlreadyExists.into()),
        s => Err(std::io::Error::other(format!("status {:#010x}", s as u32))),
    }
}

/// Sets HIDDEN through the handle and keeps every other attribute.
fn hide(h: &Handle, path: &WinPath) -> Result<(), MoiraError> {
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    let size = size_of::<FILE_BASIC_INFO>() as u32;
    if unsafe { GetFileInformationByHandleEx(h.0, FileBasicInfo, &mut info as *mut _ as *mut c_void, size) } == 0 {
        return Err(identity::os_error("read the attributes of", path));
    }
    info.FileAttributes |= FILE_ATTRIBUTE_HIDDEN;
    if unsafe { SetFileInformationByHandle(h.0, FileBasicInfo, &info as *const _ as *const c_void, size) } == 0 {
        return Err(identity::os_error("hide", path));
    }
    Ok(())
}

/// Where the entry of `row` lives: `None` when its trash cannot be found by
/// identity. An entry whose row stores the object's own identity as trash
/// lies beside its original place; any other row has an entry in its trash.
pub(crate) fn entry_place(row: &TrashRow, original: &WinPath) -> Result<Option<WinPath>, MoiraError> {
    if row.trash_dir == row.object {
        let parent = original
            .parent()
            .ok_or_else(|| MoiraError::new(Code::Path, "the recorded place has no parent"))?;
        return Ok(Some(parent.join_trusted(&format!("{DETACHED_PREFIX}{}", row.id))));
    }
    let root = WinPath::from_root(original.drive_letter());
    Ok(identity::open_by_id(&root, &row.trash_dir)?.map(|t| t.final_path.join_trusted(&row.id)))
}

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, and no INHERITED_ACE.
const INHERIT_BOTH: u8 = 0x03;
const SE_DACL_PROTECTED: u16 = 0x1000;
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// `create_dir` gives the folder the default owner of the token: the user, or
/// Administrators for an elevated one. LocalSystem is accepted too.
fn owner_is_acceptable(owner: &str, user: &str) -> bool {
    owner == user || owner == LOCAL_SYSTEM_SID || owner == ADMINISTRATORS_SID
}

/// Whether the folder behind `h` carries exactly the DACL `create_dir` sets:
/// protected, and two allow entries of full control inherited down, one for
/// LocalSystem and one for the current user, and nothing else; and whether
/// its owner is one `create_dir` produces.
fn has_trash_dacl(h: &Handle) -> Result<bool, MoiraError> {
    let unreadable = |what: &str| MoiraError::new(Code::Io, format!("cannot read the access list of the folder ({what})"));
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            h.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(unreadable(&format!("error {rc}")));
    }
    let verdict = (|| {
        let (mut control, mut revision) = (0u16, 0u32);
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
            return Err(unreadable("control bits"));
        }
        if control & SE_DACL_PROTECTED == 0 || dacl.is_null() {
            return Ok(false);
        }
        let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        let size = size_of::<ACL_SIZE_INFORMATION>() as u32;
        if unsafe { GetAclInformation(dacl, &mut info as *mut _ as *mut c_void, size, AclSizeInformation) } == 0 {
            return Err(unreadable("entry count"));
        }
        if info.AceCount != 2 {
            return Ok(false);
        }
        let mut seen = Vec::new();
        for i in 0..info.AceCount {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                return Err(unreadable("entry"));
            }
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceFlags != INHERIT_BOTH || allowed.Mask != FILE_ALL_ACCESS {
                return Ok(false);
            }
            let sid = unsafe { (ace as *const u8).add(offset_of!(ACCESS_ALLOWED_ACE, SidStart)) } as *mut c_void;
            let mut text: *mut u16 = std::ptr::null_mut();
            if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
                return Err(unreadable("subject"));
            }
            seen.push(wide_to_string(text));
            unsafe { LocalFree(text as *mut c_void) };
        }
        let user = user_sid().map_err(|e| MoiraError::new(Code::Io, format!("cannot read the current user: {e}")))?;
        if owner.is_null() {
            return Ok(false);
        }
        let mut text: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(owner, &mut text) } == 0 {
            return Err(unreadable("owner"));
        }
        let owner_text = wide_to_string(text);
        unsafe { LocalFree(text as *mut c_void) };
        let mut wanted = [LOCAL_SYSTEM_SID.to_string(), user.clone()];
        wanted.sort();
        seen.sort();
        Ok(seen == wanted && owner_is_acceptable(&owner_text, &user))
    })();
    unsafe { LocalFree(sd) };
    verdict
}

/// The folder at the trash location of `letter`, as `adopt` requires it to be.
fn adoptable(ctx: &Context, reg: &Registry, letter: char) -> Result<(WinPath, Resolved, Option<Identity>), MoiraError> {
    let refused = |why: String| MoiraError::new(Code::NoTrash, why);
    let root = WinPath::from_root(letter);
    let path = location(ctx, &root)?;
    match std::fs::symlink_metadata(path.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(refused(format!("there is no folder at {}; the next trash-mode `moira rm` creates the trash", escape(path.as_str()))))
        }
        Err(e) => return Err(refused(format!("cannot examine {}: {e}", escape(path.as_str())))),
    }
    input_chain::check(&path).map_err(|e| refused(e.message().to_string()))?;
    let found = identity::open(&path).map_err(|e| refused(e.message().to_string()))?;
    if found.kind != Kind::Directory || found.reparse_tag.is_some() {
        return Err(refused(format!("{} is not a plain folder", escape(path.as_str()))));
    }
    let h = identity::open_handle(&path, FILE_READ_ATTRIBUTES | READ_CONTROL).map_err(|e| refused(e.message().to_string()))?;
    let (attrs, _) = identity::attribute_tag(&h, &path)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 || identity::handle_identity(&h, &path)? != found.identity {
        return Err(refused(format!("{} changed while it was examined", escape(path.as_str()))));
    }
    if !has_trash_dacl(&h)? {
        return Err(refused(format!(
            "{} does not carry the access list moira sets on the trash it creates (protected, full control for the \
             current user and LocalSystem only); moira never changes an access list: move the folder away, and the \
             next trash-mode `moira rm` creates a fresh trash",
            escape(path.as_str())
        )));
    }
    let serial = found.identity.volume_serial();
    let known = reg.registered_trashes()?.into_iter().find(|(s, _)| *s == serial).map(|(_, i)| i);
    if let Some(other) = known.filter(|k| *k != found.identity) {
        if identity::open_by_id(&root, &other)?.is_some() {
            return Err(refused(format!(
                "another folder registered as the trash of {letter}: still exists; move this folder away, or remove the other one, \
                 and the next trash-mode `moira rm` uses the registered trash"
            )));
        }
    }
    Ok((path, found, known))
}

/// Records an existing folder as the trash of a volume, and lists what it
/// holds that no row accounts for. Operator only; every refusal comes before
/// the code is asked for.
pub fn adopt(ctx: &Context, drive: &str) -> Result<String, Failure> {
    const ADOPT: &str = "trash adopt";
    let refuse = |e: MoiraError| Failure::refused(drive, &e);
    let letter = drive.chars().next().unwrap_or('C');
    let (mut st, _dirs) = started(ctx, ADOPT)?;

    let (path, found, _) = adoptable(ctx, &st.registry, letter).map_err(refuse)?;
    let action = Action {
        command: ADOPT.into(),
        target: Some(path.as_str().to_string()),
        scope: None,
        effect: format!("records this folder as the trash of {drive}; children without a record are listed and never purged"),
    };
    ctx.confirmer.confirm(&action).map_err(refuse)?;
    let (path, again, known) = adoptable(ctx, &st.registry, letter).map_err(refuse)?;
    if again.identity != found.identity {
        return Err(refuse(MoiraError::new(
            Code::NoTrash,
            format!("{} was replaced while the confirmation was pending", escape(path.as_str())),
        )));
    }
    st.registry.register_trash(&found.identity, known.as_ref()).map_err(refuse)?;

    let rows: std::collections::HashSet<String> =
        st.registry.trash_rows().map_err(refuse)?.into_iter().filter(|r| r.trash_dir == found.identity).map(|r| r.id).collect();
    let mut unrecorded: Vec<String> = std::fs::read_dir(path.to_extended())
        .map_err(|e| Failure::internal(drive, &MoiraError::new(Code::Io, format!("cannot list {}: {e}", escape(path.as_str())))))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !rows.contains(n))
        .collect();
    unrecorded.sort();
    let mut out = format!("adopted {} as the trash of {drive}\n", escape(path.as_str()));
    for name in unrecorded {
        out.push_str(&format!("unrecorded {}\n", escape(path.join_trusted(&name).as_str())));
    }
    Ok(out)
}

/// A row recovery cannot move again: intent or staged, with a reason noted.
pub(crate) fn is_stuck(row: &TrashRow, notes: &std::collections::HashMap<String, String>) -> bool {
    matches!(row.state, TrashState::Intent | TrashState::Staged) && notes.contains_key(&row.id)
}

pub fn ls(ctx: &Context, all: bool, json: bool) -> Result<String, Failure> {
    const LS: &str = "trash ls";
    let refuse = |e: MoiraError| Failure::refused(LS, &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let registry = open_for_reading(&dirs).map_err(refuse)?;
    let scope = if all {
        None
    } else {
        Some(scope::resolve(&registry, &ctx.cwd, &ctx.env).map_err(refuse)?)
    };
    let own = ctx.env.get("CLAUDE_CODE_SESSION_ID").and_then(scope::parse_uuid);
    let show = |s: &str| mask_session_scope(s, own.as_deref());
    let notes = registry.trash_notes().map_err(refuse)?;
    let rows: Vec<TrashRow> = registry
        .trash_rows()
        .map_err(refuse)?
        .into_iter()
        .filter(|r| scope.as_ref().is_none_or(|sc| sc.key == r.scope))
        .collect();
    let state_of = |r: &TrashRow| if is_stuck(r, &notes) { "stuck" } else { r.state.as_str() };

    if json {
        let items: Vec<String> = rows
            .iter()
            .map(|r| {
                format!(
                    "{{\"id\":{},\"state\":{},\"stuck\":{},\"original_path\":{},\"scope\":{},\"created_at\":{},\"purge_after\":{},\"note\":{}}}",
                    json_str(&r.id),
                    json_str(r.state.as_str()),
                    is_stuck(r, &notes),
                    json_str(&r.original_path),
                    json_str(&show(&r.scope)),
                    r.created_at,
                    r.purge_after,
                    notes.get(&r.id).map_or("null".to_string(), |n| json_str(n))
                )
            })
            .collect();
        return Ok(format!(
            "{{{}\"scope\":{},\"now\":{},\"entries\":[{}]}}\n",
            crate::hooks::json_banner(),
            scope.as_ref().map_or("null".to_string(), |s| json_str(&s.key)),
            ctx.now,
            items.join(",")
        ));
    }

    let mut out = crate::hooks::banner().to_string();
    for r in &rows {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            state_of(r),
            escape(&r.id),
            iso_utc(r.created_at),
            iso_utc(r.purge_after),
            escape(&show(&r.scope)),
            escape(&r.original_path)
        ));
        if let Some(n) = notes.get(&r.id) {
            out.push_str(&format!("\t{}", escape(n)));
        }
        out.push('\n');
    }
    Ok(out)
}

/// The folder that receives a restored entry: it exists, is reached by a plain
/// path, is a folder, and is not under a protected tree.
fn destination(protect: &ProtectSet, parent_path: &WinPath) -> Result<Resolved, MoiraError> {
    match std::fs::symlink_metadata(parent_path.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(MoiraError::new(
                Code::Changed,
                format!("{} no longer exists; create the folder and run the restore again", escape(parent_path.as_str())),
            ))
        }
        Err(e) => {
            return Err(MoiraError::new(Code::Io, format!("cannot examine {}: {e}", escape(parent_path.as_str()))))
        }
    }
    input_chain::check(parent_path)?;
    let parent = identity::open(parent_path)?;
    if parent.kind != Kind::Directory || parent.reparse_tag.is_some() {
        return Err(MoiraError::new(
            Code::Changed,
            format!("{} is not a plain folder", escape(parent.final_path.as_str())),
        ));
    }
    input_chain::check(&parent.final_path)?;
    let chain = ancestry::chain(&parent.final_path)?;
    let from_parent: Vec<_> = std::iter::once(parent.clone()).chain(chain).collect();
    if protect.is_under_tree(&from_parent) || ProtectSet::has_trash_name(&parent.final_path) {
        return Err(MoiraError::new(
            Code::Protected,
            format!("{} is inside a protected tree; nothing is restored there", escape(parent.final_path.as_str())),
        ));
    }
    Ok(parent)
}

/// Puts the entry `id` back at its original path. Operator only; the checks
/// that can refuse run before the operator is asked.
pub fn restore(ctx: &Context, id: &str) -> Result<String, Failure> {
    let refuse = |e: MoiraError| Failure::refused(id, &e);
    let (mut st, dirs) = started(ctx, SUBJECT)?;
    st.registry.advance_clock(ctx.now).map_err(refuse)?;

    let mut protect = ProtectSet::build(&st.config, &st.registry, &dirs).map_err(refuse)?;
    let (warnings, settled) = rm::recover(&mut st.registry, &protect).map_err(refuse)?;
    let _ = std::io::stderr().write_all(warnings.concat().as_bytes());
    if settled {
        protect = ProtectSet::build(&st.config, &st.registry, &dirs).map_err(refuse)?;
    }

    let notes = st.registry.trash_notes().map_err(refuse)?;
    let row = st
        .registry
        .trash_rows()
        .map_err(refuse)?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| refuse(MoiraError::new(Code::NoEntry, "no trash entry has this id; `moira trash ls --all` lists them")))?;
    let stuck = is_stuck(&row, &notes);
    if row.state != TrashState::Moved && !stuck {
        return Err(refuse(MoiraError::new(
            Code::Busy,
            format!(
                "this entry is {}; only an entry that sits in the trash, or one recovery could not put back, is restored",
                row.state.as_str()
            ),
        )));
    }
    let note = notes.get(&row.id).cloned();

    let original = path::normalize(&row.original_path, std::path::Path::new(r"C:\")).map_err(MoiraError::from).map_err(refuse)?;
    let place = entry_place(&row, &original)
        .map_err(refuse)?
        .ok_or_else(|| refuse(MoiraError::new(Code::Changed, "the trash of this entry cannot be found by its identity")))?;
    match std::fs::symlink_metadata(place.to_extended()) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(refuse(MoiraError::new(
                Code::Changed,
                format!("{} is gone; there is nothing to restore", escape(place.as_str())),
            )))
        }
        Err(e) => return Err(refuse(MoiraError::new(Code::Io, format!("cannot examine {}: {e}", escape(place.as_str()))))),
    }
    let found = identity::open(&place).map_err(refuse)?;
    if found.reparse_tag.is_some() {
        return Err(refuse(MoiraError::new(
            Code::Reparse,
            format!("the entry {} is a junction or a link; it is never moved out of the trash", escape(place.as_str())),
        )));
    }
    if let Some(kind) = protect.kind_of(&found.identity).filter(|k| *k != ProtectedKind::TrashDir) {
        return Err(refuse(MoiraError::new(
            Code::Protected,
            format!("the entry {} is a protected object ({kind:?}); it is never moved out of the trash", escape(place.as_str())),
        )));
    }

    let mut deepest = None;
    for prefix in original.prefixes() {
        match std::fs::symlink_metadata(prefix.to_extended()) {
            Ok(_) => deepest = Some(prefix),
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => return Err(refuse(MoiraError::new(Code::Io, format!("cannot examine {}: {e}", escape(prefix.as_str()))))),
        }
    }
    if let Some(prefix) = deepest {
        input_chain::check(&prefix).map_err(refuse)?;
    }
    match std::fs::symlink_metadata(original.to_extended()) {
        Ok(_) => {
            return Err(refuse(MoiraError::new(
                Code::Occupied,
                format!(
                    "{} exists; move it away and run the restore again, there is no other destination",
                    escape(original.as_str())
                ),
            )))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(refuse(MoiraError::new(Code::Io, format!("cannot examine {}: {e}", escape(original.as_str()))))),
    }
    let parent_path = original
        .parent()
        .ok_or_else(|| refuse(MoiraError::new(Code::Protected, "a volume root is never a restore destination")))?;
    let parent = destination(&protect, &parent_path).map_err(refuse)?;

    let what = if found.kind == Kind::Directory { "folder" } else { "file" };
    let mut effect = format!("moves the {what} entry back to its original path; no right is restored");
    if parent.identity != row.parent {
        effect.push_str(
            "; the parent folder now at the original path has another identity than recorded, \
             and the entry goes into that folder",
        );
    }
    if found.identity != row.object {
        effect.push_str("; the object found in the entry has another identity than recorded, and it is moved as found");
    }
    let action = Action {
        command: "trash restore".into(),
        target: Some(original.as_str().to_string()),
        scope: Some(row.scope.clone()),
        effect,
    };
    ctx.confirmer.confirm(&action).map_err(refuse)?;

    let (pid, start) = (i64::from(std::process::id()), detach::own_start().map_err(refuse)?);
    st.registry.claim_for_restore(&row, note.as_deref(), pid, start).map_err(refuse)?;
    if crate::fault_is!(ctx.fault.as_deref(), "restore_after_claim") {
        std::process::exit(74);
    }
    let name = original.file_name().unwrap_or_default();
    // The operator took time to answer: the destination is judged again, from the folder as it is now.
    let moved = destination(&protect, &parent.final_path)
        .and_then(|now| {
            if now.identity == parent.identity {
                Ok(now)
            } else {
                Err(MoiraError::new(
                    Code::Changed,
                    format!("{} was replaced while the confirmation was pending", escape(parent.final_path.as_str())),
                ))
            }
        })
        .and_then(|now| detach::rename_into(&place, &found.identity, &now.final_path, &now.identity, name));
    if let Err(e) = moved {
        return Err(match st.registry.release_claim(&row, note.as_deref(), pid, start) {
            Ok(()) => refuse(e),
            Err(r) => Failure::internal(
                id,
                &MoiraError::new(
                    e.code(),
                    format!("{}; the entry could not be released either ({}), and the next moira call finishes the restore", e.message(), r.message()),
                ),
            ),
        });
    }
    if let Err(e) = st.registry.delete_trash(&row.id) {
        return Err(Failure::internal(id, &e));
    }
    Ok(format!("restored {} from {}\n", escape(original.as_str()), escape(&row.id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_user_localsystem_and_administrators_may_own_an_adopted_trash() {
        let user = "S-1-5-21-1-2-3-1001";
        for owner in [user, "S-1-5-18", "S-1-5-32-544"] {
            assert!(owner_is_acceptable(owner, user), "{owner}");
        }
        for owner in ["S-1-5-19", "S-1-1-0", "S-1-5-21-1-2-3-1002", ""] {
            assert!(!owner_is_acceptable(owner, user), "{owner}");
        }
    }
}
