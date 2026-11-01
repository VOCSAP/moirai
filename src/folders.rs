//! Locations of the user's folders. They come from the shell's known-folder
//! API and the registry, never from environment variables the caller controls.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, S_OK};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::{
    RegGetValueW, HKEY_CURRENT_USER, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_RoamingAppData, GetUserProfileDirectoryW, SHGetKnownFolderPath,
};

use crate::error::{escape, Code, MoiraError};
use crate::identity::{self, Identity};
use crate::path;

pub trait FolderSource {
    fn profile(&self) -> Result<PathBuf, MoiraError>;
    fn app_data(&self) -> Result<PathBuf, MoiraError>;
    fn local_app_data(&self) -> Result<PathBuf, MoiraError>;
    /// `HKCU\Environment\TEMP`, expanded.
    fn user_temp(&self) -> Result<PathBuf, MoiraError>;
    /// The TEMP the current process was given, if any.
    fn process_temp(&self) -> Option<PathBuf>;
}

pub struct SystemFolders;

fn unavailable(what: &str, why: impl std::fmt::Display) -> MoiraError {
    MoiraError::new(Code::Config, format!("{what} is unavailable ({why}); no fallback to an environment variable is made"))
}

pub(crate) fn known_folder(id: &GUID, name: &str) -> Result<PathBuf, MoiraError> {
    let mut out: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut out) };
    if hr != S_OK || out.is_null() {
        if !out.is_null() {
            unsafe { CoTaskMemFree(out as *const _) };
        }
        return Err(unavailable(name, format!("HRESULT {hr:#010x}")));
    }
    let mut len = 0usize;
    while unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    let s = String::from_utf16(unsafe { std::slice::from_raw_parts(out, len) });
    unsafe { CoTaskMemFree(out as *const _) };
    s.map(PathBuf::from).map_err(|_| unavailable(name, "not valid UTF-16"))
}

fn registry_user_temp() -> Result<String, MoiraError> {
    let key: Vec<u16> = "Environment\0".encode_utf16().collect();
    let val: Vec<u16> = "TEMP\0".encode_utf16().collect();
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
    let mut bytes: u32 = 0;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            val.as_ptr(),
            flags,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    if rc != 0 {
        return Err(unavailable("HKCU\\Environment\\TEMP", format!("error {rc}")));
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2) + 1];
    let mut size = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            val.as_ptr(),
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    if rc != 0 {
        return Err(unavailable("HKCU\\Environment\\TEMP", format!("error {rc}")));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..len]).map_err(|_| unavailable("HKCU\\Environment\\TEMP", "not valid UTF-16"))
}

/// The profile directory of the token's user, read from the system rather than
/// from the process environment.
fn token_profile() -> Result<PathBuf, MoiraError> {
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return Err(unavailable("the process token", std::io::Error::last_os_error()));
    }
    let mut size = 0u32;
    unsafe { GetUserProfileDirectoryW(tok, std::ptr::null_mut(), &mut size) };
    let mut buf = vec![0u16; size.max(1) as usize];
    let ok = unsafe { GetUserProfileDirectoryW(tok, buf.as_mut_ptr(), &mut size) };
    let err = std::io::Error::last_os_error();
    unsafe { CloseHandle(tok) };
    if ok == 0 {
        return Err(unavailable("the profile directory of the process token", err));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..len])
        .map(PathBuf::from)
        .map_err(|_| unavailable("the profile directory of the process token", "not valid UTF-16"))
}

fn identity_of(p: &Path) -> Option<Identity> {
    let wp = path::normalize(p.to_str()?, Path::new("")).ok()?;
    identity::open_following(&wp).ok().map(|r| r.identity)
}

/// The shell's known-folder API derives the roaming and local application data
/// folders from `USERPROFILE`, which the caller controls. Everything is refused
/// unless that variable designates the real profile.
fn check_profile_env(real: &Path, env: Option<&OsStr>) -> Result<(), MoiraError> {
    let same = env
        .map(Path::new)
        .and_then(identity_of)
        .zip(identity_of(real))
        .is_some_and(|(a, b)| a == b);
    if same {
        Ok(())
    } else {
        Err(MoiraError::new(Code::Config, "USERPROFILE does not designate the real profile"))
    }
}

/// The known-folder API reads `User Shell Folders`, which the same account can
/// rewrite. The answer is accepted only when it is the object the profile
/// itself holds at the standard place.
fn own_appdata(known: PathBuf, expected: &Path) -> Result<PathBuf, MoiraError> {
    match (identity_of(&known), identity_of(expected)) {
        (Some(a), Some(b)) if a == b => Ok(known),
        _ => Err(MoiraError::new(
            Code::Config,
            "AppData is redirected; moira only runs on the profile's own AppData",
        )),
    }
}

/// The system folders, reading the process environment through `var` so that
/// a test can hand in an environment instead of changing the real one.
struct Folders<'a> {
    var: &'a dyn Fn(&str) -> Option<std::ffi::OsString>,
}

impl Folders<'_> {
    fn verified_profile(&self) -> Result<PathBuf, MoiraError> {
        let real = token_profile()?;
        check_profile_env(&real, (self.var)("USERPROFILE").as_deref())?;
        Ok(real)
    }
}

impl FolderSource for Folders<'_> {
    fn profile(&self) -> Result<PathBuf, MoiraError> {
        self.verified_profile()
    }

    fn app_data(&self) -> Result<PathBuf, MoiraError> {
        let real = self.verified_profile()?;
        let known = known_folder(&FOLDERID_RoamingAppData, "the roaming application data folder")?;
        own_appdata(known, &real.join("AppData").join("Roaming"))
    }

    fn local_app_data(&self) -> Result<PathBuf, MoiraError> {
        let real = self.verified_profile()?;
        let known = known_folder(&FOLDERID_LocalAppData, "the local application data folder")?;
        own_appdata(known, &real.join("AppData").join("Local"))
    }

    fn user_temp(&self) -> Result<PathBuf, MoiraError> {
        let raw = registry_user_temp()?;
        let expanded = expand_with(&raw, &mut |name| match name {
            "~" | "USERPROFILE" => self.profile(),
            "APPDATA" => self.app_data(),
            "LOCALAPPDATA" => self.local_app_data(),
            _ => Err(MoiraError::new(Code::Config, "HKCU\\Environment\\TEMP refers to itself")),
        })?;
        Ok(PathBuf::from(expanded))
    }

    fn process_temp(&self) -> Option<PathBuf> {
        (self.var)("TEMP").map(PathBuf::from)
    }
}

fn process_var(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(name)
}

impl FolderSource for SystemFolders {
    fn profile(&self) -> Result<PathBuf, MoiraError> {
        Folders { var: &process_var }.profile()
    }

    fn app_data(&self) -> Result<PathBuf, MoiraError> {
        Folders { var: &process_var }.app_data()
    }

    fn local_app_data(&self) -> Result<PathBuf, MoiraError> {
        Folders { var: &process_var }.local_app_data()
    }

    fn user_temp(&self) -> Result<PathBuf, MoiraError> {
        Folders { var: &process_var }.user_temp()
    }

    fn process_temp(&self) -> Option<PathBuf> {
        Folders { var: &process_var }.process_temp()
    }
}

/// Expands a leading `~` and `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`,
/// `%TEMP%` (case-insensitive). `~` always means the profile folder, whatever
/// `HOME` holds. Any other variable is an error: nothing falls back to the
/// process environment.
pub fn expand_with(
    text: &str,
    resolve: &mut dyn FnMut(&str) -> Result<PathBuf, MoiraError>,
) -> Result<String, MoiraError> {
    let mut out = String::new();
    let mut rest = text;
    if let Some(tail) = text.strip_prefix('~') {
        if tail.is_empty() || tail.starts_with(['/', '\\']) {
            out.push_str(&resolve("~")?.to_string_lossy());
            rest = tail;
        } else {
            return Err(MoiraError::new(
                Code::Config,
                format!("{} uses ~user, which is not supported", escape(text)),
            ));
        }
    }
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            return Err(MoiraError::new(Code::Config, format!("{} has an unmatched '%'", escape(text))));
        };
        let name = after[..end].to_ascii_uppercase();
        if !matches!(name.as_str(), "USERPROFILE" | "APPDATA" | "LOCALAPPDATA" | "TEMP") {
            return Err(MoiraError::new(
                Code::Config,
                format!("{} uses %{}%, which is not a supported variable", escape(text), escape(&after[..end])),
            ));
        }
        out.push_str(&resolve(&name)?.to_string_lossy());
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake(name: &str) -> Result<PathBuf, MoiraError> {
        Ok(PathBuf::from(match name {
            "~" | "USERPROFILE" => r"P:\prof",
            "APPDATA" => r"P:\roam",
            "LOCALAPPDATA" => r"P:\local",
            "TEMP" => r"P:\tmp",
            other => panic!("unexpected {other}"),
        }))
    }

    fn exp(s: &str) -> Result<String, MoiraError> {
        expand_with(s, &mut fake)
    }

    #[test]
    fn tilde_and_percent_variables_expand_to_known_folders() {
        assert_eq!(exp("~").unwrap(), r"P:\prof");
        assert_eq!(exp("~/.claude").unwrap(), r"P:\prof/.claude");
        assert_eq!(exp(r"%userprofile%\x").unwrap(), r"P:\prof\x");
        assert_eq!(exp("%TEMP%/claude").unwrap(), r"P:\tmp/claude");
        assert_eq!(exp(r"%LocalAppData%\a%APPDATA%").unwrap(), r"P:\local\aP:\roam");
        assert_eq!(exp(r"C:\plain").unwrap(), r"C:\plain");
    }

    #[test]
    fn other_variables_and_user_tildes_are_refused_with_the_config_code() {
        for bad in ["%HOME%\\x", "%PATH%", "~root/x", "%TEMP\\x", "a%b"] {
            assert_eq!(exp(bad).unwrap_err().code(), Code::Config, "{bad}");
        }
    }

    #[test]
    fn profile_variable_must_designate_the_real_profile() {
        let a = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let b = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let a_path = a.path().to_path_buf();
        let shouty = PathBuf::from(a_path.to_str().unwrap().to_uppercase());

        check_profile_env(&a_path, Some(a_path.as_os_str())).unwrap();
        check_profile_env(&a_path, Some(shouty.as_os_str())).unwrap();
        for bad in [Some(b.path().as_os_str()), Some(OsStr::new(r"C:\no\such\dir")), None] {
            let e = check_profile_env(&a_path, bad).unwrap_err();
            assert_eq!(e.code(), Code::Config);
            assert!(e.message().contains("does not designate the real profile"), "{e}");
        }
    }

    #[test]
    fn appdata_is_accepted_only_when_it_is_the_profiles_own_folder() {
        let a = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let b = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let own = a.path().to_path_buf();
        assert_eq!(own_appdata(own.clone(), &own).unwrap(), own);
        for (known, expected) in [
            (b.path().to_path_buf(), own.clone()),
            (PathBuf::from(r"C:\no\such\dir"), own.clone()),
            (own.clone(), PathBuf::from(r"C:\no\such\dir")),
        ] {
            let e = own_appdata(known, &expected).unwrap_err();
            assert_eq!(e.code(), Code::Config);
            assert!(e.message().contains("AppData is redirected"), "{e}");
        }
    }

    /// An environment holding exactly the given variables.
    fn env_of(vars: Vec<(&'static str, std::ffi::OsString)>) -> impl Fn(&str) -> Option<std::ffi::OsString> {
        move |name| vars.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
    }

    fn honest_env() -> impl Fn(&str) -> Option<std::ffi::OsString> {
        env_of(vec![("USERPROFILE", token_profile().unwrap().into_os_string())])
    }

    #[test]
    fn real_app_data_folders_sit_in_the_token_profile() {
        let real = token_profile().unwrap();
        let env = honest_env();
        let folders = Folders { var: &env };
        let roaming = folders.app_data().unwrap();
        let local = folders.local_app_data().unwrap();
        assert_eq!(identity_of(&roaming), identity_of(&real.join("AppData").join("Roaming")));
        assert_eq!(identity_of(&local), identity_of(&real.join("AppData").join("Local")));
    }

    #[test]
    fn every_system_folder_refuses_a_diverted_profile_variable() {
        let other = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let env = env_of(vec![("USERPROFILE", other.path().as_os_str().to_os_string())]);
        let folders = Folders { var: &env };
        let results = [folders.profile().err(), folders.app_data().err(), folders.local_app_data().err()];
        for (i, e) in results.iter().enumerate() {
            let e = e.as_ref().unwrap_or_else(|| panic!("folder {i} accepted a diverted USERPROFILE"));
            assert_eq!(e.code(), Code::Config);
            assert!(e.message().contains("USERPROFILE does not designate the real profile"), "folder {i}: {e}");
        }
    }

    #[test]
    fn system_folders_resolve_and_tilde_ignores_home() {
        let env = env_of(vec![
            ("USERPROFILE", token_profile().unwrap().into_os_string()),
            ("HOME", r"C:\definitely\not\the\profile".into()),
            ("TEMP", r"C:\somewhere\temp".into()),
        ]);
        let folders = Folders { var: &env };
        let real = folders.profile().unwrap();
        assert!(real.is_dir());
        let expanded = expand_with("~", &mut |_| folders.profile()).unwrap();
        assert_eq!(PathBuf::from(expanded), real);
        assert!(folders.app_data().unwrap().is_absolute());
        assert!(folders.local_app_data().unwrap().is_absolute());
        assert!(folders.user_temp().unwrap().is_absolute());
        assert_eq!(folders.process_temp(), Some(PathBuf::from(r"C:\somewhere\temp")));
    }
}
