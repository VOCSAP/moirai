use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::Path;

use crate::error::{escape, is_invisible, Code, MoiraError};

/// Absolute Windows path in the form `C:\a\b` (upper-case drive letter,
/// backslashes, no trailing separator except on a drive root). Case and 8.3
/// names are left as given. `requires_directory` records a trailing separator
/// in the input; it does not take part in equality or hashing.
#[derive(Debug, Clone)]
pub struct WinPath {
    path: String,
    dir_only: bool,
}

impl PartialEq for WinPath {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for WinPath {}

impl Hash for WinPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.path.hash(state);
    }
}

impl WinPath {
    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// `\\?\C:\a\b`: the form handed to Win32, valid beyond MAX_PATH.
    pub fn to_extended(&self) -> String {
        format!(r"\\?\{}", self.path)
    }

    pub fn drive_letter(&self) -> char {
        self.path.chars().next().unwrap_or('?')
    }

    pub fn is_root(&self) -> bool {
        self.path.len() == 3
    }

    /// The input ended with a separator, so the object must be a directory.
    pub fn requires_directory(&self) -> bool {
        self.dir_only
    }

    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            self.path.rsplit('\\').next()
        }
    }

    pub fn parent(&self) -> Option<WinPath> {
        if self.is_root() {
            return None;
        }
        let idx = self.path.rfind('\\')?;
        if idx == 2 {
            Some(WinPath::from_trusted(self.path[..3].to_string()))
        } else {
            Some(WinPath::from_trusted(self.path[..idx].to_string()))
        }
    }

    /// Every prefix from the drive root to the full path, shallowest first.
    pub fn prefixes(&self) -> Vec<WinPath> {
        let mut out = vec![WinPath::from_trusted(self.path[..3].to_string())];
        for (i, b) in self.path.bytes().enumerate().skip(3) {
            if b == b'\\' {
                out.push(WinPath::from_trusted(self.path[..i].to_string()));
            }
        }
        if !self.is_root() {
            out.push(WinPath::from_trusted(self.path.clone()));
        }
        out
    }

    /// Callers guarantee `s` already has the normalized shape; no check is made.
    pub(crate) fn from_trusted(s: String) -> WinPath {
        WinPath {
            path: s,
            dir_only: false,
        }
    }

    pub(crate) fn from_root(letter: char) -> WinPath {
        WinPath::from_trusted(format!("{}:\\", letter.to_ascii_uppercase()))
    }

    pub(crate) fn join_trusted(&self, name: &str) -> WinPath {
        if self.is_root() {
            WinPath::from_trusted(format!("{}{}", self.path, name))
        } else {
            WinPath::from_trusted(format!("{}\\{}", self.path, name))
        }
    }
}

impl fmt::Display for WinPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathError {
    input: String,
    reason: &'static str,
}

impl PathError {
    fn new(input: &str, reason: &'static str) -> Self {
        PathError {
            input: escape(input),
            reason,
        }
    }

    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path \"{}\" refused: {}", self.input, self.reason)
    }
}

impl std::error::Error for PathError {}

impl From<PathError> for MoiraError {
    fn from(e: PathError) -> Self {
        MoiraError::new(Code::Path, e.to_string())
    }
}

/// Turns user input into an absolute Windows path, purely textually.
/// Accepted: `C:\x`, `C:/x`, `\\?\C:\x`, `/c/x`, `/mnt/c/x`, and paths relative
/// to `cwd`. Everything else is refused, including `.` and `..` components,
/// which Win32 resolves lexically while a POSIX shell does not.
pub fn normalize(input: &str, cwd: &Path) -> Result<WinPath, PathError> {
    if input.is_empty() {
        return Err(PathError::new(input, "empty path"));
    }
    if input.chars().any(is_invisible) {
        return Err(PathError::new(input, "control, invisible or replacement character in path"));
    }
    let (letter, comps) = parse(input, cwd.to_str()).map_err(|r| PathError::new(input, r))?;
    let mut path = format!("{letter}:\\");
    path.push_str(&comps.join("\\"));
    Ok(WinPath {
        path,
        dir_only: input.ends_with(is_sep),
    })
}

fn is_sep(c: char) -> bool {
    c == '\\' || c == '/'
}

fn parse(input: &str, cwd: Option<&str>) -> Result<(char, Vec<String>), &'static str> {
    let b = input.as_bytes();

    if let Some(rest) = input.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        let drive_ok = rb.len() >= 2
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && (rb.len() == 2 || rb[2] == b'\\');
        if !drive_ok {
            return Err(r"only \\?\<drive>:\ extended paths are accepted (no UNC, Volume GUID or GLOBALROOT)");
        }
        let tail = rest.get(3..).unwrap_or("");
        return Ok((upper(rb[0]), verbatim_components(tail)?));
    }

    let mut chars = input.chars();
    if let (Some(a), Some(c)) = (chars.next(), chars.next()) {
        if is_sep(a) && is_sep(c) {
            return Err(r"UNC and device paths (\\server, \\.\) are not supported");
        }
    }

    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        if b.len() == 2 || !is_sep(b[2] as char) {
            return Err(r"drive-relative path (C:x) is ambiguous; use C:\x");
        }
        return Ok((upper(b[0]), components(&input[3..], false)?));
    }

    if input.starts_with('/') {
        if let Some(rest) = input.strip_prefix("/mnt/") {
            let rb = rest.as_bytes();
            if !rb.is_empty() && rb[0].is_ascii_alphabetic() && (rb.len() == 1 || rb[1] == b'/') {
                return Ok((upper(rb[0]), components(rest.get(2..).unwrap_or(""), false)?));
            }
        }
        if b.len() >= 2 && b[1].is_ascii_alphabetic() && (b.len() == 2 || b[2] == b'/') {
            return Ok((upper(b[1]), components(input.get(3..).unwrap_or(""), false)?));
        }
        return Err("POSIX path (/tmp, /home, ...) is not supported; use C:\\x, /c/x or /mnt/c/x");
    }
    if input.starts_with('\\') {
        return Err(r"root-relative path (\x) depends on the current drive; use a full path");
    }

    let cwd = cwd.ok_or("working directory is not an absolute Windows path")?;
    let (letter, mut base) =
        parse(cwd, None).map_err(|_| "working directory is not an absolute Windows path")?;
    base.extend(components(input, false)?);
    Ok((letter, base))
}

fn upper(b: u8) -> char {
    (b as char).to_ascii_uppercase()
}

/// A single trailing separator is allowed; an empty component anywhere else is not.
fn verbatim_components(tail: &str) -> Result<Vec<String>, &'static str> {
    if tail.is_empty() {
        return Ok(Vec::new());
    }
    let body = tail.strip_suffix('\\').unwrap_or(tail);
    if body.is_empty() {
        return Err("empty component in an extended path");
    }
    components(body, true)
}

fn components(rest: &str, verbatim: bool) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let parts: Vec<&str> = if verbatim {
        rest.split('\\').collect()
    } else {
        rest.split(is_sep).collect()
    };
    for c in parts {
        if c.is_empty() {
            if verbatim {
                return Err("empty component in an extended path");
            }
            continue;
        }
        check_component(c, verbatim)?;
        out.push(c.to_string());
    }
    Ok(out)
}

fn check_component(c: &str, verbatim: bool) -> Result<(), &'static str> {
    if c == "." || c == ".." {
        return Err("'.' and '..' components are refused: Win32 and POSIX shells resolve '..' differently");
    }
    if verbatim && c.contains('/') {
        return Err("'/' is not a separator in an extended path");
    }
    if c.contains(':') {
        return Err("alternate data stream or misplaced ':' in a component");
    }
    if c.contains(['<', '>', '"', '|', '?', '*']) {
        return Err("wildcard or reserved character in a component");
    }
    if c.ends_with('.') || c.ends_with(' ') {
        return Err("component ends with a dot or a space");
    }
    if is_device_name(c) {
        return Err("reserved device name (NUL, CON, COM1, ...)");
    }
    Ok(())
}

/// Windows ignores trailing spaces before the extension, so `NUL .txt` is `NUL`.
fn is_device_name(c: &str) -> bool {
    let stem = c.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ["COM", "LPT"].iter().any(|p| {
            stem.strip_prefix(p).is_some_and(|d| {
                matches!(
                    d,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{b9}" | "\u{b2}" | "\u{b3}"
                )
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Result<WinPath, PathError> {
        normalize(s, Path::new(r"C:\work\dir"))
    }

    fn ok(s: &str) -> String {
        n(s).unwrap_or_else(|e| panic!("{s}: {e}")).to_string()
    }

    #[test]
    fn accepts_backslash_drive_path() {
        assert_eq!(ok(r"C:\x"), r"C:\x");
    }

    #[test]
    fn accepts_forward_slashes_and_lowercase_drive() {
        assert_eq!(ok("c:/x/y"), r"C:\x\y");
    }

    #[test]
    fn accepts_extended_drive_path() {
        assert_eq!(ok(r"\\?\C:\x"), r"C:\x");
    }

    #[test]
    fn accepts_git_bash_drive_path() {
        assert_eq!(ok("/c/x"), r"C:\x");
    }

    #[test]
    fn accepts_wsl_mount_path() {
        assert_eq!(ok("/mnt/d/x/y"), r"D:\x\y");
    }

    #[test]
    fn git_bash_rewritten_mnt_path_is_an_ordinary_windows_path() {
        assert_eq!(ok("C:/Program Files/Git/mnt/c/x"), r"C:\Program Files\Git\mnt\c\x");
    }

    #[test]
    fn accepts_path_relative_to_cwd() {
        assert_eq!(ok(r"x\y"), r"C:\work\dir\x\y");
    }

    #[test]
    fn drive_roots_normalize_to_a_trailing_separator() {
        assert_eq!(ok(r"C:\"), r"C:\");
        assert_eq!(ok("/c"), r"C:\");
        assert_eq!(ok("/mnt/c"), r"C:\");
        assert_eq!(ok(r"\\?\C:\"), r"C:\");
    }

    #[test]
    fn trailing_and_repeated_separators_collapse() {
        assert_eq!(ok(r"C:\x\"), r"C:\x");
        assert_eq!(ok("C:\\x//y"), r"C:\x\y");
    }

    #[test]
    fn trailing_separator_is_recorded_and_ignored_by_equality() {
        let with = n(r"C:\x\").unwrap();
        let without = n(r"C:\x").unwrap();
        assert!(with.requires_directory());
        assert!(!without.requires_directory());
        assert!(n("C:/x/").unwrap().requires_directory());
        assert!(n(r"\\?\C:\x\").unwrap().requires_directory());
        assert_eq!(with, without);
    }

    #[test]
    fn case_of_components_is_preserved() {
        assert_eq!(ok(r"c:\MiXed\Case"), r"C:\MiXed\Case");
    }

    #[test]
    fn refuses_every_unsupported_form() {
        let refused = [
            ("", "empty"),
            (r"\\server\share\x", "UNC"),
            ("//server/share/x", "UNC slashes"),
            (r"\\?\UNC\server\share", "extended UNC"),
            (r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\x", "volume guid"),
            (r"\\?\GLOBALROOT\Device\x", "globalroot"),
            (r"\\.\C:\x", "device namespace"),
            ("//?/C:/x", "slash extended"),
            ("/tmp/x", "posix tmp"),
            ("/home/user", "posix home"),
            ("/mnt/cc/x", "mnt with two letters"),
            ("/mnt", "bare mnt"),
            ("C:x", "drive relative"),
            ("C:", "bare drive"),
            (r"\x", "root relative"),
            (r"C:\NUL", "device NUL"),
            (r"C:\x\con.txt", "device with extension"),
            (r"C:\x\COM1", "device COM1"),
            (r"C:\x\lpt9.log", "device LPT9"),
            (r"C:\x:stream", "alternate stream"),
            (r"C:\x::$DATA", "stream data"),
            (r"C:\x.", "trailing dot"),
            (r"C:\x ", "trailing space"),
            (r"C:\a\..\b", "dotdot"),
            (r"C:\a\.\b", "dot"),
            (r"C:\a*", "wildcard star"),
            (r"C:\a?", "wildcard question"),
            ("C:\\a\u{c}b", "form feed"),
            ("C:\\a\tb", "tab"),
            ("C:\\a\u{0}b", "nul char"),
        ];
        for (input, what) in refused {
            assert!(n(input).is_err(), "{what}: {input:?} must be refused");
        }
    }

    #[test]
    fn extended_form_refuses_slash_and_empty_components() {
        for input in [r"\\?\C:\a/b", r"\\?\C:\a\\b", r"\\?\C:\\", r"\\?\C:\a\\"] {
            assert!(n(input).is_err(), "{input} must be refused");
        }
        assert_eq!(ok(r"\\?\C:\a\b\"), r"C:\a\b");
    }

    #[test]
    fn device_names_are_refused_whatever_trails_the_stem() {
        for name in [
            "NUL .txt", "CON  .txt", "COM1 .txt", "nul", "COM0", "LPT0", "COM\u{b9}", "COM\u{b2}",
            "COM\u{b3}", "LPT\u{b9}", "LPT\u{b2}.txt", "LPT\u{b3}", "CONIN$", "aux.tar.gz",
        ] {
            assert!(n(&format!("C:\\x\\{name}")).is_err(), "{name:?} must be refused");
        }
        for name in ["COM10", "CONSOLE", "NULL", "LPT", "COMX"] {
            assert!(n(&format!("C:\\x\\{name}")).is_ok(), "{name:?} must be accepted");
        }
    }

    #[test]
    fn invisible_format_characters_are_refused() {
        for c in [
            '\u{ad}', '\u{61c}', '\u{200b}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2060}', '\u{2064}',
            '\u{2066}', '\u{2069}', '\u{feff}', '\u{fffd}', '\u{e0000}', '\u{e007f}',
        ] {
            let input = format!("C:\\a{c}b");
            assert!(n(&input).is_err(), "U+{:04X} must be refused", c as u32);
        }
        assert!(n("C:\\caf\u{e9}").is_ok());
    }

    #[test]
    fn refused_input_is_shown_with_control_characters_escaped() {
        let e = n("C:\\a\u{c}b").unwrap_err();
        let msg = MoiraError::from(e).to_string();
        assert!(msg.starts_with("MOIRA-E-PATH: "), "{msg}");
        assert!(msg.contains("\\x0c"), "{msg}");
        assert!(!msg.contains('\u{c}'), "{msg}");
    }

    #[test]
    fn relative_input_needs_an_absolute_cwd() {
        assert!(normalize("x", Path::new("relative")).is_err());
    }

    #[test]
    fn prefixes_run_from_root_to_full_path() {
        let p = n(r"C:\a\b").unwrap();
        let got: Vec<String> = p.prefixes().iter().map(|p| p.to_string()).collect();
        assert_eq!(got, [r"C:\", r"C:\a", r"C:\a\b"]);
    }

    #[test]
    fn parent_of_a_top_level_entry_is_the_root() {
        let p = n(r"C:\a").unwrap();
        assert_eq!(p.parent().unwrap().to_string(), r"C:\");
        assert!(p.parent().unwrap().parent().is_none());
    }

    #[test]
    fn extended_form_prefixes_the_normalized_path() {
        assert_eq!(n("c:/a").unwrap().to_extended(), r"\\?\C:\a");
    }
}
