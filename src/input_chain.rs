use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES};

use crate::error::{escape, Code, MoiraError};
use crate::identity::{attribute_tag, final_path_of, open_handle, parse_final};
use crate::path::WinPath;

/// Opening with FILE_FLAG_OPEN_REPARSE_POINT stops only at the last component:
/// a link in the middle of the input is walked silently and the final path
/// hides it. Each prefix is therefore opened on its own, must not be a reparse
/// point, and must resolve to itself: a `subst` drive or an 8.3 short name
/// reaches a redirected tree without any reparse attribute on the prefix.
pub fn check(p: &WinPath) -> Result<(), MoiraError> {
    for prefix in p.prefixes() {
        let h = open_handle(&prefix, FILE_READ_ATTRIBUTES)?;
        let (attrs, tag) = attribute_tag(&h, &prefix)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(MoiraError::new(
                Code::Reparse,
                format!(
                    "{} passes through a reparse point at {} (tag {:#010x}: junction, symbolic link or mount point); use the real path",
                    escape(p.as_str()),
                    escape(prefix.as_str()),
                    tag
                ),
            ));
        }
        let final_str = final_path_of(&h, &prefix)?;
        compare_prefix(p, &prefix, &final_str)?;
    }
    Ok(())
}

/// A prefix must resolve to itself. A final path that is not a drive letter
/// (mapped network drive, volume GUID) is `MOIRA-E-FS`; any other difference
/// is `MOIRA-E-REPARSE`.
fn compare_prefix(whole: &WinPath, prefix: &WinPath, final_str: &str) -> Result<(), MoiraError> {
    let Some(resolved) = parse_final(final_str) else {
        return Err(MoiraError::new(
            Code::Fs,
            format!(
                "{} resolves at {} to {}, which is not a local drive-letter path (mapped network drive, UNC or volume GUID)",
                escape(whole.as_str()),
                escape(prefix.as_str()),
                escape(final_str)
            ),
        ));
    };
    if same_components(prefix.as_str(), resolved.as_str()) {
        return Ok(());
    }
    let why = if prefix.as_str().to_lowercase() == resolved.as_str().to_lowercase() {
        "letter case differs outside ASCII; type the path with its exact case"
    } else {
        "it passes through a redirection (a link, a subst drive or a short 8.3 name); use the real path"
    };
    Err(MoiraError::new(
        Code::Reparse,
        format!(
            "{} cannot be accepted at {} (it resolves to {}): {why}",
            escape(whole.as_str()),
            escape(prefix.as_str()),
            escape(resolved.as_str())
        ),
    ))
}

/// Component-wise equality ignoring ASCII case only: folding other letters
/// would depend on the volume's case table.
pub(crate) fn same_components(a: &str, b: &str) -> bool {
    let mut x = a.split('\\');
    let mut y = b.split('\\');
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(l), Some(r)) if l.eq_ignore_ascii_case(r) => {}
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    #[test]
    fn components_compare_ignoring_ascii_case_only() {
        assert!(same_components(r"C:\Users\Abc", r"C:\users\ABC"));
        assert!(same_components(r"C:\", r"C:\"));
        assert!(!same_components(r"C:\LONGDI~1", r"C:\LongDirName"));
        assert!(!same_components(r"Q:\a", r"C:\x\a"));
        assert!(!same_components(r"C:\a", r"C:\a\b"));
        assert!(!same_components("C:\\\u{e9}", "C:\\\u{c9}"));
    }

    fn wp(s: &str) -> WinPath {
        WinPath::from_trusted(s.to_string())
    }

    #[test]
    fn non_ascii_case_difference_has_its_own_message_under_the_reparse_code() {
        let e = compare_prefix(&wp("C:\\\u{e9}a"), &wp("C:\\\u{e9}a"), "\\\\?\\C:\\\u{c9}a").unwrap_err();
        assert_eq!(e.code(), Code::Reparse);
        assert!(e.message().contains("letter case differs outside ASCII"), "{e}");
    }

    #[test]
    fn ordinary_redirection_keeps_the_redirection_message() {
        let e = compare_prefix(&wp(r"Q:\a"), &wp(r"Q:\a"), r"\\?\C:\x\a").unwrap_err();
        assert_eq!(e.code(), Code::Reparse);
        assert!(e.message().contains("redirection"), "{e}");
    }

    #[test]
    fn final_path_that_is_not_a_drive_letter_is_refused_as_fs() {
        for f in [r"\\?\UNC\server\share\a", r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\a"] {
            let e = compare_prefix(&wp(r"Z:\a"), &wp(r"Z:\a"), f).unwrap_err();
            assert_eq!(e.code(), Code::Fs, "{f}");
        }
    }

    #[test]
    fn matching_final_path_is_accepted_whatever_the_ascii_case() {
        compare_prefix(&wp(r"C:\a\B"), &wp(r"C:\a\B"), r"\\?\C:\A\b").unwrap();
    }

    #[test]
    fn dotdot_after_a_junction_is_refused_at_the_junction() {
        let base = tempfile::Builder::new().prefix("moira-test-").tempdir().unwrap();
        let real = base.path().join("real");
        std::fs::create_dir_all(real.join("x")).unwrap();
        let link = base.path().join("j");
        let out = Command::new("cmd")
            .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), real.display()))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));

        let p = WinPath::from_trusted(format!("{}\\x\\..", link.display()));
        let err = check(&p).unwrap_err();
        assert_eq!(err.code(), Code::Reparse, "{err}");
    }
}
