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
        let same = parse_final(&final_str).is_some_and(|f| same_components(prefix.as_str(), f.as_str()));
        if !same {
            return Err(MoiraError::new(
                Code::Reparse,
                format!(
                    "{} passes through a redirection at {} (it resolves to {}): a link, a subst drive or a short 8.3 name; use the real path",
                    escape(p.as_str()),
                    escape(prefix.as_str()),
                    escape(&final_str)
                ),
            ));
        }
    }
    Ok(())
}

/// Component-wise equality ignoring ASCII case only: folding other letters
/// would depend on the volume's case table.
fn same_components(a: &str, b: &str) -> bool {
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
