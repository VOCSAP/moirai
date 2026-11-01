//! Can a non-elevated process create `<volume>:\.moira-trash` and rename a
//! directory into it on the same volume?
//!
//! Only empty directories created by this run are removed, with the
//! non-recursive `remove_dir`. A pre-existing trash directory is left alone.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process;

fn os_err(e: &io::Error) -> String {
    format!("Err({e}, os error {:?})", e.raw_os_error())
}

fn try_rename(src: &Path, dst: &Path) -> String {
    match fs::create_dir(src) {
        Err(e) => format!("src-create {}", os_err(&e)),
        Ok(()) => match fs::rename(src, dst) {
            Ok(()) => {
                let cleanup = fs::remove_dir(dst).map(|_| "Ok".to_string()).unwrap_or_else(|e| os_err(&e));
                format!("Ok (cleanup {cleanup})")
            }
            Err(e) => {
                let cleanup = fs::remove_dir(src).map(|_| "Ok".to_string()).unwrap_or_else(|e| os_err(&e));
                format!("{} (cleanup src {cleanup})", os_err(&e))
            }
        },
    }
}

fn probe_volume(letter: char) {
    let root = PathBuf::from(format!("{letter}:\\"));
    if !root.is_dir() {
        println!("{letter}: NO-VOLUME");
        return;
    }
    let trash = root.join(".moira-trash");
    if fs::symlink_metadata(&trash).is_ok() {
        println!("{letter}: PRE-EXISTING {}, left untouched", trash.display());
        return;
    }
    if let Err(e) = fs::create_dir(&trash) {
        println!("{letter}: create_dir {}", os_err(&e));
        return;
    }
    let pid = process::id();
    let from_root = try_rename(
        &root.join(format!(".moira-probe-src-{pid}")),
        &trash.join(format!("from-root-{pid}")),
    );
    let mut line = format!("{letter}: create_dir Ok; rename root->trash {from_root}");

    let temp = std::env::temp_dir();
    let temp_on_volume = temp
        .to_string_lossy()
        .chars()
        .next()
        .map(|c| c.eq_ignore_ascii_case(&letter))
        .unwrap_or(false);
    if temp_on_volume {
        let from_temp = try_rename(
            &temp.join(format!("moira-probe-src-{pid}")),
            &trash.join(format!("from-temp-{pid}")),
        );
        line.push_str(&format!("; rename %TEMP%->trash {from_temp}"));
    }

    let cleanup = fs::remove_dir(&trash).map(|_| "Ok".to_string()).unwrap_or_else(|e| os_err(&e));
    println!("{line}; cleanup trash {cleanup}");
}

fn main() {
    let letters: Vec<char> = std::env::args()
        .skip(1)
        .filter_map(|a| a.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if letters.is_empty() {
        eprintln!("usage: trash_root <drive letter>...");
        process::exit(2);
    }
    for letter in letters {
        probe_volume(letter);
    }
}
