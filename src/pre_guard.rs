//! What the PreToolUse hook refuses before it records anything: recursive
//! deletes (G1), the subcommands reserved to the operator typed as a command
//! (G2), and writes into moira's configuration and database folders (G3). The
//! decision reads what the tokenizer returned, and for what it cannot read
//! (opaque text, an unresolved folder, a spent budget) a scan of the raw text.
//! Each refusal is the sentence the agent is shown.

use std::path::Path;

use crate::candidates::{self, Selection};
use crate::paths::{self, Dirs};

/// Characters of a segment quoted in a refusal.
const SEGMENT_CHARS: usize = 200;

/// The refusal of a shell call, or `None` when it goes through. `dirs` is
/// asked for only when a path has to be compared.
pub fn shell(command: &str, selection: &Selection, dirs: &dyn Fn() -> Option<Dirs>) -> Option<String> {
    if let Some(d) = selection.deletions.first() {
        return Some(delete_message(&d.segment, &d.targets, d.mirror));
    }
    if let Some((segment, mirror)) = opaque_delete(command) {
        return Some(delete_message(&segment, &[], mirror));
    }
    if let Some(sub) = selection.moira_subcommands.first() {
        return Some(format!(
            "G2 reserved command: `moira {sub}` is reserved to the operator at a console (the hook is run by Claude Code, not by a tool call); do not run it from a tool call"
        ));
    }
    if !selection.placed.is_empty() {
        if let Some(dirs) = dirs() {
            if let Some(p) = selection.placed.iter().find(|p| under_data(p, &dirs)) {
                return Some(data_message(p));
            }
        }
    }
    named_data_dir(command).map(|segment| data_message(&segment))
}

/// The refusal of a write tool aimed at `path`.
pub fn written(path: &str, dirs: &dyn Fn() -> Option<Dirs>) -> Option<String> {
    let under = dirs().is_some_and(|d| under_data(path, &d));
    (under || mentions_data_dir(path)).then(|| data_message(path))
}

fn delete_message(segment: &str, targets: &[String], mirror: bool) -> String {
    let named = targets
        .iter()
        .map(|t| if t.contains(char::is_whitespace) { format!("\"{t}\"") } else { t.clone() })
        .collect::<Vec<_>>()
        .join(" ");
    let named = if named.is_empty() { "<path>".to_string() } else { clip(&named) };
    let segment = clip(segment);
    if mirror {
        format!(
            "G1 mirror delete: robocopy /MIR and /PURGE delete in the destination; run `moira rm {named}` yourself on the destination, then copy; it moves the folder to the trash when a valid right covers it and refuses otherwise, and if it refuses, leave the folder and name it in your report (refused: {segment})"
        )
    } else {
        format!(
            "G1 recursive delete: run `moira rm {named}` yourself; it moves each folder to the trash when a valid right covers it and refuses otherwise, and if it refuses, leave the folder and name it in your report (refused: {segment})"
        )
    }
}

fn data_message(what: &str) -> String {
    format!(
        "G3 moira data: moira's configuration and database are not written by tool calls; use moira commands (refused: {})",
        clip(what)
    )
}

fn flat(text: &str) -> String {
    text.trim().chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn clip(text: &str) -> String {
    let flat = flat(text);
    match flat.char_indices().nth(SEGMENT_CHARS) {
        Some((end, _)) => format!("{}...", &flat[..end]),
        None => flat,
    }
}

/// `path` is inside the configuration or the database folder. A folder that
/// cannot be compared (it does not exist, a path moira does not read) is not.
fn under_data(path: &str, dirs: &Dirs) -> bool {
    let mut roots = vec![&dirs.config_dir];
    if dirs.db_dir != dirs.config_dir {
        roots.push(&dirs.db_dir);
    }
    roots.into_iter().any(|root| paths::is_under(Path::new(path), root).unwrap_or(false))
}

/// The words of a segment with their byte offsets: runs of letters, digits and
/// the characters of options and paths.
fn tokens(segment: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in segment.char_indices() {
        let word = c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '\\' | ':' | '$' | '%');
        match (word, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                out.push((s, &segment[s..i]));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        out.push((s, &segment[s..]));
    }
    out
}

fn inside(spans: &[(usize, usize)], at: usize) -> bool {
    let k = spans.partition_point(|&(s, _)| s <= at);
    k > 0 && at < spans[k - 1].1
}

/// A recursive delete anywhere in the raw text, whoever runs it: the text of
/// `sh -c`, `eval`, `iex` or a PowerShell block is not read by the tokenizer.
/// Here-document bodies, comments and the commands that only print or name
/// files do not count, nor does `git rm` or a `moira` subcommand. Returns the
/// segment and whether it is a robocopy mirror.
fn opaque_delete(command: &str) -> Option<(String, bool)> {
    let clean = candidates::without_bodies(command);
    let free = candidates::free_text_spans(&clean);
    let quoted = candidates::data_quote_spans(&clean);
    for (s, e) in candidates::command_segments(&clean) {
        let segment = &clean[s..e];
        let runs_text = candidates::segment_command(segment).is_some_and(|c| candidates::stem(c) == "invoke-expression");
        let mut verb: Option<String> = None;
        let mut before = String::new();
        for (off, token) in tokens(segment) {
            if inside(&free, s + off) || (!runs_text && inside(&quoted, s + off)) {
                continue;
            }
            let name = candidates::stem(token);
            if token == "--" {
                verb = None;
            } else if matches!(name.as_str(), "rm" | "ri" | "remove-item" | "rmdir" | "rd" | "del" | "erase" | "find" | "robocopy") {
                verb = if matches!(before.as_str(), "git" | "moira") { None } else { Some(name.clone()) };
            } else if let Some(v) = &verb {
                let hit = match v.as_str() {
                    "rm" | "ri" | "remove-item" => candidates::recursive_flag(token),
                    "rmdir" | "rd" | "del" | "erase" => candidates::recursive_flag(token) || candidates::subtree_switch(token),
                    "find" => token == "-delete",
                    _ => candidates::mirror_switch(token),
                };
                if hit {
                    return Some((segment.to_string(), v == "robocopy"));
                }
            }
            before = name;
        }
    }
    None
}

/// The first segment that names the configuration or the database folder
/// through an application-data folder and neither only reads nor is a `moira`
/// command. A redirection makes a reading command a writer.
fn named_data_dir(command: &str) -> Option<String> {
    let clean = candidates::without_bodies(command);
    for (s, e) in candidates::command_segments(&clean) {
        let segment = &clean[s..e];
        if !mentions_data_dir(segment) {
            continue;
        }
        let name = candidates::segment_command(segment).map(candidates::stem).unwrap_or_default();
        let reads = (candidates::READ_VERBS.contains(&name.as_str()) && name != "find")
            || matches!(name.as_str(), "moira" | "cd" | "pushd" | "sl" | "set-location" | "push-location");
        let prose = matches!(name.as_str(), "git" | "gh") && candidates::free_text_command(segment);
        if (reads && !segment.contains('>')) || prose {
            continue;
        }
        return Some(segment.to_string());
    }
    None
}

/// The text names `AppData\Roaming\moira`, `AppData\Local\moira`, or a
/// variable form of them (`%APPDATA%\moira`, `$env:LOCALAPPDATA\moira`,
/// `${APPDATA}/moira`, `$LOCALAPPDATA/moira`), whatever the case.
fn mentions_data_dir(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    fn seps(s: &str) -> &str {
        s.trim_start_matches(['\\', '/'])
    }
    let moira_follows = |rest: &str| {
        let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
        let after = seps(rest);
        after.len() < rest.len()
            && after.strip_prefix("moira").is_some_and(|tail| !tail.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
    };
    lower.match_indices("appdata").any(|(i, _)| {
        let rest = &lower[i + "appdata".len()..];
        let folder = seps(rest);
        let by_folder = folder.len() < rest.len()
            && ["roaming", "local"].iter().any(|d| folder.strip_prefix(d).is_some_and(&moira_follows));
        let before = &lower[..i];
        let before = before.strip_suffix("local").unwrap_or(before);
        let by_variable = ["%", "$env:", "${env:", "${", "$"].iter().any(|p| before.ends_with(p))
            && moira_follows(rest.strip_prefix(['%', '}']).unwrap_or(rest));
        by_folder || by_variable
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::candidates::{select_within, Expansions, ShellKind};

    fn selection(command: &str, shell: ShellKind) -> Selection {
        select_within(command, shell, r"C:\work", &Expansions::default(), None)
    }

    fn refusal(command: &str) -> Option<String> {
        shell(command, &selection(command, ShellKind::Bash), &|| None)
    }

    #[test]
    fn the_data_folder_forms_are_named_whatever_the_case() {
        for t in [
            r"C:\Users\u\AppData\Local\moira\moira.db",
            r"c:/users/u/appdata/roaming/Moira/config.toml",
            r"%LOCALAPPDATA%\moira",
            r"%LocalAppData%\Moira\x",
            r"$env:APPDATA\moira\x",
            r"${env:LOCALAPPDATA}\moira",
            "\"$env:LOCALAPPDATA\\moira\\x\"",
            "$LOCALAPPDATA/moira/x",
            "${APPDATA}/moira",
            r"%APPDATA%\moira",
            r"%APPDATA%\\moira",
        ] {
            assert!(mentions_data_dir(t), "{t}");
        }
        for t in [
            r"C:\Users\u\AppData\Local\moirai\x",
            r"C:\Users\u\AppData\Local\Temp\moira",
            r"%LOCALAPPDATA%\other",
            "$env:APPDATA",
            r"AppData\Local",
            r"moira\AppData",
        ] {
            assert!(!mentions_data_dir(t), "{t}");
        }
    }

    #[test]
    fn a_spent_budget_leaves_the_raw_text_filets() {
        let past = Instant::now() - Duration::from_secs(1);
        let run = |command: &str| {
            let sel = select_within(command, ShellKind::Bash, r"C:\work", &Expansions::default(), Some(past));
            shell(command, &sel, &|| None)
        };
        assert!(run("sh -c 'rm -rf x'").is_some_and(|m| m.starts_with("G1")));
        assert!(run("echo hi > $LOCALAPPDATA/moira/x").is_some_and(|m| m.starts_with("G3")));
        assert_eq!(run("echo hi"), None);
        assert_eq!(run("ls -la"), None);
    }

    #[test]
    fn a_recursive_delete_the_tokenizer_reads_names_its_targets() {
        let m = refusal("rm -rf a 'b c' -- -d").unwrap();
        assert!(m.contains("moira rm a \"b c\" -d"), "{m}");
        let m = refusal("find a b -name x -delete").unwrap();
        assert!(m.contains("moira rm a b`"), "{m}");
        let m = refusal("rd /s /q x").unwrap();
        assert!(m.contains("moira rm x"), "{m}");
        let m = refusal("sh -c 'rm -rf x'").unwrap();
        assert!(m.contains("moira rm <path>"), "{m}");
    }

    #[test]
    fn the_quoted_segment_is_cut_at_two_hundred_characters_and_stays_on_one_line() {
        let long = format!("rm -rf {}", "a".repeat(500));
        let m = refusal(&long).unwrap();
        assert!(m.contains("..."), "{m}");
        assert!(m.chars().count() < 700, "{}", m.chars().count());
        assert_eq!(refusal("rm -rf \"a\nb\"").unwrap().lines().count(), 1);
    }

    #[test]
    fn a_command_that_is_none_of_the_three_rules_passes() {
        for c in ["ls", "echo rm -rf x", "git rm -r --cached x", "moira ls", "rm -f x", "mkdir a", "cat $APPDATA/moira/x"] {
            assert_eq!(refusal(c), None, "{c}");
        }
    }
}
