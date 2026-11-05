//! The candidate paths a Bash or PowerShell command names. Pure text work: no
//! disk access and no environment, only the values handed in. The text only
//! selects what moira looks at before and after the call; the disk delta alone
//! decides whether anything was created, so a wrong guess costs one reading
//! and never grants a right.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::path;

pub const MAX_CANDIDATES: usize = 64;
/// All variables of a command together, names and values.
const MAX_VARS_BYTES: usize = 64 * 1024;
/// How deep `( ... )` is followed.
const MAX_DEPTH: usize = 64;
/// Characters read and variable bytes expanded, all told; past it the text ends.
const MAX_STEPS: usize = 4 << 20;
/// Text past this many bytes is not read.
const MAX_COMMAND: usize = 1 << 20;
/// A word longer than this is not a path.
const MAX_WORD: usize = 4096;
/// The tokenizer gives up after this many words turned into paths, kept or not.
const MAX_ATTEMPTS: usize = 1024;

// Unquoted brace and comma stand-ins, so a quoted `{a,b}` stays literal.
const OPEN: char = '\u{E000}';
const COMMA: char = '\u{E001}';
const CLOSE: char = '\u{E002}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    PowerShell,
}

/// The only environment values a command may expand to. Anything else drops
/// the token.
#[derive(Debug, Clone, Default)]
pub struct Expansions {
    pub home: Option<String>,
    pub temp: Option<String>,
    pub tmp: Option<String>,
    pub tmpdir: Option<String>,
    pub userprofile: Option<String>,
    pub appdata: Option<String>,
    pub localappdata: Option<String>,
    /// `CDPATH` is set in the hook environment: a relative `cd` may go elsewhere.
    pub cdpath: bool,
}

/// What the command that names a path does with it, as far as the text says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    /// A move verb names it: whatever appears there arrived by a rename, which
    /// across volumes looks like a creation, so nothing may be granted for it.
    pub moved: bool,
    /// Every verb that names it only reads: it can give no right.
    pub read: bool,
    /// It is where the command writes (redirection, `touch`, a copy destination,
    /// `-OutFile`...): only there does a changed existing file count.
    pub writer: bool,
}

/// One path a command names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub path: String,
    pub role: Role,
}

/// A temporary or named folder where the command may make a folder it does not
/// name, canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    pub path: String,
    /// Named by a generator (`mktemp -d`), which gives the folder a name of a
    /// known shape.
    pub generator: bool,
    /// The shape of that name; `Some` exactly when `generator` is.
    pub pattern: Option<NamePattern>,
}

/// The name a generator gives its folder: `prefix` then `random` letters and digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamePattern {
    pub prefix: String,
    pub random: usize,
}

impl NamePattern {
    pub fn matches(&self, name: &str) -> bool {
        name.strip_prefix(self.prefix.as_str())
            .is_some_and(|rest| rest.chars().count() == self.random && rest.chars().all(|c| c.is_ascii_alphanumeric()))
    }
}

/// One end of a move the command text announces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A path the text names in full, canonical.
    Resolved(String),
    /// Somewhere at or below `folder`: the static part of a dynamic word, or
    /// the static folder of a glob.
    Prefix { folder: String },
    /// A new name for the source, which stays in its folder: `ren`, `rename`
    /// of cmd, `Rename-Item` and `mv -T`.
    SameParentRename,
    /// The text does not say where.
    Unknown,
}

/// A move verb the command runs, with what it moves and where to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncedMove {
    pub verb: String,
    pub sources: Vec<Endpoint>,
    pub destination: Endpoint,
}

/// A recursive delete the command text shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    pub verb: String,
    /// The command as read: its verb and its words.
    pub segment: String,
    /// What it deletes, as written; empty when the text names nothing.
    pub targets: Vec<String>,
    /// `robocopy /MIR` or `/PURGE`: what goes is in the destination, `targets` is that destination.
    pub mirror: bool,
}

/// Announced moves kept per command; one more stands for those past the bound.
const MAX_ANNOUNCED: usize = 64;
/// Deletions, reserved subcommands and written places kept per command.
const MAX_GUARD: usize = 128;

/// What a command selects to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub candidates: Vec<Candidate>,
    /// Folders a verb that can make one names, never those only a move verb or
    /// a reading verb names.
    pub zones: Vec<Zone>,
    /// Every verb of the command only reads (and nothing is redirected to a
    /// file): what appears in the working folder is no sign of work there.
    pub read_only: bool,
    /// A move verb (`mv`, `move`, `ren`, `rename`, `Move-Item`, `mi`,
    /// `Rename-Item`, `git mv`, `robocopy /MOV`) appears anywhere in the
    /// command, whatever its arguments: what arrives in a folder may then have
    /// been renamed or copied there, with a fresh identity and creation date.
    pub moves: bool,
    /// The moves a visible verb announces. A verb seen only inside the text of
    /// a script, or text left unread, gives a move with an unknown destination.
    pub announced: Vec<AnnouncedMove>,
    /// The recursive deletes the verbs show, wrappers and prefixes looked through.
    pub deletions: Vec<Deletion>,
    /// The subcommands (`grant`, `config accept`...) a `moira` command word is given.
    pub moira_subcommands: Vec<String>,
    /// Canonical paths a verb writes or moves, and zones where it makes entries.
    pub placed: Vec<String>,
}

/// A zone as the parser saw it, with whether only inert verbs name it so far.
struct ZoneNote {
    path: String,
    pattern: Option<NamePattern>,
    inert: bool,
}

/// Zones kept per command.
const MAX_ZONES: usize = 8;
/// Nesting of `$(...)` and backticks that is looked into.
const MAX_SUB_LEVEL: usize = 4;
/// Text of command substitutions looked into, all told, with a fixed cost each.
const MAX_SUB_BYTES: usize = 256 * 1024;
const SUB_COST: usize = 256;
/// A command substitution longer than this is not looked into.
const MAX_SUB_TEXT: usize = 64 * 1024;
/// Command substitutions kept per text.
const MAX_SUBS: usize = 16;

/// Verbs that only read what they name: a deny-list for grants, so a verb that
/// is not here keeps the general rule. A reader can be pointed at a file while
/// something else writes it (`tail app.log`), and its argument is never evidence
/// that this call made anything.
pub(crate) const READ_VERBS: &[&str] = &[
    "ls", "dir", "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "find", "fd", "wc", "stat",
    "file", "du", "df", "diff", "cmp", "md5sum", "sha1sum", "sha256sum", "readlink", "realpath", "basename", "dirname",
    "echo", "printf", "test", "[", "[[", "which", "type", "tree", "jq", "sort", "uniq", "cut", "xxd", "od", "strings",
    "get-childitem", "gci", "get-content", "gc", "get-item", "gi", "test-path", "select-string", "sls", "get-filehash",
    "measure-object", "resolve-path", "split-path", "join-path", "write-output", "write-host", "out-host", "get-location",
];

/// `git` subcommands that only read.
const READ_GIT: &[&str] = &["status", "log", "diff", "show", "ls-files", "blame", "grep", "rev-parse"];

/// Verbs whose every argument is a place they write.
const WRITE_VERBS: &[&str] =
    &["touch", "tee", "mkdir", "md", "ni", "new-item", "set-content", "sc", "add-content", "ac", "out-file"];

/// The role the verb `name` gives the paths in `args`. `sed` and `awk` read
/// unless they are told to edit in place.
fn verb_role(name: &str, args: &[Word]) -> Role {
    let flag = |f: &dyn Fn(&str) -> bool| args.iter().any(|a| !a.dynamic && f(&a.text));
    let in_place = |t: &str| t == "--in-place" || t.starts_with("--in-place=") || (t.starts_with('-') && !t.starts_with("--") && t.contains('i'));
    let mut role = Role { moved: is_move(name, args), ..Role::default() };
    match name {
        "sed" if flag(&in_place) => role.writer = true,
        "sed" => role.read = true,
        "awk" | "gawk" if !flag(&|t: &str| t == "inplace") => role.read = true,
        _ if READ_VERBS.contains(&name) || name.starts_with("format-") => role.read = true,
        _ if WRITE_VERBS.contains(&name) => role.writer = true,
        _ => {}
    }
    role
}

/// Up to [`MAX_CANDIDATES`] absolute canonical Windows paths, in order of
/// appearance, without duplicates. `cwd` must itself be a canonical path.
pub fn candidates(command: &str, shell: ShellKind, cwd: &str, exp: &Expansions) -> Vec<String> {
    candidates_within(command, shell, cwd, exp, None).into_iter().map(|c| c.path).collect()
}

/// [`candidates`] with the move marks, giving up at `deadline` with what was found so far.
pub fn candidates_within(
    command: &str,
    shell: ShellKind,
    cwd: &str,
    exp: &Expansions,
    deadline: Option<Instant>,
) -> Vec<Candidate> {
    select_within(command, shell, cwd, exp, deadline).candidates
}

/// [`candidates_within`] with the zones the command names and whether it only reads.
pub fn select_within(
    command: &str,
    shell: ShellKind,
    cwd: &str,
    exp: &Expansions,
    deadline: Option<Instant>,
) -> Selection {
    let text = match command.char_indices().nth(MAX_COMMAND) {
        Some((end, _)) => &command[..end],
        None => command,
    };
    let roots = [&exp.temp, &exp.tmp, &exp.tmpdir]
        .into_iter()
        .flatten()
        .filter_map(|r| resolve(r, None, shell, exp))
        .map(|p| p.to_ascii_lowercase())
        .collect();
    let subs_left = Cell::new(MAX_SUB_BYTES);
    // A function may change the folder, or `TMPDIR`, where the text shows nothing.
    let functions = shell == ShellKind::Bash && defines_function(text);
    let vars = Vars { tmpdir_unsafe: shell == ShellKind::Bash && (functions || tmpdir_assigned(text)), ..Vars::default() };
    let mut parser = Parser::new(text, shell, exp, resolve(cwd, None, shell, exp), vars, deadline, roots, 0, &subs_left);
    parser.poisoned = functions;
    parser.run();
    parser.placed.extend(parser.zones.iter().filter(|z| !z.inert).map(|z| z.path.clone()));
    // A library call that moves shows in no word; a text cut at the bound is unread.
    parser.moves |= mentions_library_move(text) || text.len() < command.len();
    if text.len() < command.len() && mentions_move(&command[text.len()..]) {
        parser.unknown_move("unread text");
    }
    if BACKSTOP && move_words(text) > parser.announced.len() {
        parser.unknown_move("unlisted move word");
    }
    Selection {
        candidates: parser.out,
        zones: parser
            .zones
            .into_iter()
            .filter(|z| !z.inert)
            .map(|z| Zone { path: z.path, generator: z.pattern.is_some(), pattern: z.pattern })
            .collect(),
        read_only: !parser.non_read,
        moves: parser.moves,
        announced: parser.announced,
        deletions: parser.deletions,
        moira_subcommands: parser.moira_subcommands,
        placed: parser.placed,
    }
}

/// `TMPDIR` written other than as a read (`$TMPDIR`, `${TMPDIR}`, `${TMPDIR:-/tmp}`).
fn tmpdir_assigned(text: &str) -> bool {
    text.replace("${TMPDIR:-/tmp}", "").replace("${TMPDIR}", "").replace("$TMPDIR", "").contains("TMPDIR")
}

/// The text defines a shell function (`name() {`, `function name`).
fn defines_function(text: &str) -> bool {
    text.match_indices("()").any(|(at, _)| {
        text[..at].trim_end_matches([' ', '\t']).chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    }) || text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| w == "function")
}

/// Variables a command assigned, bounded: a value that does not fit, or a
/// variable past the bound, is unknown rather than stored.
#[derive(Clone, Default)]
struct Vars {
    map: HashMap<String, Option<String>>,
    bytes: usize,
    /// A variable was refused: a name that is not in `map` may still have a value.
    full: bool,
    /// `CDPATH` was assigned: a relative `cd` may go elsewhere.
    cdpath: bool,
    /// `TMPDIR` is assigned in the command, or a function may assign it: the
    /// folder `mktemp -d` uses is unknown.
    tmpdir_unsafe: bool,
}

impl Vars {
    fn get(&self, name: &str) -> Option<&Option<String>> {
        self.map.get(name)
    }

    fn size(name: &str, value: &Option<String>) -> usize {
        name.len() + value.as_ref().map_or(0, String::len)
    }

    fn set(&mut self, name: String, value: Option<String>) {
        self.cdpath |= name == "CDPATH";
        let old = self.map.get(&name).map_or(0, |v| Self::size(&name, v));
        let base = self.bytes - old;
        let value = if base + Self::size(&name, &value) > MAX_VARS_BYTES { None } else { value };
        if base + Self::size(&name, &value) > MAX_VARS_BYTES {
            self.map.remove(&name);
            self.bytes = base;
            self.full = true;
            return;
        }
        self.bytes = base + Self::size(&name, &value);
        self.map.insert(name, value);
    }
}

#[derive(Debug, Clone, Default)]
struct Word {
    text: String,
    /// Holds an expansion whose value is not known.
    dynamic: bool,
    /// Holds an unquoted `*`, `?` or `[`, or is too long to be a path.
    glob: bool,
    /// Bash `NAME=value`: the name and where the value starts in `text`.
    assign: Option<(String, usize)>,
    /// PowerShell `$name =`: the lower-case name.
    ps_assign: Option<String>,
    /// What the word held before its first unknown part.
    prefix: Option<String>,
    /// PowerShell `( ... )` the word holds: the text between the parentheses.
    sub: Option<String>,
    /// The word as written, for a dynamic word.
    src: Option<String>,
    /// The commands a process substitution `<( ... )` runs.
    process: Option<String>,
}

/// Notes the static prefix of a word once an unknown part has made it dynamic.
fn note_prefix(raw: &str, w: &mut Word) {
    if w.dynamic && w.prefix.is_none() {
        w.prefix = Some(raw.replace(OPEN, "{").replace(CLOSE, "}").replace(COMMA, ","));
    }
}

impl Word {
    fn plain(text: String) -> Word {
        Word { text, ..Word::default() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Seq,
    And,
    Or,
    Pipe,
    Bg,
    Open,
    Close,
}

enum Redir {
    /// The next word is written.
    Out,
    /// The next word is read or a descriptor.
    Skip,
    /// The next word is the text of a here-string.
    Text,
}

enum Tok {
    Word(Word),
    Op(Op),
    Redir(Redir),
}

struct Lexer<'a> {
    c: Vec<char>,
    i: usize,
    shell: ShellKind,
    exp: &'a Expansions,
    /// Delimiters of the heredocs whose bodies start at the next newline.
    heredocs: Vec<(String, bool)>,
    queue: VecDeque<Tok>,
    steps: usize,
    next_clock: usize,
    deadline: Option<Instant>,
    /// Text of the command substitutions read so far, not yet looked into;
    /// true for a PowerShell grouping parenthesis.
    subs: Vec<(String, bool)>,
    /// Some text was read without being looked into: a substitution too long
    /// or too many, a process substitution, a PowerShell script block, or the
    /// end of the text cut by a bound.
    unexamined: bool,
    /// A here-document was opened.
    heredoc_seen: bool,
    /// The bodies of the here-documents, bounded.
    heredoc_text: String,
    /// Where the text stopped being read, when it did.
    cut: Option<usize>,
    /// A command substitution left unread names a move verb.
    overflow_move: bool,
}

fn is_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn at(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }

    fn bash(&self) -> bool {
        self.shell == ShellKind::Bash
    }

    /// True once the step budget or the deadline is spent; the text then ends.
    fn exhausted(&mut self) -> bool {
        if self.steps <= MAX_STEPS && self.steps >= self.next_clock {
            self.next_clock = self.steps + 2048;
            if self.deadline.is_some_and(|d| Instant::now() >= d) {
                self.steps = MAX_STEPS + 1;
            }
        }
        if self.steps > MAX_STEPS {
            self.unexamined = true;
        }
        self.steps > MAX_STEPS
    }

    fn next(&mut self, vars: &Vars) -> Option<Tok> {
        loop {
            if let Some(t) = self.queue.pop_front() {
                return Some(t);
            }
            self.steps += 1;
            if self.exhausted() {
                self.cut.get_or_insert(self.i);
                self.i = self.c.len();
                return None;
            }
            let c = self.peek()?;
            match c {
                ' ' | '\t' | '\r' => self.i += 1,
                '\n' => {
                    self.i += 1;
                    self.skip_heredocs();
                    return Some(Tok::Op(Op::Seq));
                }
                '#' => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                '\\' if self.bash() && self.at(1) == Some('\n') => self.i += 2,
                '`' if !self.bash() && self.at(1) == Some('\n') => self.i += 2,
                ';' => {
                    self.i += 1;
                    if self.peek() == Some(';') {
                        self.i += 1;
                    }
                    return Some(Tok::Op(Op::Seq));
                }
                '&' => {
                    if self.at(1) == Some('&') {
                        self.i += 2;
                        return Some(Tok::Op(Op::And));
                    }
                    if self.bash() && self.at(1) == Some('>') {
                        self.i += 2;
                        if self.peek() == Some('>') {
                            self.i += 1;
                        }
                        return Some(Tok::Redir(Redir::Out));
                    }
                    self.i += 1;
                    if self.bash() {
                        return Some(Tok::Op(Op::Bg));
                    }
                }
                '|' => {
                    if self.at(1) == Some('|') {
                        self.i += 2;
                        return Some(Tok::Op(Op::Or));
                    }
                    self.i += 1;
                    if self.bash() && self.peek() == Some('&') {
                        self.i += 1;
                    }
                    return Some(Tok::Op(Op::Pipe));
                }
                '(' if self.bash() => {
                    self.i += 1;
                    return Some(Tok::Op(Op::Open));
                }
                ')' => {
                    self.i += 1;
                    if self.bash() {
                        return Some(Tok::Op(Op::Close));
                    }
                }
                ',' if !self.bash() => self.i += 1,
                '>' | '<' => {
                    if let Some(t) = self.redirect(c, vars) {
                        return Some(t);
                    }
                }
                _ => self.read_word(vars),
            }
        }
    }

    /// `None` when the operator produced no token (a heredoc, a comment, or a
    /// process substitution queued as a word).
    fn redirect(&mut self, c: char, vars: &Vars) -> Option<Tok> {
        if !self.bash() && c == '<' {
            if self.at(1) == Some('#') {
                self.i += 2;
                while self.i < self.c.len() && !(self.peek() == Some('#') && self.at(1) == Some('>')) {
                    self.i += 1;
                }
                self.i = (self.i + 2).min(self.c.len());
                return None;
            }
            self.read_word(vars);
            return None;
        }
        if self.at(1) == Some('(') && self.bash() {
            self.i += 1;
            let from = self.i;
            self.skip_balanced('(', ')');
            self.unexamined = true;
            let inner: String = self.c[from + 1..self.i.saturating_sub(1).max(from + 1)].iter().collect();
            self.queue.push_back(Tok::Word(Word { dynamic: true, process: Some(inner), ..Word::default() }));
            return None;
        }
        self.i += 1;
        if c == '>' {
            if self.peek() == Some('>') {
                self.i += 1;
            }
            return Some(Tok::Redir(match self.peek() {
                Some('&') => {
                    self.i += 1;
                    Redir::Skip
                }
                Some('|') => {
                    self.i += 1;
                    Redir::Out
                }
                _ => Redir::Out,
            }));
        }
        match self.peek() {
            Some('<') => {
                self.i += 1;
                if self.peek() == Some('<') {
                    self.i += 1;
                    return Some(Tok::Redir(Redir::Text));
                }
                let strip = self.peek() == Some('-');
                if strip {
                    self.i += 1;
                }
                let delim = self.heredoc_delimiter();
                self.heredoc_seen = true;
                self.heredocs.push((delim, strip));
                None
            }
            Some('&') | Some('>') => {
                self.i += 1;
                Some(Tok::Redir(Redir::Skip))
            }
            _ => Some(Tok::Redir(Redir::Skip)),
        }
    }

    fn heredoc_delimiter(&mut self) -> String {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.i += 1;
        }
        let mut d = String::new();
        while let Some(c) = self.peek() {
            match c {
                ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => break,
                '\'' | '"' => {
                    self.i += 1;
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == c {
                            break;
                        }
                        d.push(n);
                    }
                }
                '\\' => {
                    self.i += 1;
                    if let Some(n) = self.peek() {
                        d.push(n);
                        self.i += 1;
                    }
                }
                _ => {
                    d.push(c);
                    self.i += 1;
                }
            }
        }
        d
    }

    /// Called just after a newline: drops the body of every pending heredoc.
    fn skip_heredocs(&mut self) {
        for (delim, strip) in std::mem::take(&mut self.heredocs) {
            while self.i < self.c.len() {
                let start = self.i;
                while self.peek().is_some_and(|c| c != '\n') {
                    self.i += 1;
                }
                let line: String = self.c[start..self.i].iter().collect();
                if self.peek() == Some('\n') {
                    self.i += 1;
                }
                let line = line.trim_end_matches('\r');
                let line = if strip { line.trim_start_matches('\t') } else { line };
                if line == delim {
                    break;
                }
                if self.heredoc_text.len() < MAX_SUB_TEXT {
                    self.heredoc_text.push_str(line);
                    self.heredoc_text.push('\n');
                }
            }
        }
    }

    /// `self.i` is on `open`; moves past its matching `close`, skipping quoted text.
    fn skip_balanced(&mut self, open: char, close: char) {
        let mut depth = 0usize;
        let ps = !self.bash();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                c if c == open => depth += 1,
                c if c == close => {
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                '\'' => {
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == '\'' {
                            break;
                        }
                    }
                }
                '"' => {
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == '"' {
                            break;
                        }
                        if n == if ps { '`' } else { '\\' } {
                            self.i += 1;
                        }
                    }
                }
                '\\' if !ps => self.i += 1,
                '`' if ps => self.i += 1,
                _ => {}
            }
        }
    }

    /// Keeps the text between the delimiter at `from` and the one just passed,
    /// for a look at the commands it runs.
    fn note_sub(&mut self, from: usize) {
        self.keep_sub(from, false);
    }

    /// `note_sub` for a PowerShell grouping parenthesis: only the moves it
    /// runs are looked at.
    fn note_group(&mut self, from: usize) {
        self.keep_sub(from, true);
    }

    fn keep_sub(&mut self, from: usize, group: bool) {
        let end = self.i;
        if end <= from + 1 {
            return;
        }
        if self.subs.len() >= MAX_SUBS || end - from > MAX_SUB_TEXT {
            self.unexamined = true;
            self.overflow_move |= mentions_move(&self.c[from + 1..end].iter().collect::<String>());
            return;
        }
        let inner = &self.c[from + 1..end];
        let inner = match inner.last() {
            Some(')' | '`' | '}') => &inner[..inner.len() - 1],
            _ => inner,
        };
        self.subs.push((inner.iter().collect(), group));
    }

    fn put(raw: &mut String, w: &mut Word, ch: char) {
        if raw.len() >= MAX_WORD {
            w.glob = true;
        } else if ('\u{E000}'..='\u{E002}').contains(&ch) {
            raw.push('\u{FFFD}');
        } else {
            raw.push(ch);
        }
    }

    fn ends_word(&self, c: char) -> bool {
        if self.bash() {
            matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>')
        } else {
            matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | ')' | '>' | ',')
        }
    }

    /// Reads one word, expands what it may and queues the result.
    fn read_word(&mut self, vars: &Vars) {
        let start = self.i;
        let ps = !self.bash();
        let mut w = Word::default();
        let mut raw = String::new();
        let mut quoted = false;
        if ps {
            if let Some(name) = self.ps_assign_target() {
                w.ps_assign = Some(name);
                self.queue.push_back(Tok::Word(w));
                return;
            }
        }
        while let Some(c) = self.peek() {
            self.steps += 1;
            note_prefix(&raw, &mut w);
            if self.ends_word(c) || self.exhausted() {
                break;
            }
            match c {
                '\\' if !ps => {
                    self.i += 1;
                    match self.peek() {
                        Some('\n') => self.i += 1,
                        Some(n) => {
                            Self::put(&mut raw, &mut w, n);
                            self.i += 1;
                            quoted = true;
                        }
                        None => {}
                    }
                }
                '`' if ps => {
                    self.i += 1;
                    if let Some(n) = self.peek() {
                        self.i += 1;
                        if n != '\n' {
                            let n = match n {
                                'n' => '\n',
                                't' => '\t',
                                'r' => '\r',
                                '0' => '\0',
                                'a' => '\u{7}',
                                n => n,
                            };
                            Self::put(&mut raw, &mut w, n);
                            quoted = true;
                        }
                    }
                }
                '`' => {
                    let from = self.i;
                    self.i += 1;
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == '`' {
                            break;
                        }
                        if n == '\\' {
                            self.i += 1;
                        }
                    }
                    self.note_sub(from);
                    w.dynamic = true;
                }
                '\'' => {
                    quoted = true;
                    self.i += 1;
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == '\'' {
                            if ps && self.peek() == Some('\'') {
                                self.i += 1;
                                Self::put(&mut raw, &mut w, '\'');
                                continue;
                            }
                            break;
                        }
                        Self::put(&mut raw, &mut w, n);
                    }
                }
                '"' => {
                    quoted = true;
                    self.i += 1;
                    self.read_double(&mut raw, &mut w, vars);
                }
                '$' => self.dollar(&mut raw, &mut w, vars, false),
                '~' if !quoted
                    && (raw.is_empty() || w.assign.as_ref().is_some_and(|(_, off)| *off == raw.len())) =>
                {
                    self.tilde(&mut raw, &mut w, vars);
                }
                '*' | '?' | '[' => {
                    w.glob = true;
                    Self::put(&mut raw, &mut w, c);
                    self.i += 1;
                }
                '{' | '(' if ps => {
                    let from = self.i;
                    self.skip_balanced(c, if c == '{' { '}' } else { ')' });
                    if c == '{' {
                        self.unexamined = true;
                        self.overflow_move |= mentions_move(&self.c[from..self.i].iter().collect::<String>());
                    }
                    if c == '(' {
                        self.note_group(from);
                        if w.sub.is_none() && self.i - from <= MAX_WORD {
                            let inner: String = self.c[from + 1..self.i].iter().collect();
                            w.sub = Some(inner.strip_suffix(')').unwrap_or(&inner).to_string());
                        }
                    }
                    w.dynamic = true;
                }
                '@' if ps && matches!(self.at(1), Some('(' | '{')) => {
                    self.i += 1;
                    let open = self.peek().unwrap_or('(');
                    let from = self.i;
                    self.skip_balanced(open, if open == '{' { '}' } else { ')' });
                    self.note_group(from);
                    w.dynamic = true;
                }
                '@' if ps && matches!(self.at(1), Some('\'' | '"')) && self.here_string() => quoted = true,
                '@' if ps && raw.is_empty() && self.at(1).is_some_and(|n| n.is_ascii_alphabetic() || n == '_') => {
                    // A splatted `@name` stands for parameters the text does not show.
                    self.i += 1;
                    while self.peek().is_some_and(|n| n.is_ascii_alphanumeric() || n == '_') {
                        self.i += 1;
                    }
                    w.dynamic = true;
                }
                '{' | '}' | ',' => {
                    let stand_in = match c {
                        '{' => OPEN,
                        '}' => CLOSE,
                        _ => COMMA,
                    };
                    if raw.len() >= MAX_WORD {
                        w.glob = true;
                    } else {
                        raw.push(stand_in);
                    }
                    self.i += 1;
                }
                '=' if !ps && w.assign.is_none() && !quoted && !w.dynamic && is_name(&raw) => {
                    w.assign = Some((raw.clone(), raw.len() + 1));
                    raw.push('=');
                    self.i += 1;
                }
                _ => {
                    Self::put(&mut raw, &mut w, c);
                    self.i += 1;
                }
            }
        }
        note_prefix(&raw, &mut w);
        if self.i == start {
            self.i += 1;
            return;
        }
        if w.dynamic && self.i - start <= MAX_WORD {
            w.src = Some(self.c[start..self.i].iter().collect());
        }
        let next = self.peek();
        let digits = raw.chars().all(|c| c.is_ascii_digit());
        let fd = !raw.is_empty()
            && !quoted
            && !w.dynamic
            && ((next == Some('>') && (digits || (ps && raw == "*"))) || (!ps && next == Some('<') && digits));
        if fd {
            return;
        }
        if raw.matches(OPEN).count() > 16 {
            w.glob = true;
        }
        if w.assign.is_some() || w.glob || !raw.contains(OPEN) {
            w.text = raw.replace(OPEN, "{").replace(CLOSE, "}").replace(COMMA, ",");
            self.queue.push_back(Tok::Word(w));
            return;
        }
        let mut variants = Vec::new();
        expand_braces(&raw, &mut variants);
        for text in variants {
            let mut v = w.clone();
            if text.contains("{") && text.contains("..") {
                v.dynamic = true;
            }
            v.text = text;
            self.queue.push_back(Tok::Word(v));
        }
    }

    /// A PowerShell `$name =` at the start of a command: consumes it and
    /// returns the lower-case name.
    fn ps_assign_target(&mut self) -> Option<String> {
        if self.peek() != Some('$') {
            return None;
        }
        let mut j = self.i + 1;
        let mut name = String::new();
        while let Some(&c) = self.c.get(j) {
            if c.is_ascii_alphanumeric() || c == '_' || c == ':' {
                name.push(c);
                j += 1;
            } else {
                break;
            }
        }
        if name.is_empty() {
            return None;
        }
        while matches!(self.c.get(j), Some(' ' | '\t')) {
            j += 1;
        }
        if self.c.get(j) != Some(&'=') || self.c.get(j + 1) == Some(&'=') {
            return None;
        }
        self.i = j + 1;
        Some(name.to_ascii_lowercase())
    }

    /// `@'` or `@"` ending its line opens a here-string: its body is dropped.
    fn here_string(&mut self) -> bool {
        let quote = match self.at(1) {
            Some(q) => q,
            None => return false,
        };
        let mut j = self.i + 2;
        while matches!(self.c.get(j), Some(' ' | '\t' | '\r')) {
            j += 1;
        }
        if self.c.get(j) != Some(&'\n') {
            return false;
        }
        self.i = j + 1;
        while self.i < self.c.len() {
            let closes = self.peek() == Some(quote) && self.at(1) == Some('@');
            while self.peek().is_some_and(|c| c != '\n') {
                self.i += 1;
            }
            if closes {
                break;
            }
            self.i += 1;
        }
        true
    }

    fn tilde(&mut self, raw: &mut String, w: &mut Word, vars: &Vars) {
        self.i += 1;
        let plain = match self.peek() {
            None => true,
            Some(c) => c == '/' || self.ends_word(c),
        };
        // A `HOME` the command assigned is what `~` expands to.
        match (&self.exp.home, plain && self.bash() && vars.get("HOME").is_none()) {
            (Some(home), true) => raw.push_str(home),
            _ => w.dynamic = true,
        }
    }

    fn read_double(&mut self, raw: &mut String, w: &mut Word, vars: &Vars) {
        let ps = !self.bash();
        while let Some(c) = self.peek() {
            self.i += 1;
            note_prefix(raw, w);
            match c {
                '"' => {
                    if ps && self.peek() == Some('"') {
                        self.i += 1;
                        Self::put(raw, w, '"');
                        continue;
                    }
                    return;
                }
                '\\' if !ps => match self.peek() {
                    Some(n @ ('$' | '`' | '"' | '\\')) => {
                        self.i += 1;
                        Self::put(raw, w, n);
                    }
                    Some('\n') => self.i += 1,
                    _ => Self::put(raw, w, '\\'),
                },
                '`' if ps => {
                    if let Some(n) = self.peek() {
                        self.i += 1;
                        let n = match n {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            '0' => '\0',
                            n => n,
                        };
                        Self::put(raw, w, n);
                    }
                }
                '`' => {
                    let from = self.i - 1;
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == '`' {
                            break;
                        }
                        if n == '\\' {
                            self.i += 1;
                        }
                    }
                    self.note_sub(from);
                    w.dynamic = true;
                }
                '$' => {
                    self.i -= 1;
                    self.dollar(raw, w, vars, true);
                }
                c => Self::put(raw, w, c),
            }
        }
    }

    /// `self.i` is on the `$`.
    fn dollar(&mut self, raw: &mut String, w: &mut Word, vars: &Vars, quoted: bool) {
        self.i += 1;
        let ps = !self.bash();
        match self.peek() {
            Some('(') => {
                let from = self.i;
                self.skip_balanced('(', ')');
                self.note_sub(from);
                w.dynamic = true;
            }
            Some('{') => {
                self.i += 1;
                let mut name = String::new();
                while let Some(c) = self.peek() {
                    self.i += 1;
                    if c == '}' {
                        break;
                    }
                    name.push(c);
                }
                if !ps && name == "TMPDIR:-/tmp" {
                    // The usual way of writing the temporary folder of a script.
                    match (&self.exp.tmpdir, vars.get("TMPDIR")) {
                        (None, None) => raw.push_str("/tmp"),
                        _ => self.substitute("TMPDIR", raw, w, vars, quoted),
                    }
                } else if ps || is_name(&name) {
                    self.substitute(&name, raw, w, vars, quoted);
                } else {
                    w.dynamic = true;
                }
            }
            Some('\'') if !quoted && !ps => {
                self.i += 1;
                while let Some(n) = self.peek() {
                    self.i += 1;
                    if n == '\\' {
                        self.i += 1;
                    } else if n == '\'' {
                        break;
                    }
                }
                w.dynamic = true;
            }
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                let mut name = String::new();
                while let Some(c) = self.peek() {
                    let colon = ps && c == ':' && self.at(1).is_some_and(|n| n.is_ascii_alphanumeric() || n == '_');
                    if c.is_ascii_alphanumeric() || c == '_' || colon {
                        name.push(c);
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                self.substitute(&name, raw, w, vars, quoted);
            }
            Some(c) if c.is_ascii_digit() || "@*?#!-$^".contains(c) => {
                self.i += 1;
                w.dynamic = true;
            }
            _ => raw.push('$'),
        }
    }

    fn substitute(&mut self, name: &str, raw: &mut String, w: &mut Word, vars: &Vars, quoted: bool) {
        let key = if self.bash() { name.to_string() } else { name.to_ascii_lowercase() };
        let value = match vars.get(&key) {
            Some(v) => v.clone(),
            None if vars.full => None,
            None if self.bash() => match name {
                "HOME" => self.exp.home.clone(),
                "TEMP" => self.exp.temp.clone(),
                "TMP" => self.exp.tmp.clone(),
                "TMPDIR" => self.exp.tmpdir.clone(),
                "APPDATA" => self.exp.appdata.clone(),
                "LOCALAPPDATA" => self.exp.localappdata.clone(),
                _ => None,
            },
            None => match key.as_str() {
                "env:temp" => self.exp.temp.clone(),
                "env:tmp" => self.exp.tmp.clone(),
                "env:userprofile" => self.exp.userprofile.clone(),
                "env:appdata" => self.exp.appdata.clone(),
                "env:localappdata" => self.exp.localappdata.clone(),
                _ => None,
            },
        };
        match value {
            None => w.dynamic = true,
            Some(v) if !quoted && self.bash() && v.contains([' ', '\t', '\n', '*', '?', '[']) => w.dynamic = true,
            Some(v) if raw.len() + v.len() > MAX_WORD => w.dynamic = true,
            Some(v) => {
                self.steps += v.len();
                raw.push_str(&v.replace([OPEN, CLOSE, COMMA], "\u{FFFD}"));
            }
        }
    }
}

/// Brace expansion of `{a,b}` groups written unquoted; a group with no comma
/// stays literal.
fn expand_braces(s: &str, out: &mut Vec<String>) {
    if out.len() >= MAX_CANDIDATES {
        return;
    }
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c != OPEN {
            continue;
        }
        let (mut depth, mut commas, mut close) = (0usize, Vec::new(), None);
        for (j, &d) in chars.iter().enumerate().skip(i) {
            match d {
                OPEN => depth += 1,
                CLOSE => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(j);
                        break;
                    }
                }
                COMMA if depth == 1 => commas.push(j),
                _ => {}
            }
        }
        if let (Some(close), false) = (close, commas.is_empty()) {
            let prefix: String = chars[..i].iter().collect();
            let suffix: String = chars[close + 1..].iter().collect();
            let starts = std::iter::once(i + 1).chain(commas.iter().map(|k| k + 1));
            let ends = commas.iter().copied().chain(std::iter::once(close));
            for (a, b) in starts.zip(ends) {
                if out.len() >= MAX_CANDIDATES {
                    return;
                }
                let alt: String = chars[a..b].iter().collect();
                if prefix.len() + alt.len() + suffix.len() <= MAX_WORD {
                    expand_braces(&format!("{prefix}{alt}{suffix}"), out);
                }
            }
            return;
        }
    }
    out.push(s.replace(OPEN, "{").replace(CLOSE, "}").replace(COMMA, ","));
}

fn upper(b: u8) -> char {
    (b as char).to_ascii_uppercase()
}

/// `Some(Some((letter, rest)))` for an absolute path in a form moira accepts,
/// `Some(None)` for a relative one, `None` for a form it does not. `/c/...` is
/// Git Bash's form of `C:\...` and nothing else's; `/mnt/c/...` is a WSL
/// mount, which is not `C:\` under Git Bash.
fn split_root(text: &str, shell: ShellKind) -> Option<Option<(char, &str)>> {
    let b = text.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return (b.len() >= 3 && matches!(b[2], b'\\' | b'/')).then(|| Some((upper(b[0]), &text[3..])));
    }
    if text.starts_with("\\\\") || text.starts_with("//") || text.starts_with('\\') {
        return None;
    }
    if text.starts_with('/') {
        if shell == ShellKind::Bash && b.len() >= 2 && b[1].is_ascii_alphabetic() && (b.len() == 2 || b[2] == b'/') {
            return Some(Some((upper(b[1]), text.get(3..).unwrap_or(""))));
        }
        return None;
    }
    Some(None)
}

/// The canonical Windows form of `text`, with `.` and `..` resolved
/// lexically. A relative `text` needs `rel`, the canonical folder it is
/// relative to. `/tmp` is the temporary folder of the hook environment (Bash).
fn resolve(text: &str, rel: Option<&str>, shell: ShellKind, exp: &Expansions) -> Option<String> {
    let mut owned;
    let mut text = text;
    if shell == ShellKind::Bash && (text == "/tmp" || text.starts_with("/tmp/")) {
        let temp = exp.temp.as_deref().or(exp.tmp.as_deref())?;
        owned = format!("{}{}", temp.trim_end_matches(['\\', '/']), &text[4..]);
        text = owned.as_str();
    }
    let (letter, rest, mut comps) = match split_root(text, shell)? {
        Some((letter, rest)) => (letter, rest, Vec::new()),
        None => {
            let (letter, base) = split_root(rel?, shell)??;
            (letter, text, base.split(['\\', '/']).filter(|c| !c.is_empty()).map(str::to_string).collect())
        }
    };
    for seg in rest.split(['\\', '/']) {
        match seg {
            "" | "." => {}
            ".." => {
                comps.pop()?;
            }
            s => comps.push(s.to_string()),
        }
    }
    owned = format!("{letter}:\\{}", comps.join("\\"));
    path::normalize(&owned, Path::new(r"C:\")).ok().map(|p| p.as_str().to_string())
}

/// The last segment of a source path, `None` when it names no single entry.
fn last_segment(w: &Word) -> Option<String> {
    if w.dynamic || w.glob {
        return None;
    }
    let seg = w.text.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next()?;
    (!matches!(seg, "" | "." | "..") && !seg.ends_with(':')).then(|| seg.to_string())
}

/// Lower-case file name of a command word, without `.exe`.
pub(crate) fn stem(t: &str) -> String {
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t).to_ascii_lowercase();
    base.strip_suffix(".exe").map(str::to_string).unwrap_or(base)
}

/// How many words after the option `t` of `name` are its value, for the
/// verbs whose options take a separate one: those words are not operands.
/// Short options may be clustered (`-acr ref`); `sed -i` takes its suffix attached.
fn option_values(name: &str, t: &str) -> usize {
    let (letters, long): (&str, &[&str]) = match name {
        "sed" => ("ef", &["--expression", "--file"]),
        "touch" => ("drt", &["--date", "--reference"]),
        _ => return 0,
    };
    if t.starts_with("--") {
        return usize::from(long.contains(&t));
    }
    for (k, c) in t.char_indices().skip(1) {
        if name == "sed" && c == 'i' {
            break;
        }
        if letters.contains(c) {
            return usize::from(k + c.len_utf8() == t.len());
        }
    }
    0
}

/// `sed` option that supplies the script, so that every operand is a file.
fn gives_script(t: &str) -> bool {
    if t.starts_with("--") {
        return t == "--expression" || t == "--file" || t.starts_with("--expression=") || t.starts_with("--file=");
    }
    for c in t.chars().skip(1) {
        match c {
            'i' => return false,
            'e' | 'f' => return true,
            _ => {}
        }
    }
    false
}

const MOVE_WORDS: [&str; 8] = ["mv", "move", "ren", "rename", "rename-item", "move-item", "mi", "rni"];

/// A word that is itself a move verb, wherever it stands in the command.
fn is_move_word(t: &str) -> bool {
    MOVE_WORDS.contains(&stem(t).as_str())
}

/// Words that run text the tokenizer cannot read.
const OPAQUE_WORDS: [&str; 6] = ["eval", "iex", "invoke-expression", "alias", "invoke-command", "icm"];

fn is_opaque_word(t: &str) -> bool {
    OPAQUE_WORDS.contains(&stem(t).as_str())
}

/// The command word a wrapper runs: what stands after its options (and, for
/// `timeout`, its duration), after `-exec` for `find`, or in `-FilePath` for
/// `Start-Process`. It is a command position like any other.
fn wrapped_command<'a>(name: &str, args: &'a [Word]) -> Option<&'a Word> {
    let option = |w: &Word| !w.dynamic && w.text.len() > 1 && w.text.starts_with('-');
    let valued: &[&str] = match name {
        "sudo" | "doas" => &["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R"],
        "nice" => &["-n"],
        "env" => &["-u", "-C", "-S"],
        "timeout" => &["-s", "-k"],
        "xargs" => &["-I", "-n", "-L", "-P", "-E", "-d", "-s", "-a", "-l"],
        _ => &[],
    };
    match name {
        "find" => args
            .iter()
            .position(|w| !w.dynamic && matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
            .and_then(|i| args.get(i + 1)),
        "start-process" | "saps" | "start" => {
            match args.iter().position(|w| !w.dynamic && w.text.eq_ignore_ascii_case("-filepath")) {
                Some(i) => args.get(i + 1),
                None => args.iter().find(|w| !option(w)),
            }
        }
        "env" | "sudo" | "doas" | "nohup" | "time" | "timeout" | "nice" | "xargs" | "command" | "builtin" | "exec" => {
            let mut skip_duration = name == "timeout";
            let mut i = 0;
            while let Some(w) = args.get(i) {
                if w.assign.is_some() && !w.dynamic {
                    i += 1;
                } else if option(w) {
                    i += 1 + usize::from(valued.contains(&w.text.as_str()));
                } else if skip_duration {
                    skip_duration = false;
                    i += 1;
                } else {
                    return Some(w);
                }
            }
            None
        }
        _ => None,
    }
}

/// What a wrapper runs, as the announcement reads it.
enum Found {
    /// The command word is `args[i]`.
    At(usize),
    /// The wrapper runs nothing the text shows.
    Nothing,
    /// An option the reader does not know hides where the command starts.
    Unreadable,
}

struct Wrapped {
    found: Found,
    /// `env -C` or `find -execdir`: the command runs in a folder the text does not give.
    origin_lost: bool,
    /// Indices of words that are an opaque script (`env -S`).
    scripts: Vec<usize>,
}

/// The wrappers the announcement looks through.
const WRAPPERS: [&str; 16] = [
    "env", "sudo", "doas", "nohup", "time", "timeout", "nice", "xargs", "command", "builtin", "exec", "stdbuf", "winpty",
    "find", "start-process", "saps",
];

/// Reads the options of a wrapper up to its command word. `None` when `name` is no wrapper.
fn wrapper_parse(name: &str, args: &[Word]) -> Option<Wrapped> {
    if !WRAPPERS.contains(&name) && name != "start" {
        return None;
    }
    let mut out = Wrapped { found: Found::Nothing, origin_lost: false, scripts: Vec::new() };
    if matches!(name, "start-process" | "saps" | "start") {
        if let Some(w) = wrapped_command(name, args) {
            if let Some(i) = args.iter().position(|a| std::ptr::eq(a, w)) {
                out.found = Found::At(i);
            }
        }
        return Some(out);
    }
    if name == "find" {
        if let Some(i) = args.iter().position(|w| !w.dynamic && matches!(w.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
            out.origin_lost = matches!(args[i].text.as_str(), "-execdir" | "-okdir");
            if i + 1 < args.len() {
                out.found = Found::At(i + 1);
            }
        }
        return Some(out);
    }
    let valued: &[&str] = match name {
        "sudo" | "doas" => &["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R"],
        "nice" => &["-n"],
        "env" => &["-u", "-C", "-S", "-a"],
        "timeout" => &["-s", "-k"],
        "xargs" => &["-I", "-n", "-L", "-P", "-E", "-d", "-s", "-a", "-l"],
        "exec" => &["-a"],
        "stdbuf" => &["-i", "-o", "-e"],
        _ => &[],
    };
    let plain_long: &[&str] = match name {
        "timeout" => &["foreground", "preserve-status", "verbose"],
        "env" => &["ignore-environment", "null", "debug"],
        "xargs" => &["null", "verbose", "interactive", "open-tty", "no-run-if-empty", "exit", "show-limits"],
        _ => &[],
    };
    let mut skip_duration = name == "timeout";
    let mut i = 0;
    while let Some(w) = args.get(i) {
        if w.assign.is_some() && !w.dynamic {
            i += 1;
        } else if !w.dynamic && w.text.len() > 1 && w.text.starts_with('-') {
            let t = w.text.as_str();
            if let Some(long) = t.strip_prefix("--") {
                let (opt, attached) = match long.split_once('=') {
                    Some((o, _)) => (o, true),
                    None => (long, false),
                };
                if name == "env" && opt == "chdir" {
                    out.origin_lost = true;
                    i += 1 + usize::from(!attached);
                } else if name == "env" && opt == "split-string" {
                    out.scripts.push(if attached { i } else { i + 1 });
                    i += 1 + usize::from(!attached);
                } else if name == "env" && matches!(opt, "unset" | "argv0") {
                    i += 1 + usize::from(!attached);
                } else if attached || plain_long.contains(&opt) {
                    i += 1;
                } else {
                    out.found = Found::Unreadable;
                    return Some(out);
                }
            } else {
                if name == "env" && t.starts_with("-C") {
                    out.origin_lost = true;
                }
                if name == "env" && t.starts_with("-S") {
                    out.scripts.push(if t == "-S" { i + 1 } else { i });
                }
                i += 1 + usize::from(valued.contains(&t));
            }
        } else if skip_duration {
            skip_duration = false;
            i += 1;
        } else {
            out.found = Found::At(i);
            break;
        }
    }
    out.scripts.retain(|&k| k < args.len());
    Some(out)
}

/// Where the script of a shell starts in its arguments, and whether it is an
/// encoded PowerShell command. PowerShell takes any unambiguous prefix of its
/// parameters, and a path-style `cmd //c` (MSYS) reaches `cmd` as `/c`.
fn script_start(name: &str, args: &[Word]) -> (usize, bool) {
    let mut encoded = false;
    let at = args.iter().position(|w| {
        if w.dynamic {
            return false;
        }
        let t = w.text.to_ascii_lowercase();
        match name {
            "cmd" => matches!(t.as_str(), "/c" | "/k" | "/r" | "//c" | "//k" | "//r"),
            "powershell" | "pwsh" => {
                let prefix = |full: &str| t.len() >= 2 && full.starts_with(t.as_str());
                if prefix("-encodedcommand") {
                    encoded = true;
                    true
                } else {
                    prefix("-command") || prefix("-commandwithargs") || prefix("-file")
                }
            }
            _ => t.starts_with('-') && !t.starts_with("--") && t.contains('c'),
        }
    });
    (at.unwrap_or(args.len()), encoded)
}

/// A command that is known not to run a word it is given.
fn recognised(name: &str) -> bool {
    READ_VERBS.contains(&name)
        || WRITE_VERBS.contains(&name)
        || name.starts_with("format-")
        || WRAPPERS.contains(&name)
        || matches!(
            name,
            "git" | "gh" | "cp" | "xcopy" | "robocopy" | "copy" | "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "powershell"
                | "pwsh" | "cmd" | "[" | "[[" | "test" | "case" | ":" | "true" | "false" | "eval" | "mktemp" | "rm" | "rmdir"
                | "del" | "erase" | "ri" | "rd" | "cd" | "pushd" | "popd" | "chdir" | "export" | "declare" | "local"
                | "readonly" | "typeset" | "unset" | "read" | "for" | "select" | "mv" | "move" | "ren" | "rename" | "mi"
                | "rni" | "move-item" | "rename-item" | "iex" | "invoke-expression" | "invoke-command" | "icm" | "alias"
        )
}

/// A `..` segment.
fn climbs(t: &str) -> bool {
    t.split(['/', '\\']).any(|s| s == "..")
}

/// Interpreters whose `-c` or `-e` argument is a program.
const INTERPRETERS: [&str; 11] = ["python", "python3", "py", "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua"];

/// Kept out of INTERPRETERS: mentions_interpreter matches its words inside any
/// text, and `tsx` is also a file extension (`Foo.tsx`).
const NAMED_INTERPRETERS: [&str; 2] = ["tsx", "ts-node"];

/// Whether a command word names an interpreter.
fn is_interpreter_name(name: &str) -> bool {
    INTERPRETERS.contains(&name) || NAMED_INTERPRETERS.contains(&name)
}

/// A short option cluster that takes a program (`-c`, `-e`, `-pe`, `-lne`).
fn is_inline_flag(t: &str) -> bool {
    (t.starts_with('-') && !t.starts_with("--") && t.len() > 1 && t[1..].contains(['c', 'e', 'E']))
        || matches!(t, "--eval" | "--print" | "--command")
}

/// The text names an interpreter somewhere.
fn mentions_interpreter(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| INTERPRETERS.contains(&tok) || matches!(tok, "bash" | "sh" | "zsh" | "dash" | "ash" | "ksh" | "pwsh" | "powershell" | "cmd"))
}

/// A text that calls a library function that moves, wherever it stands: no
/// shell word shows it.
fn mentions_library_move(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    ["shutil.move", "os.rename", "os.replace", "movedirectory", "movefile", "::move(", ".moveto("].iter().any(|p| lower.contains(p))
}

/// The words of a command include `robocopy` and a `/MOV` or `/MOVE` switch.
fn is_robocopy_move(words: &[Word]) -> bool {
    words.iter().any(|w| !w.dynamic && stem(&w.text) == "robocopy")
        && words.iter().any(|w| !w.dynamic && matches!(w.text.to_ascii_lowercase().as_str(), "/mov" | "/move"))
}

/// A script text that names a move verb, `robocopy /MOV`, or a library call that
/// moves, anywhere in it: the tokenizer does not read a script, so a word of it
/// that is a move verb counts, which only costs coverage.
fn mentions_move(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    (lower.contains("robocopy") && lower.contains("/mov"))
        || ["shutil.move", "os.rename", "os.replace"].iter().any(|p| lower.contains(p))
        || lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).any(|tok| {
            MOVE_WORDS.contains(&tok) || matches!(tok, "movedirectory" | "movefile" | "movefileex")
        })
}

/// Whether the raw text of a command is checked for a move word the reading
/// found no announcement for.
const BACKSTOP: bool = true;

/// How many times the raw text names a move program: `mv`, `mv.exe`,
/// `Move-Item`, `MoveFile`, `MoveDirectory` and `MoveFileEx` as whole words
/// (case ignored), `::Move(`, `.MoveTo(`, and `robocopy` when `/MOV` or `/MOVE`
/// is written. Here-document bodies, comment lines and the segments of commands
/// known to take free text (`echo`, `printf`, `grep`, `rg`, `gh`, `git commit`
/// and `git tag`) do not count.
fn move_words(text: &str) -> usize {
    let clean = without_bodies(text);
    let lower = clean.to_ascii_lowercase();
    let b = lower.as_bytes();
    let free = remote_text_spans(&clean);
    let quoted = data_quote_spans(&clean);
    let within = |spans: &[(usize, usize)], at: usize| spans.iter().any(|&(s, e)| at >= s && at < e);
    // A method call follows a grouping `(Get-Item a).MoveTo(...)`, which makes
    // the segment look like a read: only a quoted text exempts it.
    let counts = |at: usize, method: bool| !within(&quoted, at) && (method || !within(&free, at));
    let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.');
    let mut n = 0;
    for name in [
        "mv.exe",
        "mv",
        "move-item",
        "movefile",
        "movefileex",
        "movedirectory",
        "robocopy",
        "::move(",
        ".moveto(",
        "::movedirectory(",
        "::movefile(",
        ".movefile(",
    ] {
        if name == "robocopy" && (!lower.contains("/mov") || lower.contains("/mir") || lower.contains("/purge")) {
            continue;
        }
        let whole = !name.starts_with(['.', ':']);
        let mut from = 0;
        while let Some(i) = lower[from..].find(name) {
            let at = from + i;
            from = at + name.len();
            let before = at == 0 || !word(b[at - 1]);
            let after = at + name.len() >= b.len() || !word(b[at + name.len()]);
            if (!whole || (before && after)) && counts(at, !whole) {
                n += 1;
            }
        }
    }
    n
}

/// The text without the bodies of its here-documents and without the lines that are a comment.
pub(crate) fn without_bodies(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending: Vec<String> = Vec::new();
    for line in text.split('\n') {
        if let Some(delim) = pending.first() {
            if line.trim_end_matches('\r').trim_start_matches('\t') == delim {
                pending.remove(0);
            }
            continue;
        }
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find("<<") {
            rest = &rest[at + 2..];
            if rest.starts_with('<') {
                rest = &rest[1..];
                continue;
            }
            let rest_name = rest.trim_start_matches('-').trim_start();
            let name: String = rest_name.trim_start_matches(['\'', '"']).chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            if !name.is_empty() {
                pending.push(name);
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The commands that run a quoted argument that has spaces as a script, on
/// this machine: shells, interpreters, wrappers and the launchers below (a
/// container reaches the host through its bind mounts). Any other command's
/// quoted text is data.
const SCRIPT_LAUNCHERS: [&str; 14] =
    ["wsl", "chrt", "ionice", "setsid", "taskset", "flock", "su", "watch", "parallel", "busybox", "awk", "gawk", "docker", "podman"];

/// The commands whose arguments run on another machine, or are sent as data:
/// no word of theirs is a move here.
const REMOTE_OR_DATA: [&str; 3] = ["ssh", "scp", "curl"];

fn runs_quoted_script(name: &str) -> bool {
    is_interpreter_name(name)
        || WRAPPERS.contains(&name)
        || SCRIPT_LAUNCHERS.contains(&name)
        || matches!(
            name,
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "pwsh" | "powershell" | "cmd" | "start" | "eval" | "iex" | "invoke-expression" | "invoke-command" | "icm"
        )
}

/// Launchers that run a script only when given a script flag of their own.
const SCRIPT_FLAG_LAUNCHERS: [&str; 6] = ["npx", "npm", "pnpm", "script", "nix-shell", "nix"];

/// A flag that hands the next word to a shell or a launcher as a script.
fn script_flag(t: &str) -> bool {
    matches!(t, "--run" | "--command" | "--call")
        || ["/c", "/k", "//c", "//k"].iter().any(|f| t.eq_ignore_ascii_case(f))
        || (t.len() > 1 && t.starts_with('-') && !t.starts_with("--") && t[1..].bytes().any(|b| b.eq_ignore_ascii_case(&b'c')))
}

/// A command whose own words run a quoted script whatever its name: a shell
/// name followed by a script flag (`uv run sh -c`, `direnv exec . bash -lc`),
/// a launcher with a script flag of its own (`npx -c`, `script -qc`,
/// `nix-shell --run`), or `hyperfine`. `rest` are the words after the command word.
fn launches_script<'a>(name: &str, rest: impl IntoIterator<Item = &'a str>) -> bool {
    if name == "hyperfine" {
        return true;
    }
    let own_flag = SCRIPT_FLAG_LAUNCHERS.contains(&name);
    let (mut shell, mut interpreter) = (false, false);
    for w in rest {
        if ((own_flag || shell) && script_flag(w)) || (interpreter && is_inline_flag(w)) {
            return true;
        }
        let s = stem(w);
        shell |= matches!(s.as_str(), "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "pwsh" | "powershell" | "cmd");
        interpreter |= is_interpreter_name(&s);
    }
    false
}

/// `None` when the arguments of `name` are never read for a move word (a
/// command known to run none, or one that runs its text on another machine);
/// otherwise whether a quoted text with spaces among them is a script.
fn script_reading(name: &str, args: &[Word]) -> Option<bool> {
    if recognised(name) || REMOTE_OR_DATA.contains(&name) {
        return None;
    }
    Some(runs_quoted_script(name) || launches_script(name, args.iter().filter(|w| !w.dynamic).map(|w| w.text.as_str())))
}

/// The segment hands a quoted text to a shell behind a launcher: [`launches_script`]
/// on the words outside quotes.
fn segment_launches_script(segment: &str) -> bool {
    let mut open = 0u8;
    let masked: Vec<u8> = segment
        .bytes()
        .map(|c| match (open, c) {
            (0, b'\'' | b'"') => {
                open = c;
                b' '
            }
            (o, _) if o != 0 => {
                if c == o {
                    open = 0;
                }
                b' '
            }
            _ => c,
        })
        .collect();
    let masked = String::from_utf8(masked).unwrap_or_default();
    segment_command(&masked).is_some_and(|first| launches_script(&stem(first), masked.split_whitespace().skip(1)))
}

/// The byte spans of the commands (between `;`, `|`, `&` and line ends outside quotes).
pub(crate) fn command_segments(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut spans = Vec::new();
    let (mut start, mut quote, mut i) = (0usize, 0u8, 0usize);
    while i <= b.len() {
        if i == b.len() || (quote == 0 && matches!(b[i], b';' | b'|' | b'&' | b'\n')) {
            spans.push((start, i));
            start = i + 1;
        } else if matches!(b[i], b'\'' | b'"') {
            if quote == 0 {
                quote = b[i];
            } else if quote == b[i] {
                quote = 0;
            }
        }
        i += 1;
    }
    spans
}

/// The byte spans of the commands that take free text.
pub(crate) fn free_text_spans(text: &str) -> Vec<(usize, usize)> {
    command_segments(text).into_iter().filter(|&(s, e)| free_text_command(&text[s..e])).collect()
}

/// The first word of a segment that is not an assignment.
pub(crate) fn segment_command(segment: &str) -> Option<&str> {
    segment
        .split_whitespace()
        .map(|w| w.trim_start_matches(['(', '{', '!']))
        .find(|w| !w.is_empty() && (!w.contains('=') || w.starts_with(['"', '\''])))
}

/// The byte spans of the quoted texts with spaces that a command which is no
/// script launcher is given: single-quoted, or double-quoted without a
/// substitution. A command word that is not a plain name counts as a launcher.
pub(crate) fn data_quote_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for (start, end) in command_segments(text) {
        let segment = &text[start..end];
        let launcher = segment_command(segment).is_none_or(|first| {
            first.contains(['$', '`', '\'', '"', '(']) || runs_quoted_script(&stem(first))
        }) || segment_launches_script(segment);
        if launcher {
            continue;
        }
        let b = segment.as_bytes();
        let mut open: Option<usize> = None;
        for (i, &c) in b.iter().enumerate() {
            if !matches!(c, b'\'' | b'"') {
                continue;
            }
            match open {
                None => open = Some(i),
                Some(o) if b[o] == c => {
                    let body = &segment[o..=i];
                    let substituting = c == b'"' && (body.contains("$(") || body.contains('`'));
                    if body.contains(char::is_whitespace) && !substituting {
                        spans.push((start + o, start + i + 1));
                    }
                    open = None;
                }
                Some(_) => {}
            }
        }
    }
    spans
}

pub(crate) fn free_text_command(segment: &str) -> bool {
    let Some(first) = segment_command(segment) else { return false };
    let name = stem(first);
    match name.as_str() {
        "gh" => true,
        n if REMOTE_OR_DATA.contains(&n) => true,
        // Commands that name files or print text, and never run an argument.
        n if (READ_VERBS.contains(&n) && n != "find") || WRITE_VERBS.contains(&n) => true,
        "command" | "builtin" => segment.split_whitespace().any(|w| matches!(w, "-v" | "-V")),
        "git" => segment.split_whitespace().any(|w| {
            matches!(
                w,
                "commit" | "tag" | "log" | "show" | "grep" | "diff" | "status" | "add" | "branch" | "checkout" | "switch" | "push"
                    | "pull" | "fetch" | "stash" | "blame" | "notes"
            )
        }),
        _ => false,
    }
}

/// [`free_text_spans`] for the move count: it also holds the segments whose
/// wrapper chain (`timeout 10 nice -n 5 ssh ...`) runs a remote command that
/// runs nothing here. The delete guard does not use it.
fn remote_text_spans(text: &str) -> Vec<(usize, usize)> {
    command_segments(text)
        .into_iter()
        .filter(|&(s, e)| free_text_command(&text[s..e]) || remote_behind_wrappers(&text[s..e]))
        .collect()
}

/// The segment is a chain of wrappers in front of one of [`REMOTE_OR_DATA`],
/// and holds no option or process substitution that makes that command run
/// something here (`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`, `scp -S`, `<(`).
fn remote_behind_wrappers(segment: &str) -> bool {
    if !segment_command(segment).is_some_and(|c| {
        let n = stem(c);
        WRAPPERS.contains(&n.as_str()) && !matches!(n.as_str(), "find" | "start-process" | "saps")
    }) {
        return false;
    }
    let mut words = segment.split_whitespace();
    let mut first = true;
    let mut remote = None;
    while let Some(w) = words.next() {
        if first {
            first = false;
            continue;
        }
        let number = w.bytes().next().is_some_and(|b| b.is_ascii_digit());
        if w.starts_with('-') {
            if matches!(w, "-s" | "-k" | "-n" | "-u" | "-g" | "-p") {
                words.next();
            }
        } else if number || w.contains('=') || WRAPPERS.contains(&stem(w).as_str()) {
            continue;
        } else {
            remote = Some(stem(w));
            break;
        }
    }
    let Some(remote) = remote.filter(|r| REMOTE_OR_DATA.contains(&r.as_str())) else { return false };
    let lower = segment.to_ascii_lowercase();
    let runs_here = ["proxycommand", "localcommand", "knownhostscommand", "<(", ">("].iter().any(|p| lower.contains(p))
        || (remote == "scp"
            && segment.split_whitespace().any(|w| w.starts_with('-') && !w.starts_with("--") && w[1..].contains('S')));
    !runs_here
}

/// The text names a move program as a word (`mv`, `Move-Item`, `MoveFile`,
/// `robocopy` with `/MOV` or `/MOVE`) and no ordinary English word: a script
/// handed to a command the reader does not know.
fn mentions_program(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    (lower.contains("robocopy") && (lower.contains("/mov")))
        || lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .any(|tok| matches!(tok, "mv" | "move-item" | "movefile" | "movedirectory" | "movefileex"))
}

/// A command that renames or moves what it names.
fn is_move(name: &str, args: &[Word]) -> bool {
    match name {
        "mv" | "move" | "ren" | "rename" | "rename-item" | "move-item" | "mi" | "rni" => true,
        "robocopy" => args.iter().any(|a| !a.dynamic && (a.text.eq_ignore_ascii_case("/mov") || a.text.eq_ignore_ascii_case("/move"))),
        _ => false,
    }
}

/// An option that makes a delete recursive: a `rm` cluster holding `r` or `R`
/// (`-rf`, `-Rfv`), `--recursive` or a prefix of it, or a prefix of PowerShell's
/// `-Recurse` (`-r`, `-Recurse:$true`).
pub(crate) fn recursive_flag(t: &str) -> bool {
    if let Some(long) = t.strip_prefix("--") {
        let name = long.split('=').next().unwrap_or("").to_ascii_lowercase();
        return !name.is_empty() && "recursive".starts_with(&name);
    }
    let Some(short) = t.strip_prefix('-') else { return false };
    let (name, value) = match short.split_once(':') {
        Some((n, v)) => (n, Some(v.to_ascii_lowercase())),
        None => (short, None),
    };
    let lower = name.to_ascii_lowercase();
    let switched_off = value.as_deref().is_some_and(|v| matches!(v, "$false" | "false" | "0"));
    let prefix = !switched_off && !lower.is_empty() && "recurse".starts_with(&lower);
    let cluster = value.is_none() && name.contains(['r', 'R']) && name.chars().all(|c| "rRfiIdvPx".contains(c));
    prefix || cluster
}

/// A cmd switch cluster that includes `/s` (`/s`, `/S/Q`).
pub(crate) fn subtree_switch(t: &str) -> bool {
    t.starts_with('/')
        && t.split('/').filter(|p| !p.is_empty()).all(|p| p.len() == 1 && p.chars().all(|c| c.is_ascii_alphabetic()) || p.contains(':'))
        && t.split('/').any(|p| p.eq_ignore_ascii_case("s"))
}

/// `robocopy` switch that deletes in the destination.
pub(crate) fn mirror_switch(t: &str) -> bool {
    t.eq_ignore_ascii_case("/mir") || t.eq_ignore_ascii_case("/purge")
}

/// `Some(mirror)` when `name` with `args` deletes recursively: `rm`, `ri`,
/// `Remove-Item`, `rmdir`, `rd`, `del`, `erase` with a recursive option or `/s`,
/// `find -delete`, and `robocopy /MIR` or `/PURGE` (the `mirror` case).
fn recursive_delete(name: &str, args: &[Word]) -> Option<bool> {
    let until_end = || args.iter().take_while(|w| w.dynamic || w.text != "--").filter(|w| !w.dynamic);
    match name {
        "rm" | "ri" | "remove-item" => until_end().any(|w| recursive_flag(&w.text)).then_some(false),
        "rmdir" | "rd" | "del" | "erase" => {
            until_end().any(|w| recursive_flag(&w.text) || subtree_switch(&w.text)).then_some(false)
        }
        "find" => args.iter().any(|w| !w.dynamic && w.text == "-delete").then_some(false),
        "robocopy" => args.iter().any(|w| !w.dynamic && mirror_switch(&w.text)).then_some(true),
        _ => None,
    }
}

/// What a recursive delete names: the operands of `rm`-like verbs, the places a
/// `find` starts from, the destination of a `robocopy` mirror.
fn delete_targets<'a>(name: &str, args: &'a [Word]) -> Vec<&'a Word> {
    let switch = |w: &Word| !w.dynamic && ((w.text.starts_with('-') && w.text.len() > 1) || (w.text.starts_with('/') && w.text.len() <= 3));
    let mut out: Vec<&Word> = match name {
        "robocopy" => args.iter().filter(|w| w.dynamic || !w.text.starts_with('/')).skip(1).take(1).collect(),
        "find" => args.iter().take_while(|w| w.dynamic || !w.text.starts_with(['-', '(', '!'])).collect(),
        _ => {
            let end = args.iter().position(|w| !w.dynamic && w.text == "--");
            let (options, after) = end.map_or((args, &args[..0]), |i| (&args[..i], &args[i + 1..]));
            options.iter().filter(|w| !switch(w)).chain(after).collect()
        }
    };
    out.truncate(8);
    out
}

/// The reserved subcommand a `moira` command word is given.
fn reserved_moira(name: &str, args: &[Word]) -> Option<String> {
    if name != "moira" {
        return None;
    }
    let word = |i: usize| args.get(i).filter(|w| !w.dynamic).map(|w| w.text.to_ascii_lowercase());
    let first = word(0)?;
    let second = word(1).unwrap_or_default();
    match (first.as_str(), second.as_str()) {
        ("grant" | "forget" | "hook", _) => Some(first),
        ("config", "accept") | ("db", "init") | ("clock", "reset") | ("trash", "restore" | "adopt") => {
            Some(format!("{first} {second}"))
        }
        _ => None,
    }
}

fn is_option(w: &Word, name: &str) -> bool {
    if w.dynamic {
        return false;
    }
    let t = w.text.as_str();
    if t.len() > 1 && t.starts_with('-') {
        return true;
    }
    matches!(name, "xcopy" | "robocopy")
        && t.len() > 1
        && t.starts_with('/')
        && !t[1..].contains(['/', '\\'])
        && (t.len() <= 3 || t.contains(':') || t[1..].chars().all(|c| c.is_ascii_alphabetic()))
}

/// A double-quoted word as written that is a static prefix, one variable and a
/// tail with no separator: `"$f.tmp"` is (`""`, `f`, `.tmp`). Quotes are
/// required, since an unquoted variable may split into several operands. Any
/// other unknown part, quote or substitution makes it `None`.
fn leaf_shape(src: &str) -> Option<(&str, &str, &str)> {
    let src = src.strip_prefix('"')?.strip_suffix('"')?;
    if src.contains(['"', '\'', '`']) {
        return None;
    }
    let (prefix, rest) = src.split_at(src.find('$')?);
    let body = &rest[1..];
    let (name, tail) = match body.strip_prefix('{') {
        Some(inner) => {
            let close = inner.find('}')?;
            (&inner[..close], &inner[close + 1..])
        }
        None => {
            let end = body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(body.len());
            (&body[..end], &body[end..])
        }
    };
    (is_name(name) && !tail.contains(['$', '/', '\\', ':']) && !tail.contains("..")).then_some((prefix, name, tail))
}

/// Both words are the same prefix and variable with tails that name no
/// folder: moving one to the other renames it where it stands.
fn same_leaf(a: &Word, b: &Word) -> bool {
    match (a.src.as_deref().and_then(leaf_shape), b.src.as_deref().and_then(leaf_shape)) {
        (Some((p1, n1, _)), Some((p2, n2, _))) => p1 == p2 && n1 == n2,
        _ => false,
    }
}

/// A literal name with no folder in it.
fn plain_name(w: &Word) -> bool {
    !w.dynamic && !w.glob && !w.text.contains(['/', '\\', ':']) && !matches!(w.text.as_str(), "" | "." | "..")
}

/// A `move` switch (`/Y`, `/-Y`).
fn is_move_switch(t: &str) -> bool {
    t.starts_with('/') && !t[1..].contains(['/', '\\']) && (t.len() == 2 || t.starts_with("/-"))
}

/// The operands of `mv`, `git mv`, `move` or `ren`: `-t DIR` and
/// `--target-directory` (or any prefix of it) name the destination folder.
struct MvArgs<'a> {
    operands: Vec<&'a Word>,
    target: Option<Word>,
    /// A target option with no value after it.
    missing: bool,
    /// `-T` or `--no-target-directory`: the last operand is never a folder to move into.
    no_target_dir: bool,
    /// A long option this reader does not know: it may change what the operands mean.
    unknown: bool,
}

/// Long options of GNU `mv` and of `git mv`, which getopt accepts in any unambiguous prefix.
const MV_LONG: [&str; 14] = [
    "backup", "force", "interactive", "no-clobber", "no-copy", "strip-trailing-slashes", "update", "verbose", "debug",
    "exchange", "context", "help", "version", "suffix",
];
const GIT_MV_LONG: [&str; 4] = ["dry-run", "force", "verbose", "sparse"];

fn mv_args<'a>(name: &str, args: &'a [Word]) -> MvArgs<'a> {
    let mut out = MvArgs { operands: Vec::new(), target: None, missing: false, no_target_dir: false, unknown: false };
    let dos = matches!(name, "move" | "ren" | "rename");
    let mut ended = false;
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        i += 1;
        if ended || w.dynamic {
            out.operands.push(w);
            continue;
        }
        let t = w.text.as_str();
        if t == "--" {
            ended = true;
        } else if name == "move" && is_move_switch(t) {
        } else if dos {
            out.operands.push(w);
        } else if let Some(long) = t.strip_prefix("--") {
            let (opt, attached) = match long.split_once('=') {
                Some((o, v)) => (o, Some(v)),
                None => (long, None),
            };
            if name != "git" && !opt.is_empty() && "target-directory".starts_with(opt) {
                out.target = match attached {
                    Some(v) => Some(Word { text: v.to_string(), glob: w.glob, ..Word::default() }),
                    None => next_value(args, &mut i),
                };
                out.missing |= out.target.is_none();
            } else if name != "git" && opt.len() >= 4 && "no-target-directory".starts_with(opt) {
                out.no_target_dir = true;
            } else if name != "git" && opt.len() >= 2 && "suffix".starts_with(opt) {
                i += usize::from(attached.is_none());
            } else {
                let known: &[&str] = if name == "git" { &GIT_MV_LONG } else { &MV_LONG };
                out.unknown |= opt.is_empty() || !known.iter().any(|k| k.starts_with(opt));
            }
        } else if t.len() > 1 && t.starts_with('-') {
            // The first of `t` and `S` in a cluster takes the rest of it, or the next word, as its value.
            for (k, c) in t.char_indices().skip(1) {
                if c == 'T' {
                    out.no_target_dir = true;
                } else if matches!(c, 't' | 'S') {
                    let rest = &t[k + 1..];
                    let v = if rest.is_empty() {
                        next_value(args, &mut i)
                    } else {
                        Some(Word { text: rest.to_string(), glob: w.glob, ..Word::default() })
                    };
                    if c == 't' {
                        out.missing |= v.is_none();
                        out.target = v;
                    }
                    break;
                }
            }
        } else {
            out.operands.push(w);
        }
    }
    out
}

fn next_value(args: &[Word], i: &mut usize) -> Option<Word> {
    let v = args.get(*i).cloned();
    *i += usize::from(v.is_some());
    v
}

/// Where a relative token of one command resolves: the shell's current
/// folder, a folder the command names (`git -C`), or nowhere.
type Base = Option<Option<String>>;

struct Parser<'a> {
    shell: ShellKind,
    exp: &'a Expansions,
    lexer: Lexer<'a>,
    cwd: Option<String>,
    vars: Vars,
    /// A dynamic element was seen: relative tokens after it are dropped.
    poisoned: bool,
    saved: Vec<(Option<String>, Vars)>,
    /// `(` seen past [`MAX_DEPTH`]: not followed, and their `)` are skipped.
    deep: usize,
    /// After `cd x ||`: the folder `cd x` leads to, for when the right side is
    /// known to have ended the shell; the right side itself runs from the old one.
    pending_or: Option<Option<String>>,
    /// The command being read moves what it names.
    role: Role,
    out: Vec<Candidate>,
    seen: HashMap<String, usize>,
    /// Words turned into paths so far, kept or not.
    tried: usize,
    zones: Vec<ZoneNote>,
    /// The temporary folders of the hook environment, canonical and in lower case.
    roots: Vec<String>,
    /// A verb that neither reads nor moves, a redirection to a file, or a
    /// command that is not known, was seen.
    non_read: bool,
    /// A move verb was seen, whatever its arguments.
    moves: bool,
    announced: Vec<AnnouncedMove>,
    deletions: Vec<Deletion>,
    moira_subcommands: Vec<String>,
    placed: Vec<String>,
    /// How much of the here-document text the commands finished so far have consumed.
    heredoc_taken: usize,
    /// The text of the here-strings (`<<<`) the command being read was given.
    input_text: String,
    /// The words of the pipeline stages read so far, while the pipeline goes on.
    pipe_text: String,
    /// What the stages before the one being read wrote into its input.
    upstream: String,
    /// The last command ended with `|`.
    prev_pipe: bool,
    /// The command being read is a pipeline stage after the first.
    after_pipe: bool,
    /// Depth of the command substitution this text comes from.
    level: usize,
    /// What may still be spent looking into command substitutions, for the whole command.
    subs_left: &'a Cell<usize>,
}

impl<'a> Parser<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        text: &str,
        shell: ShellKind,
        exp: &'a Expansions,
        cwd: Option<String>,
        vars: Vars,
        deadline: Option<Instant>,
        roots: Vec<String>,
        level: usize,
        subs_left: &'a Cell<usize>,
    ) -> Parser<'a> {
        Parser {
            shell,
            exp,
            lexer: Lexer {
                c: text.chars().collect(),
                i: 0,
                shell,
                exp,
                heredocs: Vec::new(),
                queue: VecDeque::new(),
                steps: 0,
                next_clock: 0,
                deadline,
                subs: Vec::new(),
                unexamined: false,
                heredoc_seen: false,
                heredoc_text: String::new(),
                cut: None,
                overflow_move: false,
            },
            cwd,
            vars,
            poisoned: false,
            saved: Vec::new(),
            deep: 0,
            pending_or: None,
            role: Role::default(),
            out: Vec::new(),
            seen: HashMap::new(),
            tried: 0,
            zones: Vec::new(),
            roots,
            non_read: false,
            moves: false,
            announced: Vec::new(),
            deletions: Vec::new(),
            moira_subcommands: Vec::new(),
            placed: Vec::new(),
            heredoc_taken: 0,
            input_text: String::new(),
            pipe_text: String::new(),
            upstream: String::new(),
            prev_pipe: false,
            after_pipe: false,
            level,
            subs_left,
        }
    }

    /// Looks into the commands a `$(...)` or a backtick runs, for the folders
    /// they make and the moves they announce: their zones count, their
    /// candidates do not.
    fn scan_sub(&mut self, text: &str, group: bool) {
        let cost = text.len() + SUB_COST;
        if self.level >= MAX_SUB_LEVEL || self.subs_left.get() < cost {
            self.moves = true;
            if mentions_move(text) {
                self.unknown_move("opaque text");
            }
            return;
        }
        self.subs_left.set(self.subs_left.get() - cost);
        let mut child = Parser::new(
            text,
            self.shell,
            self.exp,
            if self.poisoned { None } else { self.cwd.clone() },
            self.vars.clone(),
            self.lexer.deadline,
            self.roots.clone(),
            self.level + 1,
            self.subs_left,
        );
        child.run();
        self.moves |= child.moves;
        for m in child.announced {
            self.push_move(m);
        }
        for d in child.deletions {
            if self.deletions.len() < MAX_GUARD {
                self.deletions.push(d);
            }
        }
        for s in child.moira_subcommands {
            if self.moira_subcommands.len() < MAX_GUARD {
                self.moira_subcommands.push(s);
            }
        }
        if group {
            return;
        }
        self.non_read |= child.non_read;
        for p in child.placed {
            self.place(p);
        }
        for z in child.zones {
            self.merge_zone(z);
        }
    }

    fn place(&mut self, path: String) {
        if self.placed.len() < MAX_GUARD && !self.placed.iter().any(|p| p.eq_ignore_ascii_case(&path)) {
            self.placed.push(path);
        }
    }

    /// The command word `name` with its `args` is a recursive delete or a
    /// reserved `moira` subcommand.
    fn note_guarded(&mut self, name: &str, args: &[Word]) {
        if let Some(mirror) = recursive_delete(name, args) {
            if self.deletions.len() < MAX_GUARD {
                let written = |w: &Word| w.src.clone().unwrap_or_else(|| w.text.clone());
                let words: Vec<String> = args.iter().map(written).collect();
                self.deletions.push(Deletion {
                    verb: name.to_string(),
                    segment: format!("{name} {}", words.join(" ")).trim_end().to_string(),
                    targets: delete_targets(name, args).into_iter().map(written).collect(),
                    mirror,
                });
            }
        }
        if let Some(sub) = reserved_moira(name, args) {
            if self.moira_subcommands.len() < MAX_GUARD {
                self.moira_subcommands.push(sub);
            }
        }
    }

    fn push_move(&mut self, m: AnnouncedMove) {
        match self.announced.len().cmp(&MAX_ANNOUNCED) {
            std::cmp::Ordering::Less => self.announced.push(m),
            std::cmp::Ordering::Equal => self.announced.push(AnnouncedMove {
                verb: "moves past the bound".to_string(),
                sources: Vec::new(),
                destination: Endpoint::Unknown,
            }),
            std::cmp::Ordering::Greater => {}
        }
    }

    fn unknown_move(&mut self, verb: &str) {
        self.push_move(AnnouncedMove { verb: verb.to_string(), sources: Vec::new(), destination: Endpoint::Unknown });
    }

    /// Text the reader did not get to, from `at` on, plus the words of the
    /// command it was assembling: a move verb in it is announced with no
    /// destination.
    fn unread(&mut self, at: usize, words: &[Word]) {
        let rest: String = self.lexer.c[at.min(self.lexer.c.len())..].iter().collect();
        if words.iter().any(|w| !w.dynamic && is_move_word(&w.text)) || mentions_move(&rest) {
            self.unknown_move("unread text");
        }
    }

    fn merge_zone(&mut self, z: ZoneNote) {
        let key = z.path.to_ascii_lowercase();
        if let Some(known) = self.zones.iter_mut().find(|k| k.path.eq_ignore_ascii_case(&key)) {
            if known.pattern.is_none() {
                known.pattern = z.pattern;
            }
            known.inert &= z.inert;
        } else if self.zones.len() < MAX_ZONES {
            self.zones.push(z);
        }
    }

    /// The command being read names `path` as a place where a folder may appear.
    fn add_zone(&mut self, path: String, pattern: Option<NamePattern>) {
        let inert = self.role.moved || self.role.read;
        self.merge_zone(ZoneNote { path, pattern, inert });
    }

    fn full(&self) -> bool {
        self.out.len() >= MAX_CANDIDATES || self.tried >= MAX_ATTEMPTS
    }

    /// Reads the text. Whatever it could not look into is taken for a move: a
    /// false alarm costs coverage, a miss lets a moved folder pass for a new one.
    fn run(&mut self) {
        self.run_inner();
        if let Some(at) = self.lexer.cut {
            self.unread(at, &[]);
        }
        if self.lexer.overflow_move {
            self.unknown_move("opaque text");
        }
        self.moves |= self.lexer.unexamined;
        if self.lexer.heredoc_seen {
            let text: String = self.lexer.c.iter().collect();
            self.moves |= mentions_interpreter(&text);
        }
    }

    fn run_inner(&mut self) {
        let mut words: Vec<Word> = Vec::new();
        let mut redirs: Vec<Word> = Vec::new();
        let mut pending: Option<Redir> = None;
        loop {
            if self.full() {
                self.moves = true;
                self.unread(self.lexer.i, &words);
                return;
            }
            let tok = self.lexer.next(&self.vars);
            for (text, group) in std::mem::take(&mut self.lexer.subs) {
                self.scan_sub(&text, group);
            }
            match tok {
                None => {
                    self.finish(&words, &redirs, Op::Seq);
                    return;
                }
                Some(Tok::Word(w)) => match pending.take() {
                    Some(Redir::Out) if redirs.len() < MAX_ATTEMPTS => redirs.push(w),
                    Some(Redir::Text) => self.input_text.push_str(&format!("{}\n", w.text)),
                    None if words.len() < MAX_ATTEMPTS => words.push(w),
                    None => self.moves = true,
                    _ => {}
                },
                Some(Tok::Redir(r)) => pending = Some(r),
                Some(Tok::Op(op)) => {
                    pending = None;
                    match op {
                        Op::Open => {
                            self.finish(&words, &redirs, Op::Seq);
                            if self.saved.len() >= MAX_DEPTH {
                                self.deep += 1;
                                self.poisoned = true;
                                self.moves = true;
                            } else {
                                self.lexer.steps += 1 + self.vars.bytes / 16;
                                self.saved.push((self.cwd.clone(), self.vars.clone()));
                            }
                        }
                        Op::Close => {
                            self.finish(&words, &redirs, Op::Seq);
                            if self.deep > 0 {
                                self.deep -= 1;
                            } else if let Some((cwd, vars)) = self.saved.pop() {
                                self.cwd = cwd;
                                self.vars = vars;
                            }
                        }
                        op => self.finish(&words, &redirs, op),
                    }
                    words.clear();
                    redirs.clear();
                }
            }
        }
    }

    fn finish(&mut self, words: &[Word], redirs: &[Word], term: Op) {
        self.moves |= words.iter().any(|w| !w.dynamic && (is_move_word(&w.text) || is_opaque_word(&w.text)))
            || is_robocopy_move(words);
        // The body of a here-document the command was given is a program when the command is an interpreter.
        if self.lexer.heredoc_text.len() > self.heredoc_taken {
            let body = self.lexer.heredoc_text[self.heredoc_taken..].to_string();
            self.heredoc_taken = self.lexer.heredoc_text.len();
            let fed = words.iter().any(|w| {
                let s = stem(&w.text);
                !w.dynamic
                    && (is_interpreter_name(&s) || matches!(s.as_str(), "bash" | "sh" | "zsh" | "dash" | "ash" | "ksh" | "pwsh" | "powershell" | "cmd"))
            });
            if fed && mentions_move(&body) {
                self.unknown_move("here-document");
            }
        }
        self.after_pipe = std::mem::replace(&mut self.prev_pipe, term == Op::Pipe);
        self.upstream = std::mem::take(&mut self.pipe_text);
        let after_or = self.pending_or.take();
        match self.shell {
            ShellKind::Bash => self.finish_bash(words, term),
            ShellKind::PowerShell => self.finish_ps(words, term),
        }
        if term == Op::Pipe {
            let own: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
            self.pipe_text = format!("{}\n{}\n{}", self.upstream, own.join(" "), self.input_text);
        }
        self.upstream.clear();
        self.input_text.clear();
        for r in redirs {
            self.non_read |= r.dynamic || !matches!(r.text.to_ascii_lowercase().as_str(), "/dev/null" | "nul");
            self.emit_written(r, &None);
        }
        if words.is_empty() {
            self.pending_or = self.pending_or.take().or(after_or);
        } else if let Some(led_to) = after_or {
            let ends = words.first().is_some_and(|w| !w.dynamic && matches!(w.text.as_str(), "exit" | "return"));
            self.cwd = if ends { led_to } else { None };
        }
    }

    /// The folder a relative token resolves against, if it is known.
    fn origin(&self, base: &Base) -> Option<String> {
        if self.poisoned {
            return None;
        }
        match base {
            None => self.cwd.clone(),
            Some(dir) => dir.clone(),
        }
    }

    /// The path `text` names when it is a temporary folder of the hook environment.
    fn root_named(&self, text: &str, origin: Option<&str>) -> Option<String> {
        if self.roots.is_empty() {
            return None;
        }
        let path = resolve(text, origin, self.shell, self.exp)?;
        self.roots.contains(&path.to_ascii_lowercase()).then_some(path)
    }

    /// The folder that holds what `text` names: everything before its last separator.
    fn dir_of(&self, text: &str, origin: Option<&str>) -> Option<String> {
        let cut = text.rfind(['/', '\\'])?;
        let dir = if cut == 2 && text.as_bytes().get(1) == Some(&b':') { &text[..=cut] } else { &text[..cut] };
        if dir.is_empty() {
            return None;
        }
        resolve(dir, origin, self.shell, self.exp)
    }

    /// A word that holds an unknown part still names the folder its known part
    /// puts it in (`/tmp/$NAME`, `(Join-Path $env:TEMP $n)`): a folder may be made there.
    fn name_dynamic_zone(&mut self, w: &Word, origin: Option<&str>) {
        if w.glob {
            return;
        }
        if let Some(dir) = self.dynamic_dir(w, origin) {
            self.add_zone(dir, None);
        }
    }

    /// The folder the known part of a dynamic word puts it in.
    fn dynamic_dir(&self, w: &Word, origin: Option<&str>) -> Option<String> {
        match (&w.sub, &w.prefix) {
            (Some(inner), _) => self.joined_base(inner, origin),
            (None, Some(prefix)) => self.dir_of(prefix, origin),
            (None, None) => None,
        }
    }

    /// The first part of a `Join-Path` expression, when it is known.
    fn joined_base(&self, inner: &str, origin: Option<&str>) -> Option<String> {
        let mut lexer = Lexer {
            c: inner.chars().collect(),
            i: 0,
            shell: self.shell,
            exp: self.exp,
            heredocs: Vec::new(),
            queue: VecDeque::new(),
            steps: 0,
            next_clock: 0,
            deadline: self.lexer.deadline,
            subs: Vec::new(),
            unexamined: false,
            heredoc_seen: false,
            heredoc_text: String::new(),
            cut: None,
            overflow_move: false,
        };
        let mut words = Vec::new();
        while words.len() < 4 {
            match lexer.next(&self.vars) {
                Some(Tok::Word(w)) => words.push(w),
                Some(Tok::Redir(_)) => {}
                _ => break,
            }
        }
        let [cmd, rest @ ..] = words.as_slice() else { return None };
        if cmd.dynamic || !cmd.text.eq_ignore_ascii_case("join-path") {
            return None;
        }
        let named = |t: &str| {
            let t = t.trim_start_matches('-').to_ascii_lowercase();
            (!t.is_empty() && "path".starts_with(t.as_str())) || t == "literalpath"
        };
        let base = match rest {
            [flag, value, ..] if !flag.dynamic && flag.text.starts_with('-') && named(&flag.text) => value,
            [first, ..] if first.dynamic || !first.text.starts_with('-') => first,
            _ => return None,
        };
        if base.dynamic || base.glob || base.text.is_empty() {
            return None;
        }
        resolve(&base.text, origin, self.shell, self.exp)
    }

    /// `mktemp -d` makes a folder in `-p DIR` or `--tmpdir=DIR`; with `-t`, or
    /// with no template, in `$TMPDIR`, else in `/tmp`; otherwise the template
    /// is relative to the current folder (GNU `mktemp -d dXXXXXX` makes it
    /// there). A `TMPDIR` the command may have changed names no zone.
    ///
    /// The name it gives the folder is the template's last segment with its
    /// trailing `X` run replaced by letters and digits, or `tmp.` and ten of
    /// them: the zone keeps that shape. A dry run makes nothing; a template
    /// that mktemp would refuse, or that is not known, names no zone.
    fn mktemp(&mut self, args: &[Word], base: &Base) {
        let mut directory = false;
        let mut dry = false;
        let mut dir: Option<Word> = None;
        let mut template: Option<&Word> = None;
        let mut under_tmpdir = false;
        let mut i = 0;
        while i < args.len() {
            let w = &args[i];
            i += 1;
            if w.dynamic {
                template.get_or_insert(w);
                continue;
            }
            let t = w.text.as_str();
            if let Some(v) = t.strip_prefix("--tmpdir=") {
                dir = Some(Word::plain(v.to_string()));
            } else if t == "--tmpdir" {
                under_tmpdir = true;
            } else if t == "--directory" {
                directory = true;
            } else if t == "--dry-run" {
                dry = true;
            } else if t == "--suffix" || t.starts_with("--suffix=") {
                return;
            } else if t.starts_with("--") {
                continue;
            } else if t.len() > 1 && t.starts_with('-') {
                for (k, c) in t.char_indices().skip(1) {
                    match c {
                        'd' => directory = true,
                        'u' => dry = true,
                        't' => under_tmpdir = true,
                        'p' => {
                            let rest = &t[k + 1..];
                            if rest.is_empty() {
                                dir = args.get(i).cloned();
                                i += 1;
                            } else {
                                dir = Some(Word::plain(rest.to_string()));
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            } else if template.is_none() && w.assign.is_none() {
                template = Some(w);
            }
        }
        if !directory || dry {
            return;
        }
        let origin = self.origin(base);
        if template.is_some_and(|t| t.dynamic || t.glob) {
            return;
        }
        let separator = template.is_some_and(|t| t.text.contains(['/', '\\']));
        let pattern = match template {
            Some(t) => {
                let seg = t.text.rsplit(['/', '\\']).next().unwrap_or("");
                let random = seg.chars().rev().take_while(|c| *c == 'X').count();
                if random < 3 {
                    return;
                }
                NamePattern { prefix: seg[..seg.len() - random].to_string(), random }
            }
            None => NamePattern { prefix: "tmp.".to_string(), random: 10 },
        };
        let zone = if let Some(d) = &dir {
            if d.dynamic || d.glob || separator {
                return;
            }
            resolve(&d.text, origin.as_deref(), self.shell, self.exp)
        } else if under_tmpdir || template.is_none() {
            if separator || self.vars.tmpdir_unsafe {
                return;
            }
            match &self.exp.tmpdir {
                Some(d) => resolve(d, None, self.shell, self.exp),
                None => resolve("/tmp", None, self.shell, self.exp),
            }
        } else if separator {
            self.dir_of(&template.map(|t| t.text.clone()).unwrap_or_default(), origin.as_deref())
        } else {
            origin.as_deref().and_then(|o| resolve(".", Some(o), self.shell, self.exp))
        };
        if let Some(zone) = zone {
            self.add_zone(zone, Some(pattern));
        }
    }

    /// A folder the command writes into, whose new entries it does not name.
    fn zone_dir(&mut self, w: &Word, origin: Option<&str>) {
        if !w.dynamic && !w.glob && !w.text.is_empty() {
            if let Some(path) = resolve(&w.text, origin, self.shell, self.exp) {
                self.add_zone(path, None);
            }
        }
    }

    fn emit(&mut self, w: &Word, base: &Base) {
        if self.full() {
            return;
        }
        let origin = self.origin(base);
        if w.dynamic {
            self.name_dynamic_zone(w, origin.as_deref());
            self.poisoned = true;
            return;
        }
        if w.glob || w.text.is_empty() {
            return;
        }
        self.tried += 1;
        if let Some(zone) = self.root_named(&w.text, origin.as_deref()) {
            self.add_zone(zone, None);
        }
        if let Some(path) = resolve(&w.text, origin.as_deref(), self.shell, self.exp) {
            if self.role.writer || self.role.moved {
                self.place(path.clone());
            }
            let key = path.to_ascii_lowercase();
            match self.seen.get(&key) {
                Some(&at) => {
                    let known = &mut self.out[at].role;
                    known.moved &= self.role.moved;
                    known.read &= self.role.read;
                    known.writer |= self.role.writer;
                }
                None => {
                    self.seen.insert(key, self.out.len());
                    self.out.push(Candidate { path, role: self.role });
                }
            }
        }
    }

    /// `emit` for a place the command writes.
    fn emit_written(&mut self, w: &Word, base: &Base) {
        let was = self.role.writer;
        self.role.writer = true;
        self.emit(w, base);
        self.role.writer = was;
    }

    /// `dest/<seg>`: the folder a recursive copy makes inside an existing destination.
    fn emit_joined(&mut self, dest: &Word, seg: &str, base: &Base) {
        let joined = Word {
            text: format!("{}/{seg}", dest.text.trim_end_matches(['/', '\\'])),
            dynamic: dest.dynamic,
            glob: dest.glob,
            ..Word::default()
        };
        self.emit_written(&joined, base);
    }

    /// Where the word `w` points, as one end of a move.
    fn endpoint(&self, w: &Word, origin: Option<&str>) -> Endpoint {
        if w.dynamic {
            if w.glob {
                return Endpoint::Unknown;
            }
            let tail = w.prefix.as_deref().and_then(|p| w.text.get(p.len()..)).unwrap_or(&w.text);
            if climbs(tail) {
                return Endpoint::Unknown;
            }
            return match self.dynamic_dir(w, origin) {
                Some(folder) => Endpoint::Prefix { folder },
                None => Endpoint::Unknown,
            };
        }
        if w.text.is_empty() {
            return Endpoint::Unknown;
        }
        if w.glob {
            let at = w.text.find(['*', '?', '[']).unwrap_or(0);
            if climbs(&w.text[at..]) {
                return Endpoint::Unknown;
            }
            let head = &w.text[..at];
            let folder = if head.contains(['/', '\\']) {
                self.dir_of(head, origin)
            } else {
                origin.and_then(|o| resolve(".", Some(o), self.shell, self.exp))
            };
            return match folder {
                Some(folder) => Endpoint::Prefix { folder },
                None => Endpoint::Unknown,
            };
        }
        resolve(&w.text, origin, self.shell, self.exp).map_or(Endpoint::Unknown, Endpoint::Resolved)
    }

    /// `mv`, `git mv`, `move`, `ren` and `rename` with the operands `args`.
    fn announce_mv(&mut self, verb: &str, args: &[Word], base: &Base) {
        let origin = self.origin(base);
        let a = mv_args(verb, args);
        let n = a.operands.len();
        let (sources, dest): (&[&Word], Option<&Word>) = match &a.target {
            Some(t) => (&a.operands[..], Some(t)),
            None if !a.missing && n >= 2 => (&a.operands[..n - 1], Some(a.operands[n - 1])),
            None => (&a.operands[..], None),
        };
        let destination = match dest {
            None => Endpoint::Unknown,
            _ if a.unknown => Endpoint::Unknown,
            Some(d) if verb == "ren" && a.target.is_none() => {
                if plain_name(d) {
                    Endpoint::SameParentRename
                } else {
                    Endpoint::Unknown
                }
            }
            Some(d) if a.no_target_dir && a.target.is_none() && n == 2 && same_leaf(sources[0], d) => {
                Endpoint::SameParentRename
            }
            Some(d) => self.endpoint(d, origin.as_deref()),
        };
        let sources = sources.iter().map(|w| self.endpoint(w, origin.as_deref())).collect();
        let verb = if verb == "git" { "git mv" } else { verb };
        self.push_move(AnnouncedMove { verb: verb.to_string(), sources, destination });
    }

    /// `robocopy SRC DST ... /MOV` or `/MOVE`; with `/MIR` or `/PURGE` it deletes, which is another rule.
    fn announce_robocopy(&mut self, args: &[Word], base: &Base) {
        let switch = |w: &Word| !w.dynamic && w.text.len() > 1 && w.text.starts_with('/') && !w.text[1..].contains(['/', '\\']);
        if args.iter().any(|w| switch(w) && matches!(w.text.to_ascii_lowercase().as_str(), "/mir" | "/purge")) {
            return;
        }
        let origin = self.origin(base);
        // robocopy takes its source and destination first; a switch there is a syntax error it reports.
        let (sources, destination) = match args {
            [src, dst, ..] if !switch(src) && !switch(dst) => {
                (vec![self.endpoint(src, origin.as_deref())], self.endpoint(dst, origin.as_deref()))
            }
            _ => (Vec::new(), Endpoint::Unknown),
        };
        self.push_move(AnnouncedMove { verb: "robocopy".to_string(), sources, destination });
    }

    /// A move verb a wrapper (`find -exec`, `xargs`, `env`, `Start-Process`)
    /// runs. False when `name` is no wrapper. A wrapper option this reader does
    /// not know, or an opaque script it is given, makes a move verb among its
    /// words an unknown move.
    fn announce_wrapped(&mut self, name: &str, args: &[Word], base: &Base) -> bool {
        let Some(wr) = wrapper_parse(name, args) else { return false };
        let has_verb = |words: &[Word], launcher: bool| {
            words.iter().any(|w| {
                !w.dynamic && (launcher || !w.text.contains(char::is_whitespace)) && (is_move_word(&w.text) || mentions_move(&w.text))
            })
        };
        if wr.scripts.iter().any(|&k| !args[k].dynamic && mentions_move(&args[k].text)) {
            self.unknown_move(name);
        }
        match wr.found {
            Found::Nothing => {}
            Found::Unreadable => {
                if has_verb(args, true) {
                    self.unknown_move(name);
                }
            }
            Found::At(i) => {
                let verb = &args[i];
                if verb.dynamic {
                    return true;
                }
                let lost: Base = Some(None);
                let base = if wr.origin_lost { &lost } else { base };
                let mut rest = &args[i + 1..];
                if name == "find" {
                    let end = rest.iter().rposition(|w| w.dynamic || !matches!(w.text.as_str(), ";" | "+")).map_or(0, |p| p + 1);
                    rest = &rest[..end];
                }
                let inner = stem(&verb.text);
                self.note_guarded(&inner, rest);
                match inner.as_str() {
                    v @ ("mv" | "move" | "ren") if !matches!(name, "start-process" | "saps" | "start") => {
                        self.announce_mv(v, rest, base);
                    }
                    _ if is_move_word(&verb.text) => self.unknown_move(&inner),
                    "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "powershell" | "pwsh" | "cmd" => {
                        self.announce_script(&inner, rest);
                        if matches!(name, "start-process" | "saps" | "start") && rest.iter().any(|w| !w.dynamic && mentions_move(&w.text)) {
                            self.unknown_move(&inner);
                        }
                    }
                    _ if !self.announce_wrapped(&inner, rest, base) => {
                        if script_reading(&inner, rest).is_some_and(|launcher| has_verb(rest, launcher)) {
                            self.unknown_move(&inner);
                        }
                    }
                    _ => {}
                }
            }
        }
        true
    }

    /// A command this reader does not know that is given a move program as a
    /// word may run it. Only words that are no ordinary English (`mv`,
    /// `Move-Item`, `robocopy` with `/MOV` or `/MOVE`) count: `move`, `rename`
    /// are arguments of other tools.
    fn announce_unrecognised(&mut self, name: &str, args: &[Word]) {
        let Some(launcher) = script_reading(name, args) else { return };
        let program = |w: &Word| {
            !w.dynamic
                && (launcher || !w.text.contains(char::is_whitespace))
                && (matches!(stem(&w.text).as_str(), "mv" | "move-item") || mentions_program(&w.text))
        };
        if args.iter().any(program) || is_robocopy_move(args) {
            self.unknown_move(name);
        }
    }

    /// `Move-Item` and `Rename-Item` and their aliases.
    fn announce_ps(&mut self, name: &str, args: &[Word]) {
        let rename = matches!(name, "rename-item" | "ren" | "rni");
        if !rename && !matches!(name, "move-item" | "mv" | "move" | "mi") {
            return;
        }
        let origin = self.origin(&None);
        let p = self.ps_params(args);
        let ordered: Vec<&Word> = p.ordered.iter().collect();
        let (sources, destination): (Vec<&Word>, Endpoint) = if rename {
            let (src, new_name) = match p.path.first() {
                Some(path) => (Some(path), p.name.as_ref().or(ordered.first().copied())),
                None => (ordered.first().copied(), p.name.as_ref().or(ordered.get(1).copied())),
            };
            (src.into_iter().collect(), if new_name.is_some() { Endpoint::SameParentRename } else { Endpoint::Unknown })
        } else if p.dest.is_none() && p.path.len() + ordered.len() == 1 && !p.path.iter().chain(&p.ordered).any(|w| w.dynamic) {
            // Alone, the argument is the source and the item goes to the current folder.
            let source = p.path.first().or(ordered.first().copied());
            let here = origin.as_deref().map_or(Endpoint::Unknown, |o| Endpoint::Resolved(o.to_string()));
            (source.into_iter().collect(), here)
        } else {
            let (sources, dest): (Vec<&Word>, Option<&Word>) = if !p.path.is_empty() {
                let mut sources: Vec<&Word> = p.path.iter().collect();
                match (&p.dest, ordered.split_last()) {
                    (Some(d), _) => {
                        sources.extend(&ordered);
                        (sources, Some(d))
                    }
                    (None, Some((d, init))) => {
                        sources.extend(init);
                        (sources, Some(*d))
                    }
                    (None, None) => (sources, None),
                }
            } else if let Some(d) = &p.dest {
                (ordered, Some(d))
            } else if let Some((last, init)) = ordered.split_last() {
                (init.to_vec(), Some(*last))
            } else {
                (ordered, None)
            };
            let destination = match dest {
                None => Endpoint::Unknown,
                Some(d) => self.endpoint(d, origin.as_deref()),
            };
            (sources, destination)
        };
        // After the first stage of a pipeline, `-Destination` can bind from the input by property name.
        let destination = if !rename && self.after_pipe && p.dest.is_none() { Endpoint::Unknown } else { destination };
        let sources = sources.iter().map(|w| self.endpoint(w, origin.as_deref())).collect();
        self.push_move(AnnouncedMove { verb: name.to_string(), sources, destination });
    }

    fn set_var(&mut self, w: &Word) {
        if let Some((name, off)) = &w.assign {
            let value = if w.dynamic { None } else { w.text.get(*off..).map(str::to_string) };
            self.vars.set(name.clone(), value);
        }
    }

    fn finish_bash(&mut self, words: &[Word], term: Op) {
        let mut i = 0;
        let mut assigns: Vec<&Word> = Vec::new();
        let mut cmd_base: Base = None;
        loop {
            while i < words.len() && words[i].assign.is_some() {
                assigns.push(&words[i]);
                i += 1;
            }
            let Some(w) = words.get(i) else { break };
            if w.dynamic {
                break;
            }
            match w.text.as_str() {
                "if" | "then" | "else" | "elif" | "fi" | "while" | "until" | "do" | "done" | "{" | "}" | "!" | "esac"
                | "coproc" => i += 1,
                "time" | "nohup" | "exec" | "command" | "builtin" | "sudo" => {
                    let name = w.text.as_str();
                    let valued: &[&str] = match name {
                        "sudo" => &["-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R"],
                        "exec" => &["-a"],
                        _ => &[],
                    };
                    i += 1;
                    while let Some(o) = words.get(i).filter(|o| !o.dynamic && o.text.len() > 1 && o.text.starts_with('-')) {
                        if matches!(name, "command" | "builtin") && o.text.contains(['v', 'V']) {
                            return;
                        }
                        i += 1 + usize::from(valued.contains(&o.text.as_str()));
                    }
                }
                "env" => {
                    let rest = &words[i + 1..];
                    match wrapper_parse("env", rest) {
                        Some(Wrapped { found: Found::At(k), origin_lost, scripts }) if scripts.is_empty() => {
                            if origin_lost {
                                cmd_base = Some(None);
                            }
                            i += 1 + k;
                        }
                        _ => {
                            self.announce_wrapped("env", rest, &None);
                            self.moves = true;
                            i = words.len();
                        }
                    }
                }
                _ => break,
            }
        }
        if assigns.iter().any(|a| a.assign.as_ref().is_some_and(|(n, _)| n == "CDPATH")) {
            self.vars.cdpath = true;
        }
        let Some(cmd) = words.get(i) else {
            for a in assigns {
                self.set_var(a);
            }
            return;
        };
        if cmd.dynamic {
            self.poisoned = true;
            self.moves = true;
        }
        let name = if cmd.dynamic { String::new() } else { stem(&cmd.text) };
        let args = &words[i + 1..];
        match name.as_str() {
            "cd" | "pushd" | "chdir" => {
                let target = args.iter().find(|w| w.dynamic || !(w.text.len() > 1 && w.text.starts_with('-')));
                // `pushd` with no folder, `+N` or `-N` swaps or rotates the stack: the folder is where it was left.
                let rotates = name == "pushd" && target.is_none_or(|w| !w.dynamic && w.text.starts_with('+'));
                if rotates {
                    self.poisoned = true;
                    self.cwd = None;
                } else {
                    self.cd(target, term);
                }
            }
            "popd" => {
                self.poisoned = true;
                self.cwd = None;
            }
            "export" | "declare" | "local" | "readonly" | "typeset" => {
                for a in args {
                    self.set_var(a);
                }
            }
            "unset" | "read" => {
                for a in args.iter().filter(|a| !a.dynamic && is_name(&a.text)) {
                    self.vars.set(a.text.clone(), None);
                }
            }
            "for" | "select" => {
                if let Some(a) = args.first().filter(|a| !a.dynamic && is_name(&a.text)) {
                    self.vars.set(a.text.clone(), None);
                }
            }
            _ => self.native(&name, args, &cmd_base),
        }
    }

    /// A command that is not a shell built-in or a PowerShell cmdlet.
    fn native(&mut self, name: &str, args: &[Word], base: &Base) {
        self.note_guarded(name, args);
        self.role = verb_role(name, args);
        self.non_read |= !self.role.read && name != "git";
        self.moves |= self.role.moved;
        self.moves |= wrapped_command(name, args).is_some_and(|w| w.dynamic)
            || (is_interpreter_name(name) && args.iter().any(|w| is_inline_flag(&w.text)))
            || (name == "deno" && args.iter().any(|w| !w.dynamic && w.text == "eval"));
        match name {
            "mv" | "move" | "ren" => self.announce_mv(name, args, base),
            "rename" => self.unknown_move(name),
            "robocopy" if is_move(name, args) => self.announce_robocopy(args, base),
            _ => {
                if !self.announce_wrapped(name, args, base) {
                    self.announce_unrecognised(name, args);
                }
            }
        }
        self.announce_fed(name, args);
        self.native_inner(name, args, base);
        self.role = Role::default();
    }

    fn native_inner(&mut self, name: &str, args: &[Word], base: &Base) {
        match name {
            "git" => self.git(args),
            "cp" | "xcopy" | "robocopy" | "copy" => self.copy(name, args, base),
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "powershell" | "pwsh" | "cmd" => {
                let stop = self.announce_script(name, args);
                self.generic(name, &args[..stop], base);
            }
            "[" | "[[" | "test" | "case" | ":" | "true" | "false" => {}
            "mktemp" => {
                self.mktemp(args, base);
                self.generic(name, args, base);
            }
            "eval" | "iex" | "invoke-command" | "icm" => {
                self.poisoned |= name == "eval";
                self.opaque_arguments(name, args);
            }
            _ => self.generic(name, args, base),
        }
    }

    /// The script a shell is given on its command line (`sh -c`, `cmd /c`,
    /// `powershell -Command`): a move verb in it is an unknown move. Returns
    /// where the script starts. An encoded PowerShell command cannot be read: it
    /// is a blind spot, and an unknown move only when a move word shows elsewhere.
    fn announce_script(&mut self, name: &str, args: &[Word]) -> usize {
        let (stop, encoded) = script_start(name, args);
        let script = &args[stop..];
        self.moves |= script.iter().any(|w| w.dynamic || mentions_move(&w.text));
        if script.iter().any(|w| !w.dynamic && mentions_move(&w.text)) {
            self.unknown_move(name);
        }
        if encoded {
            self.moves = true;
            let all: String = self.lexer.c.iter().collect();
            if mentions_move(&all) {
                self.unknown_move(name);
            }
        }
        stop
    }

    /// Arguments, or the text piped in, that are a program text: a move verb in them is an unknown move.
    fn opaque_arguments(&mut self, name: &str, args: &[Word]) {
        let hit = |t: &str| mentions_move(t) || mentions_library_move(t);
        if args.iter().any(|w| !w.dynamic && hit(&w.text)) || hit(&self.upstream) {
            self.unknown_move(name);
        }
    }

    /// A shell or interpreter with no script file of its own reads its program
    /// from its input (a here-string, the stages before it in a pipeline) or
    /// from a process substitution; `source` and `.` read a file, which may be one.
    fn announce_fed(&mut self, name: &str, args: &[Word]) {
        let shell = matches!(name, "bash" | "sh" | "zsh" | "dash" | "ash" | "ksh" | "pwsh" | "powershell");
        if !(shell || is_interpreter_name(name) || matches!(name, "source" | ".")) {
            return;
        }
        let process = args.iter().any(|w| w.process.as_deref().is_some_and(mentions_move));
        let bare = (shell || is_interpreter_name(name)) && args.iter().all(|w| !w.dynamic && w.text.starts_with('-'));
        if process || (bare && (mentions_move(&self.upstream) || mentions_move(&self.input_text))) {
            self.unknown_move(name);
        }
    }

    fn generic(&mut self, name: &str, args: &[Word], base: &Base) {
        let mut picked: Vec<&Word> = Vec::new();
        let mut script_given = false;
        let mut i = 0;
        while i < args.len() {
            let w = &args[i];
            i += 1;
            if !w.dynamic && w.assign.is_none() && is_option(w, name) {
                script_given |= name == "sed" && gives_script(&w.text);
                i += option_values(name, &w.text);
            } else if w.dynamic || (w.assign.is_none() && w.text != "--") {
                picked.push(w);
            }
        }
        if name == "sed" && !script_given && !picked.is_empty() {
            picked.remove(0);
        }
        for w in picked {
            self.emit(w, base);
        }
    }

    /// `cp` and `copy` write their last operand and, into a folder, `dest/<leaf>`
    /// of each source. `robocopy` and `xcopy` take the source and the destination
    /// first; what follows is a filter or an option value, and the destination is
    /// read as a zone without a generator: it renews, it never grants.
    fn copy(&mut self, name: &str, args: &[Word], base: &Base) {
        let mut positional: Vec<&Word> = Vec::new();
        for w in args {
            if !w.dynamic && w.assign.is_some() {
                continue;
            }
            if w.dynamic || !is_option(w, name) {
                positional.push(w);
            }
        }
        if matches!(name, "xcopy" | "robocopy") {
            positional.truncate(2);
            if let [_, dest] = positional[..] {
                let origin = self.origin(base);
                self.zone_dir(dest, origin.as_deref());
            }
        }
        let last = positional.len().saturating_sub(1);
        for (k, w) in positional.iter().enumerate() {
            if k == last && last > 0 {
                self.emit_written(w, base);
            } else {
                self.emit(w, base);
            }
        }
        if matches!(name, "cp" | "copy") && positional.len() >= 2 {
            let dest = positional[positional.len() - 1];
            for src in &positional[..positional.len() - 1] {
                if let Some(seg) = last_segment(src) {
                    self.emit_joined(dest, &seg, base);
                }
            }
        }
    }

    fn git(&mut self, args: &[Word]) {
        let mut base: Base = None;
        let mut i = 0;
        while i < args.len() {
            let w = &args[i];
            if w.dynamic {
                self.poisoned = true;
                i += 1;
                continue;
            }
            match w.text.as_str() {
                "-C" => {
                    base = Some(args.get(i + 1).and_then(|d| {
                        if d.dynamic {
                            self.poisoned = true;
                            return None;
                        }
                        let origin = if self.poisoned { None } else { self.cwd.as_deref() };
                        resolve(&d.text, origin, self.shell, self.exp)
                    }));
                    i += 2;
                }
                "-c" => i += 2,
                t if t.starts_with('-') => i += 1,
                _ => break,
            }
        }
        let Some(sub) = args.get(i) else { return };
        let rest = &args[i + 1..];
        if sub.dynamic || sub.text != "clone" {
            self.role = Role {
                moved: !sub.dynamic && sub.text == "mv",
                read: !sub.dynamic && READ_GIT.contains(&sub.text.as_str()),
                writer: false,
            };
            self.non_read |= !self.role.read;
            self.moves |= self.role.moved;
            if self.role.moved {
                self.announce_mv("git", rest, &base);
            }
            self.generic("git", rest, &base);
            self.role = Role::default();
            return;
        }
        self.non_read = true;
        const WITH_VALUE: [&str; 16] = [
            "-b",
            "--branch",
            "-o",
            "--origin",
            "--depth",
            "-c",
            "--config",
            "--reference",
            "--reference-if-able",
            "--separate-git-dir",
            "--template",
            "-j",
            "--jobs",
            "-u",
            "--upload-pack",
            "--filter",
        ];
        let mut positional: Vec<&Word> = Vec::new();
        let mut k = 0;
        while k < rest.len() {
            let w = &rest[k];
            k += 1;
            if w.dynamic {
                self.poisoned = true;
            } else if w.text.starts_with('-') && w.text.len() > 1 {
                if WITH_VALUE.contains(&w.text.as_str())
                    || matches!(w.text.as_str(), "--shallow-since" | "--shallow-exclude" | "--server-option" | "--bundle-uri")
                {
                    k += 1;
                }
            } else {
                positional.push(w);
            }
        }
        match positional.as_slice() {
            [_, dir, ..] => self.emit(dir, &base),
            [url] => {
                let name = url.text.trim_end_matches(['/', '\\']).rsplit(['/', '\\', ':']).next().unwrap_or("");
                let name = name.strip_suffix(".git").unwrap_or(name);
                if !matches!(name, "" | "." | "..") {
                    self.emit(&Word::plain(name.to_string()), &base);
                }
            }
            [] => {}
        }
    }

    fn cd(&mut self, target: Option<&Word>, term: Op) {
        let next = match target {
            None => self.exp.home.as_deref().and_then(|h| resolve(h, None, self.shell, self.exp)),
            Some(w) if w.dynamic => {
                self.poisoned = true;
                None
            }
            Some(w) if w.text == "-" => {
                self.poisoned = true;
                None
            }
            Some(w) if w.glob => None,
            Some(w) => {
                // With CDPATH set, a relative name that does not start with `.` is searched in its folders.
                let searched = !w.text.starts_with(['/', '\\', '.', '~'])
                    && w.text.as_bytes().get(1) != Some(&b':')
                    && (self.exp.cdpath || self.vars.cdpath);
                if searched {
                    self.poisoned = true;
                    None
                } else {
                    let origin = if self.poisoned { None } else { self.cwd.as_deref() };
                    resolve(&w.text, origin, self.shell, self.exp)
                }
            }
        };
        match term {
            Op::Pipe | Op::Bg => {}
            Op::Or => self.pending_or = Some(next),
            _ => self.cwd = next,
        }
    }

    fn finish_ps(&mut self, words: &[Word], term: Op) {
        let mut i = 0;
        while words.get(i).is_some_and(|w| !w.dynamic && w.text == ".") {
            i += 1;
        }
        let Some(cmd) = words.get(i) else { return };
        if let Some(name) = &cmd.ps_assign {
            let rest = &words[i + 1..];
            let value = match rest {
                [v] if !v.dynamic => Some(v.text.clone()),
                _ => None,
            };
            self.vars.set(name.clone(), value);
            return;
        }
        if cmd.dynamic {
            self.poisoned = true;
            self.moves = true;
        }
        let name = if cmd.dynamic { String::new() } else { stem(&cmd.text) };
        let args = &words[i + 1..];
        // `ForEach-Object MoveTo 'dest'` calls the method on each input item.
        if matches!(name.as_str(), "foreach-object" | "foreach" | "%") && args.iter().any(|w| !w.dynamic && w.text.eq_ignore_ascii_case("moveto")) {
            self.unknown_move(&name);
        }
        match name.as_str() {
            "cd" | "chdir" | "sl" | "set-location" | "pushd" | "push-location" => {
                let p = self.ps_params(args);
                let target = p.path.first().or(p.positional.first());
                self.cd(target, term);
            }
            "popd" | "pop-location" => {
                self.poisoned = true;
                self.cwd = None;
            }
            n if n.contains('-') || PS_ALIASES.contains(&n) => self.ps_cmdlet(n, args),
            n => self.native(n, args, &None),
        }
    }

    fn ps_params(&mut self, args: &[Word]) -> PsArgs {
        let mut p = PsArgs::default();
        let mut i = 0;
        while i < args.len() {
            let w = &args[i];
            i += 1;
            if w.dynamic {
                self.poisoned = true;
                p.unknown.push(w.clone());
                p.ordered.push(w.clone());
                continue;
            }
            let t = w.text.as_str();
            if t.len() < 2 || !t.starts_with('-') || !t.as_bytes()[1].is_ascii_alphabetic() {
                p.positional.push(w.clone());
                p.ordered.push(w.clone());
                continue;
            }
            let (pname, inline) = match t[1..].split_once(':') {
                Some((n, v)) => (n.to_ascii_lowercase(), Some(v.to_string())),
                None => (t[1..].to_ascii_lowercase(), None),
            };
            let is = |full: &str, min: usize| pname.len() >= min && full.starts_with(pname.as_str());
            let takes_value = is("path", 2)
                || matches!(pname.as_str(), "literalpath" | "lp" | "pspath" | "filepath" | "outfile")
                || is("literalpath", 3)
                || is("destination", 3)
                || is("name", 3);
            let valued = takes_value
                || matches!(
                    pname.as_str(),
                    "itemtype" | "type" | "value" | "encoding" | "filter" | "include" | "exclude" | "depth"
                        | "erroraction" | "ea" | "warningaction" | "errorvariable" | "ev" | "outvariable" | "ov"
                        | "width" | "stream" | "inputobject" | "argumentlist" | "credential" | "method" | "headers"
                        | "body" | "contenttype" | "uri" | "timeoutsec"
                );
            if is("recurse", 3) {
                continue;
            }
            if !valued {
                continue;
            }
            let value = match inline {
                Some(v) => Some(Word { text: v, glob: w.glob, ..Word::default() }),
                None => {
                    let v = args.get(i).cloned();
                    i += usize::from(v.is_some());
                    v
                }
            };
            let Some(value) = value else { continue };
            if !takes_value {
                continue;
            }
            if is("destination", 3) {
                p.dest = Some(value);
            } else if is("name", 3) {
                p.name = Some(value);
            } else if matches!(pname.as_str(), "outfile" | "filepath") {
                p.out.push(value);
            } else {
                p.path.push(value);
            }
        }
        p
    }

    fn ps_cmdlet(&mut self, name: &str, args: &[Word]) {
        self.note_guarded(name, args);
        self.role = verb_role(name, args);
        self.non_read |= !self.role.read;
        self.moves |= self.role.moved;
        self.moves |= wrapped_command(name, args).is_some_and(|w| w.dynamic);
        self.announce_ps(name, args);
        if matches!(name, "invoke-expression" | "invoke-command") {
            self.opaque_arguments(name, args);
        } else if !self.announce_wrapped(name, args, &None) {
            self.announce_unrecognised(name, args);
        }
        self.ps_cmdlet_inner(name, args);
        self.role = Role::default();
    }

    fn ps_cmdlet_inner(&mut self, name: &str, args: &[Word]) {
        let origin = self.origin(&None);
        let p = self.ps_params(args);
        for w in &p.unknown {
            self.name_dynamic_zone(w, origin.as_deref());
        }
        let targets: Vec<&Word> = p.path.iter().chain(&p.positional).collect();
        if matches!(name, "new-item" | "ni" | "mkdir" | "md") {
            match &p.name {
                Some(n) if !targets.is_empty() => {
                    for t in &targets {
                        if n.dynamic || n.glob {
                            let origin = self.origin(&None);
                            self.zone_dir(t, origin.as_deref());
                            self.emit(n, &None);
                        } else {
                            self.emit_joined(t, &n.text, &None);
                        }
                    }
                }
                Some(n) => self.emit(n, &None),
                None => {
                    for t in &targets {
                        self.emit(t, &None);
                    }
                }
            }
        } else if matches!(name, "copy-item" | "cp" | "copy" | "cpi" | "ci") {
            let (sources, dest): (Vec<&Word>, Option<&Word>) = if !p.path.is_empty() {
                (p.path.iter().collect(), p.dest.as_ref().or(p.positional.first()))
            } else if let Some(d) = &p.dest {
                (p.positional.iter().collect(), Some(d))
            } else if p.positional.len() >= 2 {
                (vec![&p.positional[0]], Some(&p.positional[1]))
            } else {
                (Vec::new(), None)
            };
            if let Some(dest) = dest {
                self.emit_written(dest, &None);
                for src in sources {
                    if let Some(seg) = last_segment(src) {
                        self.emit_joined(dest, &seg, &None);
                    }
                }
            }
        } else {
            for t in &targets {
                self.emit(t, &None);
            }
            if let Some(d) = &p.dest {
                self.emit(d, &None);
            }
        }
        for o in &p.out {
            self.emit_written(o, &None);
        }
    }
}

#[derive(Default)]
struct PsArgs {
    path: Vec<Word>,
    /// `-OutFile` and `-FilePath`: where the cmdlet writes.
    out: Vec<Word>,
    dest: Option<Word>,
    name: Option<Word>,
    positional: Vec<Word>,
    /// Arguments with an unknown part, which name no path of their own.
    unknown: Vec<Word>,
    /// Every word that is not a parameter or its value, unknown ones included, in order.
    ordered: Vec<Word>,
}

/// Aliases and functions that take PowerShell parameters and are written
/// without a verb-noun name.
const PS_ALIASES: [&str; 24] = [
    "mkdir", "md", "ni", "cp", "copy", "cpi", "ci", "mv", "move", "mi", "rm", "ri", "del", "erase", "rd", "rmdir", "ls",
    "dir", "gci", "cat", "type", "echo", "ren", "rni",
];

#[cfg(test)]
mod tests {
    use super::*;

    const CWD: &str = r"C:\work";

    fn exp() -> Expansions {
        Expansions {
            home: Some(r"C:\Users\u".into()),
            temp: Some(r"C:\Users\u\AppData\Local\Temp".into()),
            tmp: Some(r"C:\Users\u\AppData\Local\Temp".into()),
            tmpdir: None,
            userprofile: Some(r"C:\Users\u".into()),
            appdata: None,
            localappdata: None,
            cdpath: false,
        }
    }

    fn bash(command: &str) -> Vec<String> {
        candidates(command, ShellKind::Bash, CWD, &exp())
    }

    fn ps(command: &str) -> Vec<String> {
        candidates(command, ShellKind::PowerShell, CWD, &exp())
    }

    fn has(list: &[String], path: &str) -> bool {
        list.iter().any(|p| p.eq_ignore_ascii_case(path))
    }

    #[test]
    fn a_bare_argument_of_mkdir_is_a_candidate_relative_to_the_cwd() {
        assert_eq!(bash("mkdir out"), vec![r"C:\work\out"]);
        assert_eq!(bash("mkdir -p a/b"), vec![r"C:\work\a\b"]);
    }

    #[test]
    fn a_command_with_no_argument_names_nothing() {
        assert!(bash("ls").is_empty());
        assert!(bash("").is_empty());
        assert!(ps("Get-Location").is_empty());
    }

    #[test]
    fn options_are_not_candidates_and_other_arguments_are() {
        assert_eq!(bash("cargo new foo"), vec![r"C:\work\new", r"C:\work\foo"]);
        assert_eq!(bash("ls -la --color"), Vec::<String>::new());
    }

    #[test]
    fn a_literal_cd_in_a_chain_moves_the_base_of_the_tokens_after_it() {
        assert_eq!(bash("cd build && mkdir out"), vec![r"C:\work\build\out"]);
        assert_eq!(bash("cd build; mkdir out"), vec![r"C:\work\build\out"]);
        assert_eq!(bash("cd /d/proj\nmkdir out"), vec![r"D:\proj\out"]);
        assert_eq!(bash("cd build && cd .. && mkdir out"), vec![r"C:\work\out"]);
    }

    #[test]
    fn a_cd_in_a_subshell_a_pipeline_or_the_background_does_not_leak() {
        assert_eq!(bash("(cd build && mkdir x); mkdir y"), vec![r"C:\work\build\x", r"C:\work\y"]);
        assert_eq!(bash("cd build | cat; mkdir y"), vec![r"C:\work\y"]);
        assert_eq!(bash("cd build & mkdir y"), vec![r"C:\work\y"]);
    }

    #[test]
    fn cd_to_a_dynamic_or_unresolvable_place_drops_the_relative_tokens_after_it() {
        assert!(bash("cd - && mkdir out").is_empty());
        assert!(bash("cd $WHERE && mkdir out").is_empty());
        assert!(bash("cd /usr/local && mkdir out").is_empty());
        assert!(bash("cd ../../.. && mkdir out").is_empty());
        assert_eq!(bash("cd - && mkdir /d/abs"), vec![r"D:\abs"]);
    }

    #[test]
    fn a_dynamic_element_drops_itself_and_the_relative_tokens_after_it() {
        assert!(bash("mkdir $(date)").is_empty());
        assert!(bash("mkdir `date`").is_empty());
        assert!(bash("mkdir $X").is_empty());
        assert!(bash("mkdir ${X}/sub").is_empty());
        assert!(bash("mkdir \"$(pwd)/x\" && mkdir later").is_empty());
        assert_eq!(bash("mkdir before $X after"), vec![r"C:\work\before"]);
        assert_eq!(bash("mkdir $X && mkdir /d/abs"), vec![r"D:\abs"]);
    }

    #[test]
    fn an_expansion_outside_the_allowed_list_drops_the_token() {
        for c in ["mkdir $PWD/x", "mkdir $USER", "mkdir $1", "mkdir $?", "mkdir ~root/x", "mkdir $TMPDIR/x"] {
            assert!(bash(c).is_empty(), "{c}");
        }
    }

    #[test]
    fn the_allowed_expansions_of_git_bash_resolve_to_the_hook_environment() {
        let t = r"C:\Users\u\AppData\Local\Temp";
        assert_eq!(bash("mkdir ~/x"), vec![r"C:\Users\u\x"]);
        assert_eq!(bash("mkdir $HOME/x"), vec![r"C:\Users\u\x"]);
        assert_eq!(bash("mkdir ${HOME}/x"), vec![r"C:\Users\u\x"]);
        assert_eq!(bash("mkdir \"$TEMP/x\""), vec![format!(r"{t}\x")]);
        assert_eq!(bash("mkdir $TMP/x"), vec![format!(r"{t}\x")]);
        assert_eq!(bash("mkdir /tmp/x"), vec![format!(r"{t}\x")]);
        assert_eq!(bash("mkdir /c/proj/x"), vec![r"C:\proj\x"]);
        assert!(bash("mkdir /mnt/c/proj/x").is_empty(), "a WSL mount is not C: under Git Bash");
        assert!(ps("mkdir /c/proj/x").is_empty() && ps("mkdir /mnt/c/proj/x").is_empty(), "PowerShell has neither form");
        assert_eq!(ps(r"mkdir C:\proj\x"), vec![r"C:\proj\x"]);
        assert_eq!(bash(r"mkdir 'C:\proj\x'"), vec![r"C:\proj\x"]);
    }

    #[test]
    fn a_missing_environment_value_drops_the_token() {
        let none = Expansions::default();
        assert!(candidates("mkdir ~/x $HOME/y /tmp/z $TEMP/w", ShellKind::Bash, CWD, &none).is_empty());
    }

    #[test]
    fn a_literal_assignment_earlier_in_the_command_is_expanded_and_is_no_candidate() {
        assert_eq!(bash("D=/d/proj; mkdir -p $D"), vec![r"D:\proj"]);
        assert_eq!(bash("D=/d/proj && mkdir -p \"$D/sub\""), vec![r"D:\proj\sub"]);
        assert_eq!(bash("export D=/d/proj; mkdir $D/x"), vec![r"D:\proj\x"]);
        assert_eq!(bash("A=/d/a; B=$A/b; mkdir $B"), vec![r"D:\a\b"]);
        assert_eq!(bash("D=/d/a mkdir $D"), Vec::<String>::new());
    }

    #[test]
    fn an_assignment_with_a_dynamic_value_or_a_loop_variable_leaves_the_variable_unknown() {
        assert!(bash("D=$(mktemp -d); mkdir -p $D/x").is_empty());
        assert!(bash("D=/d/a; D=$(f); mkdir $D").is_empty());
        assert!(bash("for i in 0 1 2; do mkdir -p /d/dir$i; done").is_empty());
        assert!(bash("i=/d/a; for i in x y; do mkdir $i; done").is_empty());
        assert!(bash("D=/d/a; unset D; mkdir $D").is_empty());
    }

    #[test]
    fn a_value_with_blanks_is_not_split_into_several_paths() {
        assert!(bash("D='/d/a b'; mkdir $D").is_empty());
        assert_eq!(bash("D='/d/a b'; mkdir \"$D\""), vec![r"D:\a b"]);
    }

    #[test]
    fn quoted_paths_with_blanks_are_one_candidate_and_never_split() {
        assert_eq!(bash("mkdir \"my dir/sub\""), vec![r"C:\work\my dir\sub"]);
        assert_eq!(bash("mkdir 'my dir'"), vec![r"C:\work\my dir"]);
        assert_eq!(bash(r"mkdir my\ dir"), vec![r"C:\work\my dir"]);
        assert_eq!(bash("mkdir a\"b c\"d"), vec![r"C:\work\ab cd"]);
        assert_eq!(bash("mkdir 'it'\\''s'"), vec![r"C:\work\it's"]);
    }

    #[test]
    fn single_quotes_keep_a_dollar_literal_and_unterminated_quotes_do_not_hang() {
        assert_eq!(bash("mkdir '$HOME'"), vec![r"C:\work\$HOME"]);
        assert_eq!(bash("mkdir 'abc"), vec![r"C:\work\abc"]);
        assert_eq!(bash("mkdir \"abc"), vec![r"C:\work\abc"]);
    }

    #[test]
    fn redirection_targets_are_candidates_and_descriptors_are_not() {
        assert_eq!(bash("echo hi > new/f.txt"), vec![r"C:\work\hi", r"C:\work\new\f.txt"]);
        assert_eq!(bash("cmd >> log.txt"), vec![r"C:\work\log.txt"]);
        assert_eq!(bash("cmd 2> err.log"), vec![r"C:\work\err.log"]);
        assert_eq!(bash("cmd &> all.log"), vec![r"C:\work\all.log"]);
        assert_eq!(bash("cmd > /dev/null 2>&1"), Vec::<String>::new());
        assert_eq!(bash("cmd < input.txt"), Vec::<String>::new());
        assert!(bash("cmd > $OUT").is_empty());
    }

    #[test]
    fn a_heredoc_body_is_never_tokenized_and_what_follows_it_is() {
        let c = "cat > notes.txt <<EOF\nmkdir inside\nrm -rf other\nEOF\nmkdir after";
        assert_eq!(bash(c), vec![r"C:\work\notes.txt", r"C:\work\after"]);
        let tabbed = "cat <<-'END'\n\tmkdir inside\n\tEND\nmkdir after";
        assert_eq!(bash(tabbed), vec![r"C:\work\after"]);
        assert_eq!(bash("cat <<EOF | tee out.txt\nbody\nEOF\n"), vec![r"C:\work\out.txt"]);
        assert_eq!(bash("cat <<EOF\nnever closed\nmkdir x"), Vec::<String>::new());
    }

    #[test]
    fn every_command_of_a_chain_or_pipe_is_tokenized() {
        assert_eq!(bash("ls | tee out/log"), vec![r"C:\work\out\log"]);
        assert_eq!(bash("a || mkdir x && touch y; mkdir z"), vec![r"C:\work\x", r"C:\work\y", r"C:\work\z"]);
        assert_eq!(bash("if true; then mkdir x; fi"), vec![r"C:\work\x"]);
    }

    #[test]
    fn dots_trailing_separators_and_msys_forms_are_normalized() {
        assert_eq!(bash("mkdir ./a/../b/"), vec![r"C:\work\b"]);
        assert_eq!(bash("mkdir a//b"), vec![r"C:\work\a\b"]);
        assert_eq!(bash("mkdir /c/Users//x/./y"), vec![r"C:\Users\x\y"]);
        assert_eq!(bash("mkdir C:/proj/x"), vec![r"C:\proj\x"]);
        assert!(bash("mkdir ../../x").is_empty());
    }

    #[test]
    fn non_canonical_results_are_dropped() {
        for c in ["mkdir a:b", "mkdir 'a*'", "mkdir a.", "mkdir nul", "mkdir //server/share/x", "mkdir /usr/x", "mkdir C:x"] {
            assert!(bash(c).is_empty(), "{c}");
        }
        assert!(bash("git clone https://example.com/x.git").iter().all(|p| !p.contains("https")));
    }

    #[test]
    fn unquoted_braces_expand_and_quoted_ones_do_not() {
        assert_eq!(bash("mkdir -p p/{src,tests}"), vec![r"C:\work\p\src", r"C:\work\p\tests"]);
        assert_eq!(bash("mkdir {a,b}/{c,d}").len(), 4);
        assert_eq!(bash("mkdir '{a,b}'"), vec![r"C:\work\{a,b}"]);
        assert!(bash("mkdir d{1..3}").is_empty());
        assert_eq!(bash("mkdir a,b"), vec![r"C:\work\a,b"]);
    }

    #[test]
    fn globs_are_not_candidates() {
        assert!(bash("mkdir out*").is_empty());
        assert!(bash("touch ?x [ab]").is_empty());
    }

    #[test]
    fn git_clone_without_a_folder_names_the_last_url_segment_without_git() {
        assert_eq!(bash("git clone https://example.com/x/projet.git"), vec![r"C:\work\projet"]);
        assert_eq!(bash("git clone https://example.com/x/projet"), vec![r"C:\work\projet"]);
        assert_eq!(bash("git clone https://example.com/x/projet.git/"), vec![r"C:\work\projet"]);
        assert_eq!(bash("git clone git@example.com:x/projet.git"), vec![r"C:\work\projet"]);
        assert_eq!(bash("git clone --depth 1 -b main https://example.com/x/p.git"), vec![r"C:\work\p"]);
    }

    #[test]
    fn git_clone_with_a_folder_names_that_folder_and_dash_c_moves_the_base() {
        assert_eq!(bash("git clone https://example.com/x/p.git mine"), vec![r"C:\work\mine"]);
        assert_eq!(bash("git -C sub clone https://example.com/x/p.git"), vec![r"C:\work\sub\p"]);
        assert_eq!(bash("git -c a=b clone u/p"), vec![r"C:\work\p"]);
        assert!(bash("git clone $URL").is_empty());
    }

    #[test]
    fn a_recursive_copy_adds_the_destination_and_the_last_segment_of_each_source() {
        assert_eq!(bash("cp -r src dest"), vec![r"C:\work\src", r"C:\work\dest", r"C:\work\dest\src"]);
        assert_eq!(bash("cp -R a/b/ dest/"), vec![r"C:\work\a\b", r"C:\work\dest", r"C:\work\dest\b"]);
        assert!(has(&bash("cp -a src dest"), r"C:\work\dest\src"));
        assert!(has(&bash("cp --recursive src dest"), r"C:\work\dest\src"));
        assert!(has(&bash("cp -rv a b dest"), r"C:\work\dest\b"));
        assert_eq!(bash("cp -r src/. dest"), vec![r"C:\work\src", r"C:\work\dest"], "the dot names no entry");
    }

    #[test]
    fn a_copy_names_the_leaf_of_each_source_inside_the_destination() {
        assert_eq!(bash("cp a.txt dest"), vec![r"C:\work\a.txt", r"C:\work\dest", r"C:\work\dest\a.txt"]);
        assert_eq!(
            bash("cp a.txt sub/b.txt dest/"),
            vec![r"C:\work\a.txt", r"C:\work\sub\b.txt", r"C:\work\dest", r"C:\work\dest\a.txt", r"C:\work\dest\b.txt"]
        );
        assert!(has(&bash("copy a.txt dest"), r"C:\work\dest\a.txt"));
        assert!(!has(&bash("cp -r src dest"), r"C:\work\dest\x"));
        assert_eq!(bash("cp *.txt dest"), vec![r"C:\work\dest"], "a glob has no leaf");
        assert!(!bash("cp $SRC /c/dest").iter().any(|p| p.starts_with(r"C:\dest\")), "a dynamic source has no leaf");
    }

    #[test]
    fn xcopy_and_robocopy_name_the_destination_as_the_second_positional_and_never_the_source_leaf() {
        let r = bash(r"xcopy src dest /E /I /Y");
        assert_eq!(r, vec![r"C:\work\src", r"C:\work\dest"]);
        let r = bash("robocopy src dest *.txt /XD skip other /E");
        assert_eq!(r, vec![r"C:\work\src", r"C:\work\dest"], "a filter or the value of /XD is no path");
        assert_eq!(bash("xcopy /purge src dest"), vec![r"C:\work\src", r"C:\work\dest"], "a lowercase switch is a switch");
        assert_eq!(bash("robocopy src dest /move"), vec![r"C:\work\src", r"C:\work\dest"]);
        assert_eq!(bash("robocopy src dest /create /mir"), vec![r"C:\work\src", r"C:\work\dest"]);
    }

    #[test]
    fn xcopy_and_robocopy_read_their_destination_as_a_zone_without_a_generator() {
        let dest = zone(r"C:\work\dest", false);
        assert_eq!(zones("xcopy src dest /E"), dest);
        assert_eq!(zones("robocopy src dest *.txt /e"), dest);
        assert!(zones("robocopy src dest /MOV").is_empty(), "a move verb makes the zone inert");
        assert!(zones("cp a dest").is_empty());
    }

    #[test]
    fn a_shell_script_argument_is_opaque() {
        assert_eq!(bash("bash -c 'mkdir inner' out"), Vec::<String>::new());
        assert_eq!(bash("sh -lc \"mkdir x\""), Vec::<String>::new());
        assert_eq!(bash("powershell.exe -NoProfile -Command \"New-Item -Path inner\" out"), Vec::<String>::new());
        assert_eq!(bash("cmd /c mkdir inner"), Vec::<String>::new());
        assert_eq!(bash("bash script.sh sub"), vec![r"C:\work\script.sh", r"C:\work\sub"]);
    }

    #[test]
    fn eval_makes_the_following_relative_tokens_unknown() {
        assert!(bash("eval \"$CMD\"; mkdir out").is_empty());
    }

    #[test]
    fn wrappers_and_reserved_words_are_not_candidates() {
        assert_eq!(bash("time mkdir out"), vec![r"C:\work\out"]);
        assert_eq!(bash("sudo mkdir out"), vec![r"C:\work\out"]);
        assert_eq!(bash("env A=1 mkdir out"), vec![r"C:\work\out"]);
        assert_eq!(bash("[ -d x ] && mkdir out"), vec![r"C:\work\out"]);
    }

    #[test]
    fn comments_are_not_tokenized() {
        assert_eq!(bash("mkdir a # mkdir b\nmkdir c"), vec![r"C:\work\a", r"C:\work\c"]);
    }

    #[test]
    fn duplicates_collapse_case_insensitively_in_order_of_first_appearance() {
        assert_eq!(bash("mkdir a A ./a b a"), vec![r"C:\work\a", r"C:\work\b"]);
    }

    #[test]
    fn at_most_sixty_four_candidates_are_kept_in_order() {
        let many = (0..500).map(|n| format!("d{n}")).collect::<Vec<_>>().join(" ");
        let r = bash(&format!("mkdir {many}"));
        assert_eq!(r.len(), MAX_CANDIDATES);
        assert_eq!(r[0], r"C:\work\d0");
        assert_eq!(r[63], r"C:\work\d63");
    }

    #[test]
    fn a_command_of_a_megabyte_is_read_without_unbounded_work() {
        let big = format!("echo {}", "x ".repeat(600_000));
        let started = std::time::Instant::now();
        let r = bash(&big);
        assert_eq!(r.len(), 1, "one distinct word");
        let huge = format!("mkdir {}", "a".repeat(2_000_000));
        assert!(bash(&huge).is_empty());
        let braces = format!("mkdir {}", "{a,b}".repeat(3_000));
        assert!(bash(&braces).len() <= MAX_CANDIDATES);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_relative_token_needs_a_known_cwd() {
        assert!(candidates("mkdir out /d/abs", ShellKind::Bash, "", &exp()) == vec![r"D:\abs".to_string()]);
        assert!(candidates("mkdir out", ShellKind::Bash, "relative", &exp()).is_empty());
    }

    #[test]
    fn powershell_new_item_and_its_aliases_name_the_path() {
        assert_eq!(ps("New-Item -ItemType Directory -Path x"), vec![r"C:\work\x"]);
        assert_eq!(ps("new-item -path x -itemtype directory"), vec![r"C:\work\x"]);
        assert_eq!(ps("mkdir x"), vec![r"C:\work\x"]);
        assert_eq!(ps("md x -Force"), vec![r"C:\work\x"]);
        assert_eq!(ps("ni x -ItemType Directory"), vec![r"C:\work\x"]);
        assert_eq!(ps("New-Item -LiteralPath 'a b'"), vec![r"C:\work\a b"]);
        assert_eq!(ps("mkdir a,b"), vec![r"C:\work\a", r"C:\work\b"]);
    }

    #[test]
    fn powershell_name_joins_with_path() {
        assert_eq!(ps("New-Item -ItemType Directory -Path sub -Name out"), vec![r"C:\work\sub\out"]);
        assert_eq!(ps("New-Item -Name out -ItemType Directory"), vec![r"C:\work\out"]);
    }

    #[test]
    fn powershell_destination_and_outfile_are_candidates() {
        assert_eq!(ps("Copy-Item a.txt -Destination b.txt"), vec![r"C:\work\b.txt", r"C:\work\b.txt\a.txt"]);
        assert_eq!(ps("Invoke-WebRequest -Uri https://example.com/f -OutFile dl\\f.zip"), vec![r"C:\work\dl\f.zip"]);
        assert_eq!(ps("Move-Item a b"), vec![r"C:\work\a", r"C:\work\b"]);
        assert_eq!(ps("Set-Content -Path f.txt -Value hi"), vec![r"C:\work\f.txt"]);
    }

    #[test]
    fn powershell_copy_names_the_source_leaf_inside_the_destination() {
        let r = ps(r"Copy-Item src dest -Recurse");
        assert_eq!(r, vec![r"C:\work\dest", r"C:\work\dest\src"]);
        assert!(has(&ps(r"cp -Recurse -Path C:\a\src -Destination dest"), r"C:\work\dest\src"));
        assert!(has(&ps("Copy-Item src dest"), r"C:\work\dest\src"));
        assert!(has(&ps("Copy-Item a.txt dest"), r"C:\work\dest\a.txt"));
    }

    #[test]
    fn powershell_expansions_are_limited_to_temp_userprofile_and_earlier_literals() {
        let t = r"C:\Users\u\AppData\Local\Temp";
        assert_eq!(ps("mkdir $env:TEMP\\x"), vec![format!(r"{t}\x")]);
        assert_eq!(ps("mkdir \"$env:USERPROFILE\\x\""), vec![r"C:\Users\u\x"]);
        assert_eq!(ps("mkdir ${env:TEMP}\\x"), vec![format!(r"{t}\x")]);
        assert_eq!(ps("$d = 'C:\\proj'; mkdir $d\\sub"), vec![r"C:\proj\sub"]);
        assert_eq!(ps("$d='C:\\p'\nmkdir \"$d\\q\""), vec![r"C:\p\q"]);
        assert!(ps("mkdir $env:APPDATA\\x").is_empty());
        assert!(ps("mkdir $HOME\\x").is_empty());
        assert!(ps("mkdir ~\\x").is_empty());
        assert!(ps("$d = Join-Path a b; mkdir $d").is_empty());
    }

    #[test]
    fn powershell_dynamic_elements_drop_the_token_and_the_relative_ones_after() {
        assert!(ps("mkdir (Join-Path a b)").is_empty());
        assert!(ps("mkdir $(Get-Date)").is_empty());
        assert!(ps("mkdir (Get-Date) ; mkdir later").is_empty());
        assert_eq!(ps("mkdir (Get-Date) ; mkdir C:\\abs"), vec![r"C:\abs"]);
        assert!(ps("1..3 | ForEach-Object { mkdir d$_ }; mkdir out").is_empty());
    }

    #[test]
    fn powershell_cd_chains_and_backtick_escapes() {
        assert_eq!(ps("cd build; mkdir out"), vec![r"C:\work\build\out"]);
        assert_eq!(ps("Set-Location -Path build && mkdir out"), vec![r"C:\work\build\out"]);
        assert_eq!(ps("mkdir my` dir"), vec![r"C:\work\my dir"]);
        assert_eq!(ps("mkdir 'it''s'"), vec![r"C:\work\it's"]);
        assert_eq!(ps("mkdir \"say \"\"hi\"\"\""), Vec::<String>::new(), "a quote is no file name character");
    }

    #[test]
    fn powershell_redirections_and_here_strings() {
        assert_eq!(ps("Get-Date > out\\d.txt"), vec![r"C:\work\out\d.txt"]);
        assert_eq!(ps("cmd 2>&1 | Out-Null"), Vec::<String>::new());
        assert_eq!(ps("$t = @'\nmkdir inside\n'@\nmkdir after"), vec![r"C:\work\after"]);
        assert_eq!(ps("<# mkdir hidden #> mkdir shown # mkdir c"), vec![r"C:\work\shown"]);
    }

    fn marked(command: &str, shell: ShellKind) -> Vec<(String, bool)> {
        candidates_within(command, shell, CWD, &exp(), None).into_iter().map(|c| (c.path, c.role.moved)).collect()
    }

    #[test]
    fn candidates_named_by_a_move_verb_are_marked_and_those_of_other_verbs_are_not() {
        let b = |c: &str| marked(c, ShellKind::Bash);
        assert_eq!(b("mv a b"), vec![(r"C:\work\a".into(), true), (r"C:\work\b".into(), true)]);
        assert_eq!(b("mkdir out"), vec![(r"C:\work\out".into(), false)]);
        assert_eq!(b("mkdir b; mv a b"), vec![(r"C:\work\b".into(), false), (r"C:\work\a".into(), true)]);
        assert_eq!(b("mv a b; mkdir c"), vec![(r"C:\work\a".into(), true), (r"C:\work\b".into(), true), (r"C:\work\c".into(), false)]);
        assert!(b("git mv a b").iter().all(|(_, m)| *m));
        assert!(b("robocopy a b /MOVE").iter().all(|(_, m)| *m));
        assert!(b("robocopy a b /MOV /E").iter().all(|(_, m)| *m));
        assert!(b("robocopy a b /E").iter().all(|(_, m)| !*m));
        assert!(b("ren a b").iter().all(|(_, m)| *m));
        assert!(b("cp -r a b").iter().all(|(_, m)| !*m));
        let p = |c: &str| marked(c, ShellKind::PowerShell);
        assert!(p("Move-Item a b").iter().all(|(_, m)| *m));
        assert!(p("mv a -Destination b").iter().all(|(_, m)| *m));
        assert!(p("Rename-Item a b").iter().all(|(_, m)| *m));
        assert!(p("Copy-Item a b").iter().all(|(_, m)| !*m));
        assert_eq!(p("mv a b; mkdir c").last(), Some(&(r"C:\work\c".to_string(), false)));
    }

    fn roles(command: &str, shell: ShellKind) -> Vec<(String, Role)> {
        candidates_within(command, shell, CWD, &exp(), None).into_iter().map(|c| (c.path, c.role)).collect()
    }

    fn role_of(list: &[(String, Role)], name: &str) -> Role {
        let path = format!(r"C:\work\{name}");
        list.iter().find(|(p, _)| p.eq_ignore_ascii_case(&path)).unwrap_or_else(|| panic!("{name} in {list:?}")).1
    }

    const READ: Role = Role { moved: false, read: true, writer: false };
    const WRITE: Role = Role { moved: false, read: false, writer: true };
    const PLAIN: Role = Role { moved: false, read: false, writer: false };

    #[test]
    fn candidates_of_read_only_verbs_are_marked_read() {
        let b = |c: &str| roles(c, ShellKind::Bash);
        for (command, name) in [
            ("ls out", "out"),
            ("tail app.log", "app.log"),
            ("cat f", "f"),
            ("grep x f", "f"),
            ("find d -name x", "d"),
            ("wc -l f", "f"),
            ("diff a b", "a"),
            ("echo hi", "hi"),
            ("sed s/a/b/ f", "f"),
            ("sed -n p f", "f"),
            ("awk '{print}' f", "f"),
            ("git status f", "f"),
            ("git diff f", "f"),
            ("git log f", "f"),
            ("git show f", "f"),
            ("git blame f", "f"),
            ("git ls-files f", "f"),
            ("git grep x f", "f"),
            ("git rev-parse f", "f"),
        ] {
            assert_eq!(role_of(&b(command), name), READ, "{command}");
        }
        let p = |c: &str| roles(c, ShellKind::PowerShell);
        for (command, name) in [
            ("Get-ChildItem d", "d"),
            ("gci d", "d"),
            ("ls d", "d"),
            ("Get-Content f", "f"),
            ("gc f", "f"),
            ("cat f", "f"),
            ("Test-Path f", "f"),
            ("Select-String x f", "f"),
            ("Get-FileHash f", "f"),
            ("Resolve-Path f", "f"),
            ("Write-Host f", "f"),
            ("Format-List f", "f"),
        ] {
            assert_eq!(role_of(&p(command), name), READ, "{command}");
        }
    }

    #[test]
    fn a_verb_outside_the_deny_list_keeps_the_general_role() {
        assert_eq!(role_of(&roles("cargo new foo", ShellKind::Bash), "foo"), PLAIN);
        assert_eq!(role_of(&roles("sed -i s/a/b/ f", ShellKind::Bash), "f"), WRITE);
        assert_eq!(role_of(&roles("awk -i inplace '{print}' f", ShellKind::Bash), "f"), PLAIN);
        assert_eq!(role_of(&roles("git add f", ShellKind::Bash), "f"), PLAIN);
        assert_eq!(role_of(&roles("tool f", ShellKind::PowerShell), "f"), PLAIN);
    }

    #[test]
    fn the_places_a_command_writes_are_marked_writer_and_the_sources_are_not() {
        let b = |c: &str| roles(c, ShellKind::Bash);
        for command in ["touch f", "tee f", "mkdir f", "echo hi > f", "cat g >> f", "cmd 2> f", "cmd &> f"] {
            assert!(role_of(&b(command), "f").writer, "{command}");
        }
        let cp = b("cp a b");
        assert_eq!((role_of(&cp, "a"), role_of(&cp, "b")), (PLAIN, WRITE));
        let rec = b("cp -r a b");
        assert_eq!((role_of(&rec, "a"), role_of(&rec, "b"), role_of(&rec, r"b\a")), (PLAIN, WRITE, WRITE));
        let x = b("xcopy a b /E");
        assert_eq!((role_of(&x, "a"), role_of(&x, "b")), (PLAIN, WRITE));
        let rc = b("robocopy a b /E");
        assert_eq!((role_of(&rc, "a"), role_of(&rc, "b")), (PLAIN, WRITE));
        let cat = b("cat f > out/new.txt");
        assert_eq!((role_of(&cat, "f"), role_of(&cat, r"out\new.txt")), (READ, WRITE));
        let p = |c: &str| roles(c, ShellKind::PowerShell);
        for command in [
            "New-Item -Path f",
            "ni f",
            "mkdir f",
            "Set-Content -Path f -Value x",
            "Add-Content f x",
            "Out-File -FilePath f",
            "Invoke-WebRequest -Uri u -OutFile f",
            "Copy-Item a -Destination f",
            "Get-Date > f",
        ] {
            assert!(role_of(&p(command), "f").writer, "{command}");
        }
        let c = p("Copy-Item a b -Recurse");
        assert_eq!((role_of(&c, "b").writer, role_of(&c, r"b\a").writer), (true, true));
    }

    #[test]
    fn the_script_of_sed_and_the_values_of_option_flags_are_not_operands() {
        let files = |c: &str| bash(c);
        let f = vec![r"C:\work\f"];
        assert_eq!(files("sed -i s/a/b/ f"), f);
        assert_eq!(files("sed -i.bak s/a/b/ f"), f);
        assert_eq!(files("sed -n p f"), f);
        assert_eq!(files("sed s/a/b/ f"), f);
        assert_eq!(files("sed -i -e s/a/b/ f"), f);
        assert_eq!(files("sed -ne s/a/b/p f"), f);
        assert_eq!(files("sed -f script.sed f"), f);
        assert_eq!(files("sed --expression=s/a/b/ f"), f);
        assert_eq!(files("sed --expression s/a/b/ f"), f);
        assert_eq!(files("sed -e s/a/b/ -e s/c/d/ f"), f);
        assert_eq!(files("sed -i -e s/a/b/ f g"), vec![r"C:\work\f", r"C:\work\g"]);
        assert_eq!(files("touch -d '2020-01-01 00:00' f"), f);
        assert_eq!(files("touch -r ref f"), f);
        assert_eq!(files("touch -t 202001010000 f"), f);
        assert_eq!(files("touch -acr ref f"), f);
        assert_eq!(files("touch --date=yesterday f"), f);
        assert_eq!(files("touch --date yesterday f"), f);
        assert_eq!(files("touch --reference ref f"), f);
        assert_eq!(files("touch -a -c f"), f);
        assert_eq!(files("touch -d $(date) f"), f, "the value of -d is not a candidate, dynamic or not");
        assert_eq!(files("rm -r f"), f);
    }

    #[test]
    fn a_path_named_twice_keeps_the_writer_mark_and_is_read_only_only_if_every_mention_is() {
        let a = roles("ls a; touch a", ShellKind::Bash);
        assert_eq!(role_of(&a, "a"), WRITE);
        let b = roles("touch a; ls a", ShellKind::Bash);
        assert_eq!(role_of(&b, "a"), WRITE);
        let c = roles("ls a; cat a", ShellKind::Bash);
        assert_eq!(role_of(&c, "a"), READ);
        let d = roles("ls a; cargo new a", ShellKind::Bash);
        assert_eq!(role_of(&d, "a"), PLAIN);
    }

    #[test]
    fn the_right_side_of_an_or_runs_from_the_folder_the_left_cd_may_not_have_reached() {
        assert_eq!(bash("cd x || mkdir y"), vec![r"C:\work\y"]);
        assert_eq!(bash("cd x || exit; mkdir y"), vec![r"C:\work\x\y"]);
        assert_eq!(bash("cd x || return; mkdir y"), vec![r"C:\work\x\y"]);
        assert_eq!(bash("cd x || echo no; mkdir y"), vec![r"C:\work\no"], "after the or, the folder is unknown");
        assert_eq!(bash("cd x && mkdir y || mkdir z"), vec![r"C:\work\x\y", r"C:\work\x\z"]);
        assert_eq!(ps("cd x || mkdir y"), vec![r"C:\work\y"]);
    }

    #[test]
    fn only_a_word_in_a_candidate_position_or_a_cd_makes_the_relative_tokens_unknown() {
        assert_eq!(bash("D=$(date); mkdir out"), vec![r"C:\work\out"]);
        assert_eq!(bash("[ -d $X ] && mkdir out"), vec![r"C:\work\out"]);
        assert_eq!(bash("for i in $LIST; do mkdir out; done"), vec![r"C:\work\out"]);
        assert_eq!(bash("export A=$(f); mkdir out"), vec![r"C:\work\out"]);
        assert!(bash("mkdir $X; mkdir out").is_empty());
        assert!(bash("cd $X; mkdir out").is_empty());
        assert!(bash("cd -; mkdir out").is_empty());
        assert!(bash("pushd $X; mkdir out").is_empty());
        assert!(bash("cd /usr/local; mkdir out").is_empty());
        assert_eq!(ps("$d = (Get-Date); mkdir out"), vec![r"C:\work\out"]);
    }

    fn within(command: &str, shell: ShellKind) -> (Vec<Candidate>, std::time::Duration) {
        let started = std::time::Instant::now();
        let r = candidates_within(command, shell, CWD, &exp(), None);
        (r, started.elapsed())
    }

    #[test]
    fn a_variable_that_doubles_ten_fold_per_level_is_cut_at_the_word_limit() {
        let mut c = String::from("a=xxxxxxxxxx");
        let mut prev = "a".to_string();
        for level in 0..30 {
            let name = format!("v{level}");
            c.push_str(&format!("; {name}=${prev}{}", format!("${prev}").repeat(9)));
            prev = name;
        }
        c.push_str(&format!("; mkdir ${prev} out"));
        let (r, took) = within(&c, ShellKind::Bash);
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        assert!(r.len() <= MAX_CANDIDATES);
        assert!(r.iter().all(|c| c.path.len() < 2 * MAX_WORD), "no candidate is longer than a word may be");
    }

    #[test]
    fn deep_parentheses_and_a_large_variable_stay_within_time_and_follow_a_bounded_stack() {
        let c = format!("v={}; {} mkdir deep", "x".repeat(100_000), "(".repeat(16_000));
        let (r, took) = within(&c, ShellKind::Bash);
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        assert!(r.is_empty(), "past the depth the relative tokens are unknown: {r:?}");
        let balanced = format!("{} mkdir deep {}", "(".repeat(MAX_DEPTH + 10), ")".repeat(MAX_DEPTH + 10));
        let (r, _) = within(&balanced, ShellKind::Bash);
        assert!(r.is_empty());
        assert_eq!(bash("(((mkdir a))); mkdir b"), vec![r"C:\work\a", r"C:\work\b"]);
    }

    #[test]
    fn brace_groups_of_a_huge_number_of_alternatives_stop_at_the_limit_in_bounded_time() {
        let alts = vec!["a"; 128_000].join(",");
        let c = format!("mkdir {{{alts}}}{{{alts}}}");
        let (r, took) = within(&c, ShellKind::Bash);
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
        assert!(r.len() <= MAX_CANDIDATES);
        let nested = format!("mkdir {}x{}", "{a,".repeat(5_000), "}".repeat(5_000));
        let (r, took) = within(&nested, ShellKind::Bash);
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
        assert!(r.len() <= MAX_CANDIDATES);
    }

    #[test]
    fn variables_past_the_total_bound_are_unknown_not_taken_from_the_environment() {
        let mut c = String::new();
        for n in 0..200 {
            c.push_str(&format!("v{n}={}; ", "y".repeat(4_000)));
        }
        c.push_str("TEMP=/d/own; mkdir $TEMP/x $v0 $v199");
        let (r, _) = within(&c, ShellKind::Bash);
        assert!(r.iter().all(|c| !c.path.contains("AppData")), "{r:?}");
    }

    #[test]
    fn a_deadline_in_the_past_ends_the_text_and_keeps_what_was_found() {
        let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let command = format!("mkdir first; {}", "echo x; ".repeat(100_000));
        let r = candidates_within(&command, ShellKind::Bash, CWD, &exp(), Some(past));
        assert!(r.len() <= 1);
        assert!(!candidates_within(&command, ShellKind::Bash, CWD, &exp(), None).is_empty());
    }

    #[test]
    fn a_native_command_in_powershell_follows_the_same_rules_as_in_bash() {
        assert_eq!(ps("git clone https://example.com/x/p.git"), vec![r"C:\work\p"]);
        assert_eq!(ps("cargo new foo"), vec![r"C:\work\new", r"C:\work\foo"]);
        assert_eq!(ps("xcopy src dest /E"), vec![r"C:\work\src", r"C:\work\dest"]);
    }

    const TEMP: &str = r"C:\Users\u\AppData\Local\Temp";

    fn zones_in(command: &str, shell: ShellKind, e: &Expansions) -> Vec<(String, bool)> {
        select_within(command, shell, CWD, e, None).zones.into_iter().map(|z| (z.path, z.generator)).collect()
    }

    fn zones(command: &str) -> Vec<(String, bool)> {
        zones_in(command, ShellKind::Bash, &exp())
    }

    fn ps_zones(command: &str) -> Vec<(String, bool)> {
        zones_in(command, ShellKind::PowerShell, &exp())
    }

    fn zone(path: &str, generator: bool) -> Vec<(String, bool)> {
        vec![(path.to_string(), generator)]
    }

    fn read_only(command: &str, shell: ShellKind) -> bool {
        select_within(command, shell, CWD, &exp(), None).read_only
    }

    #[test]
    fn a_word_that_resolves_to_a_temporary_folder_names_it_as_a_zone() {
        for command in ["cp x $TEMP", "cp x $TMP/", "cp x /tmp", "cp x /tmp/", "cp x ${TEMP}", "cp x \"$TEMP\""] {
            assert_eq!(zones(command), zone(TEMP, false), "{command}");
        }
        assert_eq!(zones("cp x /c/Users/u/AppData/Local/Temp"), zone(TEMP, false));
        assert_eq!(ps_zones("Copy-Item x $env:TEMP"), zone(TEMP, false));
        assert_eq!(ps_zones("Copy-Item x $env:tmp"), zone(TEMP, false));
        assert_eq!(ps_zones("Copy-Item x -Destination \"$env:TEMP\""), zone(TEMP, false));
    }

    #[test]
    fn a_word_under_a_temporary_folder_or_elsewhere_names_no_zone() {
        assert!(zones("mkdir /tmp/x").is_empty());
        assert!(zones("mkdir $TEMP/x").is_empty());
        assert!(zones("cp x /var/tmp").is_empty());
        assert!(zones("cp x out").is_empty());
        assert!(ps_zones("New-Item -ItemType Directory -Path $env:TEMP\\x").is_empty());
    }

    #[test]
    fn tmpdir_is_a_zone_root_only_when_the_hook_environment_has_it() {
        let with = Expansions { tmpdir: Some(r"C:\scratch".into()), ..exp() };
        assert_eq!(zones_in("cp x $TMPDIR", ShellKind::Bash, &with), zone(r"C:\scratch", false));
        assert!(zones("cp x $TMPDIR").is_empty());
    }

    #[test]
    fn a_dynamic_word_names_the_folder_its_known_prefix_ends_in() {
        assert_eq!(zones("mkdir /tmp/$NAME"), zone(TEMP, false));
        assert_eq!(zones("mkdir \"$TEMP/work-$(date +%s)\""), zone(TEMP, false));
        assert_eq!(zones("mkdir -p /tmp/$A/sub"), zone(TEMP, false));
        assert_eq!(zones("mkdir /c/data/out-$N"), zone(r"C:\data", false));
        assert_eq!(zones("mkdir out/$N"), zone(r"C:\work\out", false));
        assert_eq!(zones("mkdir ../up/$N"), zone(r"C:\up", false));
        assert_eq!(ps_zones("New-Item -ItemType Directory -Path \"$env:TEMP\\$n\""), zone(TEMP, false));
        assert_eq!(ps_zones("mkdir $env:TEMP\\build-$id"), zone(TEMP, false));
    }

    #[test]
    fn a_dynamic_word_without_a_known_folder_names_no_zone() {
        assert!(zones("mkdir $NAME").is_empty());
        assert!(zones("mkdir build-$N").is_empty());
        assert!(zones("mkdir $OTHER/x-$N").is_empty());
        assert!(zones("cd $X; mkdir out/$N").is_empty());
        assert!(zones("mkdir /$N").is_empty());
        assert!(zones_in("mkdir /tmp/$N", ShellKind::Bash, &Expansions::default()).is_empty());
    }

    #[test]
    fn a_join_path_expression_names_the_folder_it_starts_from() {
        assert_eq!(ps_zones("New-Item -ItemType Directory -Path (Join-Path $env:TEMP $n)"), zone(TEMP, false));
        assert_eq!(ps_zones("New-Item -ItemType Directory -Path (Join-Path -Path $env:TEMP -ChildPath $n)"), zone(TEMP, false));
        assert_eq!(ps_zones("md (Join-Path \"$env:TEMP\" ('x' + $n))"), zone(TEMP, false));
        assert_eq!(ps_zones("mkdir (Join-Path C:\\data $n)"), zone(r"C:\data", false));
        assert!(ps_zones("mkdir (Join-Path $d $n)").is_empty());
        assert!(ps_zones("mkdir (Get-Something $env:TEMP)").is_empty());
    }

    #[test]
    fn a_dynamic_name_in_new_item_names_the_folder_of_its_path() {
        assert_eq!(ps_zones("New-Item -ItemType Directory -Path $env:TEMP -Name $n"), zone(TEMP, false));
    }

    #[test]
    fn mktemp_d_names_the_default_temporary_folder() {
        assert_eq!(zones("mktemp -d"), zone(TEMP, true));
        assert_eq!(zones("mktemp --directory"), zone(TEMP, true));
        assert_eq!(zones("mktemp -d -t"), zone(TEMP, true));
        assert_eq!(zones("mktemp -d -t name.XXXX"), zone(TEMP, true));
        assert_eq!(zones("mktemp -dq"), zone(TEMP, true));
        let with = Expansions { tmpdir: Some(r"C:\scratch".into()), ..exp() };
        assert_eq!(zones_in("mktemp -d", ShellKind::Bash, &with), zone(r"C:\scratch", true));
        assert_eq!(zones_in("mktemp -d -t x.XXXX", ShellKind::Bash, &with), zone(r"C:\scratch", true));
        assert_eq!(zones_in("mktemp -d -p /tmp", ShellKind::Bash, &with), zone(TEMP, true));
    }

    #[test]
    fn mktemp_d_with_a_template_and_no_dash_p_or_dash_t_makes_it_in_the_current_folder() {
        assert_eq!(zones("mktemp -d name.XXXX"), zone(CWD, true));
        assert_eq!(zones("cd /c/data && mktemp -d name.XXXX"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -d out/name.XXXX"), zone(r"C:\work\out", true));
        assert!(zones("cd $UNKNOWN && mktemp -d name.XXXX").is_empty());
    }

    #[test]
    fn a_tmpdir_the_command_may_have_changed_names_no_generator_zone() {
        for command in [
            "TMPDIR=/c/hold mktemp -d",
            "export TMPDIR=/c/hold; mktemp -d",
            "TMPDIR+=/x; mktemp -d",
            "read TMPDIR; mktemp -d",
            "f() { TMPDIR=/c/hold; }; f; mktemp -d",
            "printf -v TMPDIR %s /c/hold; mktemp -d",
            "mktemp -d -t x.XXXX; TMPDIR=/c/hold",
            "f() { :; }; mktemp -d",
        ] {
            assert!(zones(command).is_empty(), "{command}");
        }
        assert_eq!(zones("echo $TMPDIR; mktemp -d"), zone(TEMP, true));
        assert_eq!(zones("mktemp -d \"${TMPDIR:-/tmp}/x.XXXX\""), zone(TEMP, true));
    }

    #[test]
    fn mktemp_without_d_and_a_dry_run_name_no_zone() {
        assert!(zones("mktemp").is_empty());
        assert!(zones("mktemp /tmp/x.XXXX").is_empty());
        assert!(zones("mktemp -u").is_empty());
        for command in ["mktemp -d -u", "mktemp -du", "mktemp -d --dry-run", "mktemp --directory --dry-run /tmp/x.XXXX"] {
            assert!(zones(command).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_percent_text_is_no_zone_because_no_shell_expands_it() {
        for command in ["cp x %TEMP%", "cp x %tmp%\\", "mkdir %TEMP%\\x-$n"] {
            assert!(zones(command).is_empty(), "{command}");
        }
        assert!(ps_zones("Copy-Item x %TEMP%").is_empty());
    }

    fn pattern(command: &str) -> Option<(String, usize)> {
        let sel = select_within(command, ShellKind::Bash, CWD, &exp(), None);
        sel.zones.into_iter().next().and_then(|z| z.pattern).map(|p| (p.prefix, p.random))
    }

    #[test]
    fn a_generator_zone_carries_the_shape_of_the_name_mktemp_gives() {
        assert_eq!(pattern("mktemp -d"), Some(("tmp.".to_string(), 10)));
        assert_eq!(pattern("mktemp -d name.XXXX"), Some(("name.".to_string(), 4)));
        assert_eq!(pattern("mktemp -d /tmp/work-XXXXXX"), Some(("work-".to_string(), 6)));
        assert_eq!(pattern("mktemp -d -p /c/data a_XXX"), Some(("a_".to_string(), 3)));
        assert_eq!(pattern("mktemp -d XXXXXX"), Some((String::new(), 6)));
    }

    #[test]
    fn a_template_that_mktemp_refuses_or_that_is_not_known_names_no_zone() {
        for command in [
            "mktemp -d name.XX",
            "mktemp -d name",
            "mktemp -d name.XXXXXX.log",
            "mktemp -d --suffix=.d name.XXXX",
            "mktemp -d $T/name.XXXX",
            "mktemp -d -p /c/data /c/other/x.XXXX",
        ] {
            assert!(zones(command).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_zone_that_is_not_a_generator_carries_no_shape() {
        for command in ["cp x $TEMP", "mkdir /tmp/run-$N"] {
            let sel = select_within(command, ShellKind::Bash, CWD, &exp(), None);
            assert!(sel.zones.iter().all(|z| !z.generator && z.pattern.is_none()), "{command}");
        }
        let sel = select_within("cp x $TEMP; mktemp -d", ShellKind::Bash, CWD, &exp(), None);
        assert_eq!(sel.zones.len(), 1);
        assert!(sel.zones[0].generator, "the generator's shape is kept when a plain word names the zone too");
    }

    #[test]
    fn a_name_matches_a_shape_only_with_the_exact_count_of_letters_and_digits() {
        let p = NamePattern { prefix: "tmp.".to_string(), random: 10 };
        assert!(p.matches("tmp.aB3dE6gH9k"));
        for bad in ["tmp.aB3dE6gH9", "tmp.aB3dE6gH9kk", "tmp.aB3dE6gH-k", "xtmp.aB3dE6gH9k", "tmp.", "other", "tmp.aB3dE6gH9\u{e9}"] {
            assert!(!p.matches(bad), "{bad}");
        }
    }

    fn moves(command: &str, shell: ShellKind) -> bool {
        select_within(command, shell, CWD, &exp(), None).moves
    }

    #[test]
    fn a_move_verb_anywhere_in_the_command_sets_the_flag_whatever_its_arguments() {
        for command in [
            "mv a b",
            "cp x /tmp; mv /d/projects/thesis /tmp/",
            "mv $SRC $DST",
            "git mv a b",
            "move a b",
            "ren a b",
            "rename a b",
            "robocopy a b /MOV",
            "robocopy a b /E /move",
            "ls && mv * /tmp",
            "find . -exec mv {} /tmp \\;",
            "echo $(mv a b)",
            "bash -c 'mv a /tmp'",
            "sh -c \"cd x; rename a b\"",
        ] {
            assert!(moves(command, ShellKind::Bash), "{command}");
        }
        for command in ["Move-Item a b", "mv a b", "mi a b", "Rename-Item a b", "rni a b", "cp x y; move a b", "powershell -Command \"mv a b\""] {
            assert!(moves(command, ShellKind::PowerShell), "{command}");
        }
    }

    #[test]
    fn a_command_with_no_move_verb_leaves_the_flag_clear() {
        for command in ["cp a b", "mkdir out", "robocopy a b /E", "ls mvx", "git status", "mktemp -d", "cargo build $FLAGS", "echo $(date)", "python script.py", "bash script.sh", "cp x /tmp; mktemp -d"] {
            assert!(!moves(command, ShellKind::Bash), "{command}");
        }
        for command in ["Copy-Item a b", "Get-ChildItem | Select-String x", "cargo build", "New-Item -ItemType Directory x", "$x = (Get-Date)"] {
            assert!(!moves(command, ShellKind::PowerShell), "{command}");
        }
    }

    #[test]
    fn a_word_that_is_a_move_verb_raises_the_flag_wherever_it_stands() {
        for command in [
            "echo rename",
            "grep -r move src",
            "find . -exec mv {} /tmp \\;",
            "xargs mv",
            "xargs -n1 mv -t /tmp",
            "\"mv\" a b",
            "'MV' a b",
            "MOVE a b",
            "env mv a b",
            "sudo nohup time timeout 5 nice mv a b",
            "ls | xargs -I{} mv {} /tmp",
            "start robocopy a b /MOV",
            "robocopy a b /E /move",
            "mv.exe a b",
            "x=1 mv a b",
            "false || mv a b",
        ] {
            assert!(moves(command, ShellKind::Bash), "{command}");
        }
        for command in ["Start-Process mv", "Start-Process -FilePath Move-Item", "gci | ForEach-Object Rename-Item", "RNI a b", "Mi a b"] {
            assert!(moves(command, ShellKind::PowerShell), "{command}");
        }
    }

    #[test]
    fn a_library_call_that_moves_raises_the_flag_wherever_it_is_written() {
        for command in [
            "python3 script.py --mode os.rename",
            "node x.js shutil.move",
            "dotnet run MoveDirectory",
            "pwsh x.ps1 MoveFile",
            "echo os.replace",
            "echo \"call [IO.File]::MoveFileEx here\"",
        ] {
            assert!(moves(command, ShellKind::Bash), "{command}");
        }
    }

    #[test]
    fn a_quoted_data_string_or_a_heredoc_body_that_names_a_move_leaves_the_flag_clear() {
        for command in [
            "git commit -m 'move the files'",
            "git commit -m \"rename the mv helper\"",
            "echo \"mi casa\"",
            "echo 'rename it'",
            "cat <<EOF\nmv a b\nEOF",
            "git commit -F - <<EOF\nmove everything\nEOF",
            "echo mover mvp renamed",
        ] {
            assert!(!moves(command, ShellKind::Bash), "{command}");
        }
        assert!(!moves("Write-Host \"mi casa\"", ShellKind::PowerShell));
    }

    #[test]
    fn a_command_the_tokenizer_cannot_see_through_raises_the_flag() {
        for command in [
            "$V a b",
            "${V:-mv} a b",
            "$'\\x6dv' a b",
            "m$V a b",
            "\"$V\" a b",
            "xargs $V",
            "xargs -n1 -I{} $V {}",
            "find . -exec $V {} /tmp \\;",
            "timeout 5 $V a /tmp/",
            "timeout -s KILL 5 $V a",
            "env A=1 -u B $V a",
            "nice -n 5 $V",
            "nohup $V",
            "command $V a",
            "exec $V a",
            "deno eval 'x'",
            "bun -e 'x' \"$X\"",
            "sudo $V a",
            "eval \"$V a b\"",
            "alias m=x",
            "cat <(ls)",
            "bash <<EOF\n$V a b\nEOF",
            "python3 -c 'import x'",
            "python -ec 'x'",
            "node -e 'x'",
            "perl -pe 's/a/b/' f",
            "ruby -e 'x'",
            "bash -c \"$V a b\"",
            "echo $(echo $(echo $(echo $(echo $(echo $(echo true))))))",
        ] {
            assert!(moves(command, ShellKind::Bash), "{command}");
        }
        let long = format!("echo $({})", "a".repeat(70_000));
        assert!(moves(&long, ShellKind::Bash));
        assert!(moves(&format!("echo {}", "$(true)".repeat(20)), ShellKind::Bash));
        assert!(moves(&format!("echo {}", "x".repeat(2_000_000)), ShellKind::Bash), "a text cut by its bound");
        for command in [
            "& $cmd a b",
            "Start-Process $V",
            "Start-Process -FilePath $V -ArgumentList x",
            "saps $V",
            ". $x",
            "iex $c",
            "Invoke-Expression $c",
            "gci | % { $_ }",
            "& { Get-Item x }",
            "gci | ForEach-Object { x }",
            "icm { x }",
            "[IO.Directory]::Move($a, $b)",
            "$a = @{ x = 1 }; mi $a.x y",
        ] {
            assert!(moves(command, ShellKind::PowerShell), "{command}");
        }
    }

    #[test]
    fn a_dynamic_ordinary_argument_raises_nothing_not_even_after_a_wrapper_or_an_interpreter() {
        for command in [
            "cargo build \"$X\"",
            "git clone \"$URL\" \"$D\"",
            "python script.py \"$X\"",
            "node run.js $A $B",
            "timeout 100 tool sub \"$T/x\"",
            "timeout -s KILL 5 tool \"$X\"",
            "xargs echo \"$X\"",
            "xargs -n1 -I{} tool {} \"$X\"",
            "find . -type f -exec echo {} \"$X\" \\;",
            "env A=1 tool \"$X\"",
            "sudo -u bob tool \"$X\"",
            "nice -n 5 tool $X",
            "nohup tool \"$X\" &",
            "command -v tool",
            "exec tool \"$X\"",
        ] {
            assert!(!moves(command, ShellKind::Bash), "{command}");
        }
        assert!(!moves("Start-Process -FilePath tool -ArgumentList $X", ShellKind::PowerShell));
        assert!(!moves("Start-Process tool $X", ShellKind::PowerShell));
    }

    #[test]
    fn a_wrapped_move_verb_raises_the_flag_whatever_wraps_it() {
        for command in ["timeout 5 mv a b", "env A=1 mv a b", "nice -n 5 mv a b", "sudo -u bob mv a b", "find . -exec mv {} d \\;"] {
            assert!(moves(command, ShellKind::Bash), "{command}");
        }
    }

    #[test]
    fn a_text_left_unread_past_the_candidate_bound_raises_the_flag() {
        let names: Vec<String> = (0..80).map(|i| format!("d{i}")).collect();
        let command = format!("mkdir {}; $V x y", names.join(" "));
        assert!(moves(&command, ShellKind::Bash));
        assert!(!moves(&format!("mkdir {}", names[..10].join(" ")), ShellKind::Bash));
    }

    #[test]
    fn the_hashtable_and_the_subexpression_of_powershell_are_not_blind_spots() {
        assert!(!moves("$h = @{ a = 1 }; New-Item -ItemType Directory x", ShellKind::PowerShell));
        assert!(!moves("Write-Host $(Get-Date)", ShellKind::PowerShell));
    }

    #[test]
    fn a_heredoc_that_feeds_no_interpreter_leaves_the_flag_clear() {
        assert!(!moves("cat <<EOF\nhello $V\nEOF", ShellKind::Bash));
        assert!(!moves("git commit -F - <<EOF\nmessage\nEOF", ShellKind::Bash));
    }

    #[test]
    fn mktemp_d_names_the_dir_it_is_given_or_the_folder_of_its_template() {
        assert_eq!(zones("mktemp -d -p /c/data"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -d -p/c/data"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -dp /c/data"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -p /c/data -d"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -d --tmpdir=/c/data"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -d --tmpdir"), zone(TEMP, true));
        assert_eq!(zones("mktemp -d /c/data/x.XXXX"), zone(r"C:\data", true));
        assert_eq!(zones("mktemp -d -p out"), zone(r"C:\work\out", true));
        assert_eq!(zones("mktemp -d -p /c/data x.XXXX"), zone(r"C:\data", true));
        assert!(zones("mktemp -d -p $UNKNOWN").is_empty());
        assert!(zones("mktemp -d $UNKNOWN").is_empty());
    }

    #[test]
    fn a_generator_is_found_in_a_substitution_a_backtick_or_an_assignment() {
        for command in [
            "D=$(mktemp -d); touch $D/f",
            "D=`mktemp -d`; touch $D/f",
            "echo \"made $(mktemp -d)\"",
            "cd \"$(mktemp -d)\" && ls",
            "export D=\"$(mktemp -d -p /tmp)\"",
            "x=$(cd /tmp; mktemp -d)",
            "x=$(echo $(mktemp -d))",
            "(mktemp -d)",
        ] {
            assert_eq!(zones(command), zone(TEMP, true), "{command}");
        }
        assert_eq!(ps_zones("$d = $(New-Item -ItemType Directory -Path \"$env:TEMP\\$n\")"), zone(TEMP, false));
    }

    #[test]
    fn a_substitution_nested_deeper_than_the_limit_is_not_followed() {
        let deep = format!("{}mktemp -d{}", "$(".repeat(10), ")".repeat(10));
        assert!(zones(&deep).is_empty());
        let near = format!("{}mktemp -d{}", "$(".repeat(3), ")".repeat(3));
        assert_eq!(zones(&near), zone(TEMP, true));
    }

    #[test]
    fn substitutions_are_looked_into_within_a_bounded_budget() {
        let many = "echo $(mktemp -d); ".repeat(5000);
        let started = Instant::now();
        let sel = select_within(&many, ShellKind::Bash, CWD, &exp(), None);
        assert_eq!(sel.zones.len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let huge = format!("echo $({})", "a".repeat(100_000));
        assert!(zones(&huge).is_empty());
    }

    #[test]
    fn a_zone_named_only_by_a_move_or_a_reading_verb_is_not_a_zone() {
        assert!(zones("mv x $TEMP").is_empty());
        assert!(zones("mv x /tmp/").is_empty());
        assert!(zones("git mv x /tmp").is_empty());
        assert!(zones("ls $TEMP").is_empty());
        assert!(zones("cat x > /dev/null; ls /tmp").is_empty());
        assert!(zones("mkdir -p /tmp/$N && ls /tmp").len() == 1);
        assert_eq!(zones("mv x /tmp/; mktemp -d"), zone(TEMP, true));
        assert_eq!(zones("ls /tmp; cp x /tmp"), zone(TEMP, false));
        assert!(ps_zones("Move-Item x $env:TEMP").is_empty());
        assert!(ps_zones("Get-ChildItem $env:TEMP").is_empty());
    }

    #[test]
    fn a_zone_named_twice_is_listed_once_and_a_generator_mark_is_kept() {
        assert_eq!(zones("cp a $TEMP; cp b /tmp; mktemp -d"), zone(TEMP, true));
        assert_eq!(zones("cp a $TEMP; cp b /tmp"), zone(TEMP, false));
    }

    #[test]
    fn at_most_eight_zones_are_kept() {
        let command: String = (0..20).map(|i| format!("mkdir /c/z{i}/$N; ")).collect();
        assert_eq!(zones(&command).len(), 8);
    }

    #[test]
    fn the_usual_default_form_of_tmpdir_names_the_temporary_folder() {
        assert_eq!(zones("mktemp -d \"${TMPDIR:-/tmp}/x-XXXXXX\""), zone(TEMP, true));
        assert_eq!(zones("cp x \"${TMPDIR:-/tmp}\""), zone(TEMP, false));
        let with = Expansions { tmpdir: Some(r"C:\scratch".into()), ..exp() };
        assert_eq!(zones_in("mktemp -d \"${TMPDIR:-/tmp}/x-XXXXXX\"", ShellKind::Bash, &with), zone(r"C:\scratch", true));
        assert!(zones("cp x \"${OTHER:-/tmp}\"").is_empty());
    }

    #[test]
    fn a_zone_that_a_command_does_not_resolve_is_not_named() {
        assert!(zones("cp x /tmp/../../..").is_empty());
        assert!(zones("cp x //server/share").is_empty());
    }

    #[test]
    fn a_command_whose_verbs_only_read_is_read_only() {
        assert!(read_only("ls -la", ShellKind::Bash));
        assert!(read_only("cat a b | grep x | wc -l", ShellKind::Bash));
        assert!(read_only("git status && git log --oneline", ShellKind::Bash));
        assert!(read_only("git diff HEAD~1", ShellKind::Bash));
        assert!(read_only("cd out && ls", ShellKind::Bash));
        assert!(read_only("ls 2>/dev/null", ShellKind::Bash));
        assert!(read_only("echo $(cat x)", ShellKind::Bash));
        assert!(read_only("Get-ChildItem | Select-String x", ShellKind::PowerShell));
        assert!(read_only("", ShellKind::Bash));
    }

    #[test]
    fn any_other_verb_a_redirection_or_an_unknown_command_is_not_read_only() {
        for command in [
            "cargo build",
            "npm install",
            "mkdir out",
            "touch f",
            "ls > out.txt",
            "ls >> out.txt",
            "git commit -m x",
            "git clone https://example.com/x/p.git",
            "git status; cargo build",
            "ls | tee log",
            "$X",
            "echo $(touch f)",
            "echo `touch f`",
            "eval ls",
            "sed -i s/a/b/ f",
            "ls $(mktemp -d)",
        ] {
            assert!(!read_only(command, ShellKind::Bash), "{command}");
        }
        assert!(!read_only("Get-ChildItem > out.txt", ShellKind::PowerShell));
        assert!(!read_only("New-Item -ItemType Directory x", ShellKind::PowerShell));
        assert!(!read_only("cargo build", ShellKind::PowerShell));
    }

    #[test]
    fn the_candidates_of_a_selection_are_those_of_the_candidate_list() {
        for command in ["mkdir out", "cp a /tmp", "D=$(mktemp -d); touch $D/f", "mkdir /tmp/$N", "cd x && mkdir y"] {
            let sel = select_within(command, ShellKind::Bash, CWD, &exp(), None);
            assert_eq!(sel.candidates, candidates_within(command, ShellKind::Bash, CWD, &exp(), None), "{command}");
        }
    }

    fn announced(command: &str, shell: ShellKind) -> Vec<AnnouncedMove> {
        select_within(command, shell, CWD, &exp(), None).announced
    }

    fn one(command: &str, shell: ShellKind) -> AnnouncedMove {
        let mut all = announced(command, shell);
        assert_eq!(all.len(), 1, "{command}: {all:?}");
        all.remove(0)
    }

    fn at(p: &str) -> Endpoint {
        Endpoint::Resolved(p.to_string())
    }

    fn below(folder: &str) -> Endpoint {
        Endpoint::Prefix { folder: folder.to_string() }
    }

    fn unknown(command: &str, shell: ShellKind) {
        let all = announced(command, shell);
        assert!(!all.is_empty() && all.iter().all(|m| m.destination == Endpoint::Unknown), "{command}: {all:?}");
    }

    #[test]
    fn mv_announces_its_sources_and_takes_the_last_operand_as_the_destination() {
        let m = one("mv a b /c/dest", ShellKind::Bash);
        assert_eq!(m.verb, "mv");
        assert_eq!(m.sources, vec![at(r"C:\work\a"), at(r"C:\work\b")]);
        assert_eq!(m.destination, at(r"C:\dest"));
    }

    #[test]
    fn mv_with_a_target_directory_takes_every_operand_as_a_source() {
        for command in ["mv -t /c/dest a b", "mv --target-directory=/c/dest a b", "mv --target-directory /c/dest a b", "mv -vt /c/dest a b", "mv a b -t/c/dest"] {
            let m = one(command, ShellKind::Bash);
            assert_eq!(m.sources, vec![at(r"C:\work\a"), at(r"C:\work\b")], "{command}");
            assert_eq!(m.destination, at(r"C:\dest"), "{command}");
        }
    }

    #[test]
    fn mv_with_no_target_directory_and_options_keeps_the_last_operand_as_destination() {
        let m = one("mv -fT -- -a /c/dest", ShellKind::Bash);
        assert_eq!(m.sources, vec![at(r"C:\work\-a")]);
        assert_eq!(m.destination, at(r"C:\dest"));
    }

    #[test]
    fn a_move_with_a_single_operand_or_a_target_option_without_value_has_an_unknown_destination() {
        for command in ["mv a", "mv a -t"] {
            assert_eq!(one(command, ShellKind::Bash).destination, Endpoint::Unknown, "{command}");
        }
    }

    #[test]
    fn git_mv_resolves_against_the_folder_dash_c_names() {
        let m = one("git -C /c/repo mv a b", ShellKind::Bash);
        assert_eq!(m.verb, "git mv");
        assert_eq!(m.sources, vec![at(r"C:\repo\a")]);
        assert_eq!(m.destination, at(r"C:\repo\b"));
        assert!(announced("git status", ShellKind::Bash).is_empty());
    }

    #[test]
    fn windows_move_ignores_its_switches() {
        let m = one("move /Y /-Y C:/a/f.txt D:/b", ShellKind::Bash);
        assert_eq!(m.sources, vec![at(r"C:\a\f.txt")]);
        assert_eq!(m.destination, at(r"D:\b"));
    }

    #[test]
    fn ren_stays_in_the_folder_of_its_source_when_given_a_plain_name() {
        let m = one("ren a b", ShellKind::Bash);
        assert_eq!(m.sources, vec![at(r"C:\work\a")]);
        assert_eq!(m.destination, Endpoint::SameParentRename);
        assert_eq!(one("ren a ../b", ShellKind::Bash).destination, Endpoint::Unknown);
        assert_eq!(one("ren a $n", ShellKind::Bash).destination, Endpoint::Unknown);
    }

    #[test]
    fn the_util_linux_rename_is_an_unknown_move() {
        unknown("rename a b", ShellKind::Bash);
        unknown("rename 's/a/b/' *.txt", ShellKind::Bash);
    }

    #[test]
    fn move_item_names_its_path_and_destination_whatever_the_form() {
        for command in [
            r"Move-Item -Path a -Destination C:\dest",
            r"Move-Item -LiteralPath a -Destination C:\dest",
            r"Move-Item a C:\dest",
            r"mv -Destination C:\dest a",
            r"mi -Path a C:\dest",
            r"move a C:\dest",
        ] {
            let m = one(command, ShellKind::PowerShell);
            assert_eq!(m.sources, vec![at(r"C:\work\a")], "{command}");
            assert_eq!(m.destination, at(r"C:\dest"), "{command}");
        }
        let m = one(r"Move-Item a,b C:\dest", ShellKind::PowerShell);
        assert_eq!(m.sources, vec![at(r"C:\work\a"), at(r"C:\work\b")]);
    }

    #[test]
    fn rename_item_with_a_new_name_stays_in_the_folder_of_its_source() {
        for command in ["Rename-Item -Path a -NewName b", "Rename-Item a b", "ren a b", "rni -Path a -NewName $n", "Rename-Item $f ($f.Name + 'x')"] {
            let m = one(command, ShellKind::PowerShell);
            assert_eq!(m.destination, Endpoint::SameParentRename, "{command}");
        }
        assert_eq!(one("Rename-Item -Path a -NewName b", ShellKind::PowerShell).sources, vec![at(r"C:\work\a")]);
        assert_eq!(one("Rename-Item -Path a", ShellKind::PowerShell).destination, Endpoint::Unknown);
    }

    #[test]
    fn robocopy_announces_a_move_only_with_mov_or_move_and_not_with_a_deletion_switch() {
        for command in [r"robocopy C:\a C:\b /MOV", r"robocopy C:\a C:\b *.txt /move /E"] {
            let m = one(command, ShellKind::PowerShell);
            assert_eq!(m.sources, vec![at(r"C:\a")], "{command}");
            assert_eq!(m.destination, at(r"C:\b"), "{command}");
        }
        for command in [r"robocopy C:\a C:\b", r"robocopy C:\a C:\b /MIR /MOV", r"robocopy C:\a C:\b /PURGE /MOVE"] {
            assert!(announced(command, ShellKind::PowerShell).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_glob_is_its_static_folder_and_lies_below_it() {
        let m = one("mv /c/src/*.tmp /c/dest/x*", ShellKind::Bash);
        assert_eq!(m.sources, vec![below(r"C:\src")]);
        assert_eq!(m.destination, below(r"C:\dest"));
        assert_eq!(one("mv *.tmp /c/dest", ShellKind::Bash).sources, vec![below(CWD)]);
    }

    #[test]
    fn a_dotdot_after_a_glob_or_a_dynamic_part_makes_the_word_unknown() {
        for command in [
            "mv /c/hold/*/../../x /c/dest",
            "mv a /c/free/*/../../hold/",
            "mv a \"/c/free/$(echo s)/../../hold/\"",
            "mv a /c/free/$s/../hold",
            "mv a /c/free/x*/..",
        ] {
            let m = one(command, ShellKind::Bash);
            assert!(m.sources.contains(&Endpoint::Unknown) || m.destination == Endpoint::Unknown, "{command}: {m:?}");
        }
        assert_eq!(one("mv a /c/free/../hold/$s", ShellKind::Bash).destination, below(r"C:\hold"));
    }

    #[test]
    fn a_dynamic_word_is_known_down_to_its_static_folder() {
        let m = one("mv a /c/dest/$name", ShellKind::Bash);
        assert_eq!(m.destination, below(r"C:\dest"));
        assert_eq!(one("mv a $dest", ShellKind::Bash).destination, Endpoint::Unknown);
        assert_eq!(one("mv $src /c/dest", ShellKind::Bash).sources, vec![Endpoint::Unknown]);
        let ps = one(r"Move-Item a -Destination (Join-Path C:\dest $n)", ShellKind::PowerShell);
        assert_eq!(ps.destination, below(r"C:\dest"));
    }

    #[test]
    fn a_paths_of_a_form_moira_does_not_resolve_is_unknown() {
        for command in ["mv a /usr/local/bin", r"mv a \\server\share\x", "mv a ../../../../x"] {
            assert_eq!(one(command, ShellKind::Bash).destination, Endpoint::Unknown, "{command}");
        }
    }

    #[test]
    fn only_mv_dash_t_reads_a_rename_through_the_same_variable_as_staying_in_its_folder() {
        for command in [r#"mv -T "$f.tmp" "$f""#, r#"mv -T "$f" "$f.bak""#, r#"mv --no-t "${f}.tmp" "${f}""#] {
            assert_eq!(one(command, ShellKind::Bash).destination, Endpoint::SameParentRename, "{command}");
        }
    }

    #[test]
    fn without_dash_t_the_destination_may_be_a_folder_the_source_goes_into() {
        for command in [r#"mv "$f.tmp" "$f""#, r#"mv "$f" "$f.bak""#, r#"mv "${f}.tmp" "${f}""#, r#"git mv "$f.tmp" "$f""#, r#"mv "$f.tmp" "$g""#, r#"mv "$f/x" "$f""#, r#"mv "$f.." "$f""#] {
            assert_eq!(one(command, ShellKind::Bash).destination, Endpoint::Unknown, "{command}");
        }
        assert_eq!(one(r#"mv "/c/o/$f.tmp" "/c/o/$f""#, ShellKind::Bash).destination, below(r"C:\o"));
        for command in [r#"Move-Item "$f.tmp" "$f""#, r#"mv "$f.tmp" "$f""#] {
            assert_eq!(one(command, ShellKind::PowerShell).destination, Endpoint::Unknown, "{command}");
        }
    }

    #[test]
    fn a_mv_option_that_abbreviates_the_target_directory_names_it() {
        for command in ["mv --target /c/dest a b", "mv --t /c/dest a b", "mv --target=/c/dest a b", "mv --target-dir /c/dest a b"] {
            let m = one(command, ShellKind::Bash);
            assert_eq!(m.destination, at(r"C:\dest"), "{command}");
            assert_eq!(m.sources, vec![at(r"C:\work\a"), at(r"C:\work\b")], "{command}");
        }
    }

    #[test]
    fn a_mv_option_the_reader_does_not_know_makes_the_destination_unknown() {
        for command in ["mv --nonsense a /c/dest", "mv --zz=1 a /c/dest"] {
            assert_eq!(one(command, ShellKind::Bash).destination, Endpoint::Unknown, "{command}");
        }
        for command in ["mv --verbose a /c/dest", "mv --force --backup=numbered a /c/dest", "mv --suffix .bak a /c/dest", "mv --no-clobber a /c/dest"] {
            assert_eq!(one(command, ShellKind::Bash).destination, at(r"C:\dest"), "{command}");
        }
        assert_eq!(one("git mv --dry-run a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("git mv --odd a /c/dest", ShellKind::Bash).destination, Endpoint::Unknown);
    }

    #[test]
    fn a_destination_behind_a_mktemp_variable_or_substitution_is_unknown() {
        for command in [
            r#"d=$(mktemp -d -p /c/z); mv x "$d/y""#,
            r#"d=`mktemp -d -p /c/z`; mv x "$d/y""#,
            r#"export d=$(mktemp -d -p /c/z) && mv x ${d}/y"#,
            r#"mv x "$(mktemp -d -p /c/z)/y""#,
            r#"d=$(mktemp -d); mv x "$d""#,
            r#"d=$(mktemp -d); printf -v d %s /c/hold; mv x "$d/""#,
            r#"d=$(mktemp -d -p /c/z); d+=/../held; mv x "$d/""#,
        ] {
            unknown(command, ShellKind::Bash);
        }
    }

    #[test]
    fn a_move_verb_inside_a_script_text_is_announced_with_an_unknown_destination() {
        for (command, shell) in [
            ("sh -c 'mv a b'", ShellKind::Bash),
            ("bash -lc \"cd x && mv a b\"", ShellKind::Bash),
            ("cmd /c move a b", ShellKind::Bash),
            ("powershell -Command \"Move-Item a b\"", ShellKind::PowerShell),
        ] {
            let m = one(command, shell);
            assert_eq!((m.sources, m.destination), (Vec::new(), Endpoint::Unknown), "{command}");
        }
    }

    #[test]
    fn a_blind_command_announces_nothing() {
        for command in [
            "$cmd a b",
            "python -c 'import shutil; shutil.move(1, 2)'",
            "bash script.sh",
            "echo mv a b",
            "git commit -m 'mv a b'",
            "cat <<EOF\nmv a b\nEOF",
            "mkdir out",
            "command -v mv",
            "which mv",
            "grep mv notes.txt",
        ] {
            assert!(announced(command, ShellKind::Bash).is_empty(), "{command}");
        }
        assert!(moves("[IO.Directory]::Move('a', 'b')", ShellKind::PowerShell));
        assert!(moves("([IO.FileInfo]'a').MoveTo('b')", ShellKind::PowerShell));
        // The backstop gives a move word nothing else announced an unknown destination.
        unknown("[IO.Directory]::Move('a', 'b')", ShellKind::PowerShell);
        unknown("python -c \"import os; os.system('mv a b')\"", ShellKind::Bash);
    }

    #[test]
    fn a_move_word_in_the_raw_text_that_nothing_announced_is_an_unknown_move() {
        for (command, shell) in [
            ("wsl --script \"MOVE-ITEM x y\"", ShellKind::Bash),
            ("true && [IO.File]::MoveFile('a', 'b')", ShellKind::PowerShell),
            ("tool 'x'.MoveTo('y')", ShellKind::PowerShell),
            ("FOO=1 wsl -e 'mv.exe a b' h", ShellKind::Bash),
            ("echo ok; wsl \"robocopy a b /MOVE\"", ShellKind::Bash),
        ] {
            let all = announced(command, shell);
            assert!(all.iter().any(|m| m.destination == Endpoint::Unknown), "{command}: {all:?}");
        }
    }

    #[test]
    fn a_move_word_in_free_text_a_comment_or_a_document_for_a_command_that_runs_nothing_is_no_move() {
        for command in [
            "notes-cli store \"a note that says mv a b\"",
            "tool --script \"MOVE-ITEM x y\"",
            "FOO=1 curl -d 'mv.exe a b' h",
            "echo ok; tool \"robocopy a b /MOVE\"",
            "git commit -m \"mv a b\"",
            "git tag -a v1 -m 'mv x'",
            "git log --oneline mv",
            "echo \"mv a b\"; echo mv",
            "printf '%s' 'mv a b'",
            "grep -rn \"MoveFile|mv\" src",
            "rg 'Move-Item' docs",
            "gh pr create --title 'mv' --body 'we use mv here'",
            "# mv a b\nls",
            "cat <<EOF\nmv a b\nEOF",
            "mkdir mv && touch mv/mv",
            "command -v mv",
            "robocopy a b /MIR /MOV",
            "ls mv-notes mv.sh x.mv",
            "ls /c/mvp /c/summary",
        ] {
            assert!(announced(command, ShellKind::Bash).iter().all(|m| m.destination != Endpoint::Unknown || m.verb != "unlisted move word"), "{command}");
        }
        assert!(announced("mv a /c/d", ShellKind::Bash).iter().all(|m| m.verb == "mv"));
        assert!(announced("mv a /c/d && mv b /c/d", ShellKind::Bash).iter().all(|m| m.verb == "mv"));
        assert!(announced("git mv a b; /usr/bin/mv c d; mv.exe e f", ShellKind::Bash).iter().all(|m| m.verb != "unlisted move word"));
        assert!(announced("Move-Item a b; mi c d", ShellKind::PowerShell).iter().all(|m| m.verb != "unlisted move word"));
    }

    #[test]
    fn a_method_call_that_moves_is_a_move_unless_it_sits_in_a_quoted_text() {
        for command in ["(Get-Item a).MoveTo('b')", "Write-Host (gi a).MoveTo('b c')", "echo [IO.Directory]::Move('a', 'b')"] {
            unknown(command, ShellKind::PowerShell);
        }
        for command in ["git commit -m \"fix .MoveTo( here\"", "echo 'see ::Move( in docs'"] {
            assert!(announced(command, ShellKind::Bash).is_empty(), "{command}");
        }
    }

    #[test]
    fn a_move_verb_in_any_opaque_text_is_an_unknown_move_like_sh_dash_c() {
        for (command, shell) in [
            ("eval \"mv a b\"", ShellKind::Bash),
            ("eval 'git mv a b'", ShellKind::Bash),
            ("bash <<EOF\nmv a b\nEOF", ShellKind::Bash),
            ("python <<EOF\nos.system('mv a b')\nEOF", ShellKind::Bash),
            ("iex 'mv a b'", ShellKind::PowerShell),
            ("Invoke-Expression 'Move-Item a b'", ShellKind::PowerShell),
            ("& { Move-Item a b }", ShellKind::PowerShell),
            ("Get-ChildItem | % { Move-Item $_ b }", ShellKind::PowerShell),
            ("Measure-Command { Move-Item a b }", ShellKind::PowerShell),
            ("foreach ($f in @('a')) { Move-Item \"${f}put\" \"$f\" }", ShellKind::PowerShell),
        ] {
            unknown(command, shell);
        }
        assert!(announced("eval \"echo hi\"", ShellKind::Bash).is_empty());
        assert!(announced("Measure-Command { Get-Date }", ShellKind::PowerShell).is_empty());
    }

    #[test]
    fn a_move_run_by_a_wrapper_is_announced_with_the_wrapper_operands() {
        let m = one("find . -name '*.tmp' -exec mv {} /c/dest \\;", ShellKind::Bash);
        assert_eq!(m.destination, at(r"C:\dest"));
        let m = one("ls | xargs mv -t /c/dest", ShellKind::Bash);
        assert_eq!(m.destination, at(r"C:\dest"));
        assert_eq!(one("timeout 5 mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("sudo mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("stdbuf -o0 mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("winpty mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("nice -n5 mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("nice timeout 5 mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("xargs mv", ShellKind::Bash).destination, Endpoint::Unknown);
        assert_eq!(one("Start-Process mv", ShellKind::PowerShell).destination, Endpoint::Unknown);
    }

    #[test]
    fn a_wrapper_option_the_reader_does_not_know_makes_the_move_unknown() {
        for command in [
            "nice --adjustment 5 mv a /c/dest",
            "timeout --signal KILL 5 mv a /c/dest",
            "timeout --kill-after 1 5 mv a /c/dest",
            "env --unset X --zz mv a /c/dest",
            "xargs --max-args 1 mv -t /c/dest",
            "nice --zz mv a /c/dest",
        ] {
            unknown(command, ShellKind::Bash);
        }
        assert_eq!(one("exec -a foo mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("env --unset X mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("timeout --signal=KILL 5 mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
        assert_eq!(one("timeout --foreground 5 mv a /c/dest", ShellKind::Bash).destination, at(r"C:\dest"));
    }

    #[test]
    fn env_dash_c_and_find_execdir_run_the_move_from_a_folder_the_text_does_not_give() {
        for command in [
            "env -C /c/hold mv /c/data .",
            "env --chdir=/c/hold mv /c/data .",
            "find /c/p -name data -execdir mv {} ../../area/hold/ \\;",
            "find /c/p -name data -okdir mv {} ../held \\;",
        ] {
            unknown(command, ShellKind::Bash);
        }
        let m = one("env -C /c/hold mv /c/data /c/dest", ShellKind::Bash);
        assert_eq!(m.destination, at(r"C:\dest"));
        assert_eq!(m.sources, vec![at(r"C:\data")]);
    }

    #[test]
    fn env_dash_s_is_an_opaque_script_like_sh_dash_c() {
        unknown("env -S 'mv /c/data /c/hold/'", ShellKind::Bash);
        unknown("env --split-string='mv /c/data /c/hold/'", ShellKind::Bash);
        assert!(announced("env -S 'echo hi'", ShellKind::Bash).is_empty());
    }

    #[test]
    fn a_move_verb_given_to_a_command_the_reader_does_not_know_is_an_unknown_move() {
        for command in [
            "busybox mv /c/data /c/hold/",
            "parallel mv ::: /c/data ::: /c/hold/",
            "docker run img mv a b",
            "foo mv a /c/hold/",
            "foo mv.exe a /c/hold/",
            "foo Move-Item a /c/hold/",
            "foo robocopy a /c/hold/ /MOV",
        ] {
            unknown(command, ShellKind::Bash);
        }
        for command in [
            "cat mv",
            "ls mv",
            "echo mv",
            "git log mv",
            "mkdir mv",
            "cargo build",
            "bun x.ts move a b",
            "ssh host mv a b",
            "gh repo rename x",
            "foo ren a b",
            "foo rename a b",
            "foo mi a b",
            "foo rni a b",
            "foo robocopy a b",
        ] {
            assert!(announced(command, ShellKind::Bash).is_empty(), "{command}");
        }
    }

    #[test]
    fn popd_cdpath_and_home_make_what_follows_unknown() {
        for command in [
            "pushd /c/h && pushd /c/p && popd && mv /c/data .",
            "CDPATH=/c/area; cd hold && mv /c/data .",
            "export CDPATH=/c/area; cd hold; mv /c/data .",
            "HOME=/c/hold; mv /c/data ~/",
        ] {
            unknown(command, ShellKind::Bash);
        }
        assert_eq!(one("CDPATH=/c/area; cd ./hold && mv /c/data .", ShellKind::Bash).destination, at(r"C:\work\hold"));
        assert_eq!(one("HOME=/c/hold; mv /c/data \"$HOME/\"", ShellKind::Bash).destination, at(r"C:\hold"));
        let mut e = exp();
        e.cdpath = true;
        let sel = select_within("cd hold && mv /c/data .", ShellKind::Bash, CWD, &e, None);
        assert_eq!(sel.announced[0].destination, Endpoint::Unknown);
        let sel = select_within("cd /c/hold && mv /c/data .", ShellKind::Bash, CWD, &e, None);
        assert_eq!(sel.announced[0].destination, at(r"C:\hold"));
    }

    #[test]
    fn a_shell_script_behind_a_wrapper_or_an_unknown_command_is_an_unknown_move() {
        for command in [
            "timeout 5 sh -c 'mv a /c/hold/'",
            "echo a | xargs -I@ sh -c 'mv @ /c/hold/'",
            "find . -name x -exec sh -c 'mv \"$1\" /c/hold/' _ {} \\;",
            "sudo -u x bash -lc 'mv a /c/hold/'",
            "chrt 5 bash -c 'mv a /c/hold/'",
            "wsl sh -c 'mv a /c/hold/'",
            "cmd //c \"move a /c/hold\"",
            "cmd //k \"move a b\"",
            "cmd //r \"move a b\"",
        ] {
            unknown(command, ShellKind::Bash);
        }
        assert!(announced("wsl sh -c 'echo hi'", ShellKind::Bash).is_empty());
        assert!(announced("gh pr create --body 'we use mv here'", ShellKind::Bash).is_empty());
        assert!(announced("foo --title 'move the files'", ShellKind::Bash).is_empty());
    }

    #[test]
    fn a_program_read_from_a_here_string_a_pipeline_or_a_process_substitution_is_an_unknown_move() {
        for command in [
            "bash <<< \"mv a /c/hold/\"",
            "echo \"mv a /c/hold/\" | bash",
            "printf '%s' 'mv a b' | sh -s",
            "echo 'mv a b' | cat | python -",
            "cat <<EOF | bash\nmv a b\nEOF",
            "source <(echo \"mv a b\")",
            ". <(echo \"mv a b\")",
            "bash <(echo \"mv a b\")",
        ] {
            unknown(command, ShellKind::Bash);
        }
        for command in ["echo \"mv a b\" | cat", "echo \"mv a b\" | bash script.sh", "bash <<< \"echo hi\"", "diff <(ls) <(ls -a)", "echo mv > notes.txt"] {
            assert!(announced(command, ShellKind::Bash).is_empty(), "{command}");
        }
        unknown("'Move-Item a b' | iex", ShellKind::PowerShell);
        unknown("\"Move-Item a b\" | Invoke-Expression", ShellKind::PowerShell);
    }

    #[test]
    fn move_item_alone_goes_to_the_current_folder_and_after_a_pipe_it_may_take_its_destination_from_the_input() {
        let m = one(r"Move-Item C:\d\data", ShellKind::PowerShell);
        assert_eq!((m.sources, m.destination), (vec![at(r"C:\d\data")], at(CWD)));
        assert_eq!(one(r"Move-Item -Path C:\d\data", ShellKind::PowerShell).destination, at(CWD));
        assert_eq!(one(r"cd C:\hold; mi C:\d\data", ShellKind::PowerShell).destination, at(r"C:\hold"));
        assert_eq!(one(r"cd $x; Move-Item C:\d\data", ShellKind::PowerShell).destination, Endpoint::Unknown);
        assert_eq!(one(r"Get-Item C:\d\data | Move-Item", ShellKind::PowerShell).destination, Endpoint::Unknown);
        assert_eq!(one(r"Get-Item x | Move-Item C:\d\data", ShellKind::PowerShell).destination, Endpoint::Unknown);
        assert_eq!(one(r"Move-Item C:\d\data | Out-Null", ShellKind::PowerShell).destination, at(CWD));
        assert_eq!(one(r"Get-Item x | Move-Item -Destination C:\hold", ShellKind::PowerShell).destination, at(r"C:\hold"));
        assert_eq!(one(r"Move-Item C:\d\data C:\hold", ShellKind::PowerShell).destination, at(r"C:\hold"));
        assert_eq!(one(r"Rename-Item C:\d\data -NewName x", ShellKind::PowerShell).destination, Endpoint::SameParentRename);
        assert_eq!(one(r"Move-Item @p", ShellKind::PowerShell).destination, Endpoint::Unknown);
    }

    #[test]
    fn powershell_takes_any_unambiguous_prefix_of_its_script_parameters() {
        for command in [
            "powershell -Comm \"Move-Item a b\"",
            "pwsh -c \"Move-Item a b\"",
            "pwsh -CommandWithArgs \"Move-Item a b\"",
            "pwsh -fi x.ps1 -Command \"Move-Item a b\"",
            "Start-Process pwsh -ArgumentList '-Command', 'Move-Item a b' -Wait",
            "Start-Process cmd -ArgumentList '/c move a b'",
        ] {
            unknown(command, ShellKind::PowerShell);
        }
        assert!(announced("pwsh -enc QQBCAEMA", ShellKind::PowerShell).is_empty());
        assert!(moves("pwsh -enc QQBCAEMA", ShellKind::PowerShell));
        assert!(moves("powershell -e QQBCAEMA", ShellKind::PowerShell));
        let all = announced("Move-Item a b; pwsh -enc QQBCAEMA", ShellKind::PowerShell);
        assert!(all.iter().any(|m| m.verb == "pwsh" && m.destination == Endpoint::Unknown), "{all:?}");
        assert!(announced("pwsh -ExecutionPolicy Bypass -File x.ps1", ShellKind::PowerShell).is_empty());
    }

    #[test]
    fn pushd_without_a_folder_or_with_a_stack_index_and_the_pops_leave_the_folder_unknown() {
        for command in [
            "pushd /c/a && pushd /c/b && pushd +1 && mv /c/data .",
            "pushd /c/a && pushd /c/b && pushd && mv /c/data .",
            "pushd /c/a && pushd -1 && mv /c/data .",
        ] {
            assert_eq!(announced(command, ShellKind::Bash).last().unwrap().destination, Endpoint::Unknown, "{command}");
        }
        assert_eq!(one("pushd /c/a && mv /c/data .", ShellKind::Bash).destination, at(r"C:\a"));
        for command in ["Push-Location C:\\a; Pop-Location; Move-Item C:\\data .", "pushd C:\\a; popd; Move-Item C:\\data ."] {
            assert_eq!(one(command, ShellKind::PowerShell).destination, Endpoint::Unknown, "{command}");
        }
    }

    #[test]
    fn a_splatted_argument_makes_a_powershell_move_unknown() {
        unknown("$p = @{Path='C:\\d'; Destination='C:\\h'}; Move-Item @p", ShellKind::PowerShell);
        unknown(r"Move-Item C:\data @p", ShellKind::PowerShell);
    }

    #[test]
    fn a_relative_path_with_no_known_working_folder_is_unknown() {
        let sel = select_within("mv a /c/dest; mv /c/x b", ShellKind::Bash, "C:\\work\\w\u{200b}", &exp(), None);
        assert_eq!(sel.announced[0].sources, vec![Endpoint::Unknown]);
        assert_eq!(sel.announced[0].destination, at(r"C:\dest"));
        assert_eq!(sel.announced[1].destination, Endpoint::Unknown);
    }

    #[test]
    fn a_function_definition_makes_relative_paths_and_the_temporary_folder_unknown() {
        let sel = select_within("f() { cd /c/hold; }; f; mv /c/data .", ShellKind::Bash, CWD, &exp(), None);
        assert_eq!(sel.announced[0].destination, Endpoint::Unknown);
        let sel = select_within("f() { cd /c/hold; }; f; mktemp -d", ShellKind::Bash, CWD, &exp(), None);
        assert!(sel.zones.is_empty());
    }

    #[test]
    fn every_move_of_a_chain_or_a_substitution_is_announced_in_order() {
        let all = announced("mv a /c/d1 && (cd x; mv b /c/d2) ; echo $(mv c /c/d3)", ShellKind::Bash);
        let dests: Vec<Endpoint> = all.iter().map(|m| m.destination.clone()).collect();
        assert_eq!(dests, vec![at(r"C:\d1"), at(r"C:\d2"), at(r"C:\d3")]);
        assert_eq!(all[1].sources, vec![at(r"C:\work\x\b")]);
    }

    #[test]
    fn moves_past_the_bound_are_one_more_announced_move_with_an_unknown_destination() {
        let command = "mv a /c/d;".repeat(MAX_ANNOUNCED + 6);
        let all = announced(&command, ShellKind::Bash);
        assert_eq!(all.len(), MAX_ANNOUNCED + 1);
        assert_eq!(all[MAX_ANNOUNCED].destination, Endpoint::Unknown);
        assert_eq!(all[0].destination, at(r"C:\d"));
    }

    #[test]
    fn a_move_in_text_the_reader_did_not_reach_is_announced_with_an_unknown_destination() {
        let files: String = (0..80).map(|n| format!("touch f{n}; ")).collect();
        let blind = announced(&format!("{files} echo done"), ShellKind::Bash);
        assert!(blind.is_empty(), "{blind:?}");
        let cut = announced(&format!("{files} mv a /c/dest"), ShellKind::Bash);
        assert_eq!(cut.len(), 1, "{cut:?}");
        assert_eq!(cut[0].destination, Endpoint::Unknown);
        let long = format!("echo {}; mv a /c/dest", "x".repeat(MAX_COMMAND));
        assert_eq!(announced(&long, ShellKind::Bash).len(), 1);
    }

    #[test]
    fn a_move_in_a_substitution_too_long_to_be_read_is_announced_with_an_unknown_destination() {
        let command = format!("echo $(echo {}; mv a b)", "x".repeat(MAX_SUB_TEXT + 10));
        let all = announced(&command, ShellKind::Bash);
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].destination, Endpoint::Unknown);
    }

    fn picked(command: &str, shell: ShellKind) -> Selection {
        select_within(command, shell, CWD, &exp(), None)
    }

    fn deleted(command: &str, shell: ShellKind) -> Vec<(String, Vec<String>, bool)> {
        picked(command, shell).deletions.into_iter().map(|d| (d.verb, d.targets, d.mirror)).collect()
    }

    #[test]
    fn recursive_deletes_are_read_after_prefixes_wrappers_and_launchers() {
        let rm = |t: &[&str]| ("rm".to_string(), t.iter().map(|s| s.to_string()).collect::<Vec<_>>(), false);
        assert_eq!(deleted("rm -rf a b", ShellKind::Bash), vec![rm(&["a", "b"])]);
        assert_eq!(deleted("rm a -R", ShellKind::Bash), vec![rm(&["a"])]);
        assert_eq!(deleted("sudo env A=1 nohup rm --rec a", ShellKind::Bash), vec![rm(&["a"])]);
        assert_eq!(deleted("find x -exec rm -r {} +", ShellKind::Bash), vec![rm(&["{}"])]);
        assert_eq!(deleted("xargs -n1 rm -fr", ShellKind::Bash), vec![rm(&[])]);
        assert_eq!(deleted("echo $(rm -rf a)", ShellKind::Bash), vec![rm(&["a"])]);
        assert_eq!(deleted("find . -name x -delete", ShellKind::Bash)[0].0, "find");
        assert_eq!(deleted("robocopy src dst /MIR /E", ShellKind::Bash), vec![("robocopy".into(), vec!["dst".into()], true)]);
        assert_eq!(deleted("rmdir /s /q a", ShellKind::PowerShell), vec![("rmdir".into(), vec!["a".into()], false)]);
        assert_eq!(deleted("Remove-Item a -Recurse -Force", ShellKind::PowerShell)[0].0, "remove-item");
        assert_eq!(deleted("ri a -r", ShellKind::PowerShell)[0].0, "ri");
    }

    #[test]
    fn a_delete_that_is_not_recursive_or_is_only_mentioned_is_no_deletion() {
        for c in ["rm a", "rm -f a", "rm -- -r a", "rmdir a", "rmdir -p a", "echo rm -rf a", "git rm -r a", "find a -name b", "robocopy a b /E"] {
            assert!(deleted(c, ShellKind::Bash).is_empty(), "{c}");
        }
        for c in ["Remove-Item a -Force", "rm a -Recurse:$false", "Remove-Item -Path a", "Get-ChildItem -Recurse"] {
            assert!(deleted(c, ShellKind::PowerShell).is_empty(), "{c}");
        }
    }

    #[test]
    fn a_moira_command_word_gives_its_reserved_subcommand_only() {
        let subs = |c: &str, s| picked(c, s).moira_subcommands;
        assert_eq!(subs("moira grant x", ShellKind::Bash), vec!["grant"]);
        assert_eq!(subs(r"C:\bin\moira.exe config accept", ShellKind::PowerShell), vec!["config accept"]);
        assert_eq!(subs("sudo ./moira trash adopt C:", ShellKind::Bash), vec!["trash adopt"]);
        assert_eq!(subs("echo hi && moira hook PreToolUse", ShellKind::Bash), vec!["hook"]);
        for c in ["moira rm x", "moira config check", "moira trash ls", "echo moira grant", "grep moira grant f", "moira"] {
            assert!(subs(c, ShellKind::Bash).is_empty(), "{c}");
        }
    }

    #[test]
    fn the_places_a_command_writes_or_moves_are_placed_and_the_places_it_reads_are_not() {
        let placed = |c: &str| picked(c, ShellKind::Bash).placed;
        assert_eq!(placed("touch /c/a/f"), vec![r"C:\a\f"]);
        assert_eq!(placed("echo x > /c/a/f"), vec![r"C:\a\f"]);
        assert_eq!(placed("mv /c/a/f /c/b/"), vec![r"C:\a\f", r"C:\b"]);
        assert_eq!(placed("cat /c/a/f"), Vec::<String>::new());
        assert_eq!(placed("echo $(touch /c/a/f)"), vec![r"C:\a\f"]);
        assert_eq!(placed("mktemp -d"), vec![r"C:\Users\u\AppData\Local\Temp"]);
    }

    #[test]
    fn appdata_and_localappdata_expand_like_the_other_named_folders() {
        let with = Expansions {
            appdata: Some(r"C:\Users\u\AppData\Roaming".into()),
            localappdata: Some(r"C:\Users\u\AppData\Local".into()),
            ..exp()
        };
        let bash = |c: &str| candidates(c, ShellKind::Bash, CWD, &with);
        let ps = |c: &str| candidates(c, ShellKind::PowerShell, CWD, &with);
        assert_eq!(bash("touch $APPDATA/moira/x"), vec![r"C:\Users\u\AppData\Roaming\moira\x"]);
        assert_eq!(bash("touch ${LOCALAPPDATA}/moira/x"), vec![r"C:\Users\u\AppData\Local\moira\x"]);
        assert_eq!(ps(r"mkdir $env:LOCALAPPDATA\moira\x"), vec![r"C:\Users\u\AppData\Local\moira\x"]);
        assert_eq!(ps(r"mkdir ${env:APPDATA}\moira"), vec![r"C:\Users\u\AppData\Roaming\moira"]);
        assert!(candidates("touch $APPDATA/x", ShellKind::Bash, CWD, &exp()).is_empty());
    }
}
