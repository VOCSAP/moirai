//! The candidate paths a Bash or PowerShell command names. Pure text work: no
//! disk access and no environment, only the values handed in. The text only
//! selects what moira looks at before and after the call; the disk delta alone
//! decides whether anything was created, so a wrong guess costs one reading
//! and never grants a right.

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

/// Verbs that only read what they name: a deny-list for grants, so a verb that
/// is not here keeps the general rule. A reader can be pointed at a file while
/// something else writes it (`tail app.log`), and its argument is never evidence
/// that this call made anything.
const READ_VERBS: &[&str] = &[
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
    let text = match command.char_indices().nth(MAX_COMMAND) {
        Some((end, _)) => &command[..end],
        None => command,
    };
    let mut parser = Parser {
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
        },
        cwd: resolve(cwd, None, shell, exp),
        vars: Vars::default(),
        poisoned: false,
        saved: Vec::new(),
        deep: 0,
        pending_or: None,
        role: Role::default(),
        out: Vec::new(),
        seen: HashMap::new(),
        tried: 0,
    };
    parser.run();
    parser.out
}

/// Variables a command assigned, bounded: a value that does not fit, or a
/// variable past the bound, is unknown rather than stored.
#[derive(Clone, Default)]
struct Vars {
    map: HashMap<String, Option<String>>,
    bytes: usize,
    /// A variable was refused: a name that is not in `map` may still have a value.
    full: bool,
}

impl Vars {
    fn get(&self, name: &str) -> Option<&Option<String>> {
        self.map.get(name)
    }

    fn size(name: &str, value: &Option<String>) -> usize {
        name.len() + value.as_ref().map_or(0, String::len)
    }

    fn set(&mut self, name: String, value: Option<String>) {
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
        self.steps > MAX_STEPS
    }

    fn next(&mut self, vars: &Vars) -> Option<Tok> {
        loop {
            if let Some(t) = self.queue.pop_front() {
                return Some(t);
            }
            self.steps += 1;
            if self.exhausted() {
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
            self.skip_balanced('(', ')');
            self.queue.push_back(Tok::Word(Word { dynamic: true, ..Word::default() }));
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
                    return Some(Tok::Redir(Redir::Skip));
                }
                let strip = self.peek() == Some('-');
                if strip {
                    self.i += 1;
                }
                let delim = self.heredoc_delimiter();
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
                    self.tilde(&mut raw, &mut w);
                }
                '*' | '?' | '[' => {
                    w.glob = true;
                    Self::put(&mut raw, &mut w, c);
                    self.i += 1;
                }
                '{' | '(' if ps => {
                    self.skip_balanced(c, if c == '{' { '}' } else { ')' });
                    w.dynamic = true;
                }
                '@' if ps && matches!(self.at(1), Some('(' | '{')) => {
                    self.i += 1;
                    let open = self.peek().unwrap_or('(');
                    self.skip_balanced(open, if open == '{' { '}' } else { ')' });
                    w.dynamic = true;
                }
                '@' if ps && matches!(self.at(1), Some('\'' | '"')) && self.here_string() => quoted = true,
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
        if self.i == start {
            self.i += 1;
            return;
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

    fn tilde(&mut self, raw: &mut String, w: &mut Word) {
        self.i += 1;
        let plain = match self.peek() {
            None => true,
            Some(c) => c == '/' || self.ends_word(c),
        };
        match (&self.exp.home, plain && self.bash()) {
            (Some(home), true) => raw.push_str(home),
            _ => w.dynamic = true,
        }
    }

    fn read_double(&mut self, raw: &mut String, w: &mut Word, vars: &Vars) {
        let ps = !self.bash();
        while let Some(c) = self.peek() {
            self.i += 1;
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
                    while let Some(n) = self.peek() {
                        self.i += 1;
                        if n == '`' {
                            break;
                        }
                        if n == '\\' {
                            self.i += 1;
                        }
                    }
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
                self.skip_balanced('(', ')');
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
                if ps || is_name(&name) {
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
                _ => None,
            },
            None => match key.as_str() {
                "env:temp" => self.exp.temp.clone(),
                "env:userprofile" => self.exp.userprofile.clone(),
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
fn stem(t: &str) -> String {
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

/// A command that renames or moves what it names.
fn is_move(name: &str, args: &[Word]) -> bool {
    match name {
        "mv" | "move" | "ren" | "rename" | "rename-item" | "move-item" | "mi" | "rni" => true,
        "robocopy" => args.iter().any(|a| !a.dynamic && (a.text.eq_ignore_ascii_case("/mov") || a.text.eq_ignore_ascii_case("/move"))),
        _ => false,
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
        && (t.len() <= 3 || t.contains(':') || t[1..].chars().all(|c| c.is_ascii_uppercase()))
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
}

impl Parser<'_> {
    fn full(&self) -> bool {
        self.out.len() >= MAX_CANDIDATES || self.tried >= MAX_ATTEMPTS
    }

    fn run(&mut self) {
        let mut words: Vec<Word> = Vec::new();
        let mut redirs: Vec<Word> = Vec::new();
        let mut pending: Option<Redir> = None;
        loop {
            if self.full() {
                return;
            }
            match self.lexer.next(&self.vars) {
                None => {
                    self.finish(&words, &redirs, Op::Seq);
                    return;
                }
                Some(Tok::Word(w)) => match pending.take() {
                    Some(Redir::Out) if redirs.len() < MAX_ATTEMPTS => redirs.push(w),
                    None if words.len() < MAX_ATTEMPTS => words.push(w),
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
        let after_or = self.pending_or.take();
        match self.shell {
            ShellKind::Bash => self.finish_bash(words, term),
            ShellKind::PowerShell => self.finish_ps(words, term),
        }
        for r in redirs {
            self.emit_written(r, &None);
        }
        if words.is_empty() {
            self.pending_or = self.pending_or.take().or(after_or);
        } else if let Some(led_to) = after_or {
            let ends = words.first().is_some_and(|w| !w.dynamic && matches!(w.text.as_str(), "exit" | "return"));
            self.cwd = if ends { led_to } else { None };
        }
    }

    fn emit(&mut self, w: &Word, base: &Base) {
        if self.full() {
            return;
        }
        if w.dynamic {
            self.poisoned = true;
            return;
        }
        if w.glob || w.text.is_empty() {
            return;
        }
        let origin = match base {
            None => self.cwd.as_deref(),
            Some(dir) => dir.as_deref(),
        };
        let origin = if self.poisoned { None } else { origin };
        self.tried += 1;
        if let Some(path) = resolve(&w.text, origin, self.shell, self.exp) {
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

    fn set_var(&mut self, w: &Word) {
        if let Some((name, off)) = &w.assign {
            let value = if w.dynamic { None } else { w.text.get(*off..).map(str::to_string) };
            self.vars.set(name.clone(), value);
        }
    }

    fn finish_bash(&mut self, words: &[Word], term: Op) {
        let mut i = 0;
        let mut assigns: Vec<&Word> = Vec::new();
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
                "if" | "then" | "else" | "elif" | "fi" | "while" | "until" | "do" | "done" | "{" | "}" | "!" | "time"
                | "nohup" | "exec" | "command" | "builtin" | "sudo" | "esac" | "coproc" => i += 1,
                "env" => {
                    i += 1;
                    while i < words.len() && (words[i].assign.is_some() || (!words[i].dynamic && words[i].text.starts_with('-'))) {
                        i += 1;
                    }
                }
                _ => break,
            }
        }
        let Some(cmd) = words.get(i) else {
            for a in assigns {
                self.set_var(a);
            }
            return;
        };
        if cmd.dynamic {
            self.poisoned = true;
        }
        let name = if cmd.dynamic { String::new() } else { stem(&cmd.text) };
        let args = &words[i + 1..];
        match name.as_str() {
            "cd" | "pushd" | "chdir" => self.cd(args.iter().find(|w| w.dynamic || !(w.text.len() > 1 && w.text.starts_with('-'))), term),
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
            _ => self.native(&name, args, &None),
        }
    }

    /// A command that is not a shell built-in or a PowerShell cmdlet.
    fn native(&mut self, name: &str, args: &[Word], base: &Base) {
        self.role = verb_role(name, args);
        self.native_inner(name, args, base);
        self.role = Role::default();
    }

    fn native_inner(&mut self, name: &str, args: &[Word], base: &Base) {
        match name {
            "git" => self.git(args),
            "cp" | "xcopy" | "robocopy" | "copy" => self.copy(name, args, base),
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh" | "powershell" | "pwsh" | "cmd" => {
                let stop = args.iter().position(|w| {
                    if w.dynamic {
                        return false;
                    }
                    let t = w.text.to_ascii_lowercase();
                    match name {
                        "cmd" => matches!(t.as_str(), "/c" | "/k" | "/r"),
                        "powershell" | "pwsh" => {
                            matches!(t.as_str(), "-command" | "-c" | "-encodedcommand" | "-ec" | "-file" | "-f" | "-commandwithargs")
                        }
                        _ => t.starts_with('-') && !t.starts_with("--") && t.contains('c'),
                    }
                });
                self.generic(name, &args[..stop.unwrap_or(args.len())], base);
            }
            "[" | "[[" | "test" | "case" | ":" | "true" | "false" => {}
            "eval" => self.poisoned = true,
            _ => self.generic(name, args, base),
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

    fn copy(&mut self, name: &str, args: &[Word], base: &Base) {
        let mut positional: Vec<&Word> = Vec::new();
        let mut recursive = false;
        for w in args {
            if !w.dynamic && w.assign.is_some() {
                continue;
            }
            if w.dynamic || !is_option(w, name) {
                positional.push(w);
                continue;
            }
            let t = w.text.as_str();
            recursive |= match name {
                "xcopy" => t.eq_ignore_ascii_case("/e") || t.eq_ignore_ascii_case("/s"),
                "cp" if t.starts_with("--") => matches!(t, "--recursive" | "--archive"),
                "cp" => t[1..].contains(['r', 'R', 'a']),
                _ => false,
            };
        }
        let last = positional.len().saturating_sub(1);
        for (k, w) in positional.iter().enumerate() {
            if k == last && last > 0 {
                self.emit_written(w, base);
            } else {
                self.emit(w, base);
            }
        }
        if recursive && positional.len() >= 2 {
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
            self.generic("git", rest, &base);
            self.role = Role::default();
            return;
        }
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
                let origin = if self.poisoned { None } else { self.cwd.as_deref() };
                resolve(&w.text, origin, self.shell, self.exp)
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
        }
        let name = if cmd.dynamic { String::new() } else { stem(&cmd.text) };
        let args = &words[i + 1..];
        match name.as_str() {
            "cd" | "chdir" | "sl" | "set-location" | "pushd" | "push-location" => {
                let p = self.ps_params(args);
                let target = p.path.first().or(p.positional.first());
                self.cd(target, term);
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
                continue;
            }
            let t = w.text.as_str();
            if t.len() < 2 || !t.starts_with('-') || !t.as_bytes()[1].is_ascii_alphabetic() {
                p.positional.push(w.clone());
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
                p.recurse = true;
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
        self.role = verb_role(name, args);
        self.ps_cmdlet_inner(name, args);
        self.role = Role::default();
    }

    fn ps_cmdlet_inner(&mut self, name: &str, args: &[Word]) {
        let p = self.ps_params(args);
        let targets: Vec<&Word> = p.path.iter().chain(&p.positional).collect();
        if matches!(name, "new-item" | "ni" | "mkdir" | "md") {
            match &p.name {
                Some(n) if !targets.is_empty() => {
                    for t in &targets {
                        if n.dynamic || n.glob {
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
                if p.recurse {
                    for src in sources {
                        if let Some(seg) = last_segment(src) {
                            self.emit_joined(dest, &seg, &None);
                        }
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
    recurse: bool,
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
    fn a_plain_copy_adds_no_source_segment() {
        assert_eq!(bash("cp a.txt dest"), vec![r"C:\work\a.txt", r"C:\work\dest"]);
        assert!(!has(&bash("cp -r src dest"), r"C:\work\dest\x"));
    }

    #[test]
    fn xcopy_with_e_adds_the_source_segment_and_its_switches_are_not_candidates() {
        let r = bash(r"xcopy src dest /E /I /Y");
        assert!(has(&r, r"C:\work\dest\src") && has(&r, r"C:\work\dest"));
        assert!(!r.iter().any(|p| p.ends_with(r"\E") || p.ends_with(r"\I")));
        assert!(!has(&bash("xcopy src dest /I"), r"C:\work\dest\src"));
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
        assert_eq!(ps("Copy-Item a.txt -Destination b.txt"), vec![r"C:\work\b.txt"]);
        assert_eq!(ps("Invoke-WebRequest -Uri https://example.com/f -OutFile dl\\f.zip"), vec![r"C:\work\dl\f.zip"]);
        assert_eq!(ps("Move-Item a b"), vec![r"C:\work\a", r"C:\work\b"]);
        assert_eq!(ps("Set-Content -Path f.txt -Value hi"), vec![r"C:\work\f.txt"]);
    }

    #[test]
    fn powershell_recursive_copy_adds_the_source_segment() {
        let r = ps(r"Copy-Item src dest -Recurse");
        assert_eq!(r, vec![r"C:\work\dest", r"C:\work\dest\src"]);
        assert!(has(&ps(r"cp -Recurse -Path C:\a\src -Destination dest"), r"C:\work\dest\src"));
        assert!(!has(&ps("Copy-Item src dest"), r"C:\work\dest\src"));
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
        let r = ps("xcopy src dest /E");
        assert!(has(&r, r"C:\work\dest\src"));
    }
}
