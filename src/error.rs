use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Path,
    Fs,
    Reparse,
    TooLarge,
    Io,
    Changed,
    Db,
    Config,
    Clock,
    Scope,
    ToolCall,
    Protected,
    Revoked,
    NotConfirmed,
    NotGranted,
    Expired,
    Busy,
    NoTrash,
    MovedIn,
    Partial,
    NoEntry,
    Occupied,
    Elevated,
    Blocked,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Path => "MOIRA-E-PATH",
            Code::Fs => "MOIRA-E-FS",
            Code::Reparse => "MOIRA-E-REPARSE",
            Code::TooLarge => "MOIRA-E-TOO-LARGE",
            Code::Io => "MOIRA-E-IO",
            Code::Changed => "MOIRA-E-CHANGED",
            Code::Db => "MOIRA-E-DB",
            Code::Config => "MOIRA-E-CONFIG",
            Code::Clock => "MOIRA-E-CLOCK",
            Code::Scope => "MOIRA-E-SCOPE",
            Code::ToolCall => "MOIRA-E-TOOL-CALL",
            Code::Protected => "MOIRA-E-PROTECTED",
            Code::Revoked => "MOIRA-E-REVOKED",
            Code::NotConfirmed => "MOIRA-E-NOT-CONFIRMED",
            Code::NotGranted => "MOIRA-E-NOT-GRANTED",
            Code::Expired => "MOIRA-E-EXPIRED",
            Code::Busy => "MOIRA-E-BUSY",
            Code::NoTrash => "MOIRA-E-NO-TRASH",
            Code::MovedIn => "MOIRA-E-MOVED-IN",
            Code::Partial => "MOIRA-E-PARTIAL",
            Code::NoEntry => "MOIRA-E-NO-ENTRY",
            Code::Occupied => "MOIRA-E-OCCUPIED",
            Code::Elevated => "MOIRA-E-ELEVATED",
            Code::Blocked => "MOIRA-E-BLOCKED",
        }
    }
}

/// The message never contains a raw control character: callers pass any
/// externally supplied text through [`escape`] first.
#[derive(Debug)]
pub struct MoiraError {
    code: Code,
    message: String,
    older_schema: bool,
}

impl MoiraError {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        MoiraError {
            code,
            message: message.into(),
            older_schema: false,
        }
    }

    /// Marks the error of a database whose schema is older than the binary's,
    /// which a migration repairs.
    pub fn older_schema(mut self) -> Self {
        self.older_schema = true;
        self
    }

    pub fn is_older_schema(&self) -> bool {
        self.older_schema
    }

    pub fn code(&self) -> Code {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for MoiraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for MoiraError {}

/// Control characters, an explicit list of invisible format characters (soft
/// hyphen, zero-width joiners and spaces, direction controls, tags) and U+FFFD.
/// The list is deliberately broad, U+200C and U+200D included: a refused
/// legitimate name is cheaper than an invisible one. None of them may appear in
/// an accepted path or unescaped in a message.
pub fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0xad | 0x61c
                | 0x200b..=0x200f
                | 0x2028..=0x202e
                | 0x2060..=0x2064
                | 0x2066..=0x2069
                | 0xfeff
                | 0xfffd
                | 0xe0000..=0xe007f
        )
}

/// Control characters and invisible or direction-changing format characters
/// become `\xNN` (or `\u{...}` above 0xFF); everything else is kept.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_invisible(c) {
            let v = c as u32;
            if v <= 0xff {
                out.push_str(&format!("\\x{v:02x}"));
            } else {
                out.push_str(&format!("\\u{{{v:x}}}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_shows_form_feed_and_keeps_backslashes() {
        assert_eq!(escape("C:\\a\u{c}b"), "C:\\a\\x0cb");
    }

    #[test]
    fn escape_handles_code_points_above_latin1() {
        assert_eq!(escape("\u{2028}"), "\\u{2028}");
    }

    #[test]
    fn escape_covers_format_characters_and_the_replacement_character() {
        for c in ['\u{ad}', '\u{61c}', '\u{200b}', '\u{202e}', '\u{2060}', '\u{2066}', '\u{feff}', '\u{fffd}', '\u{e0041}'] {
            let shown = escape(&c.to_string());
            assert!(shown.starts_with('\\'), "U+{:04X} -> {shown}", c as u32);
        }
        assert_eq!(escape("abc\u{e9}"), "abc\u{e9}");
    }

    #[test]
    fn display_starts_with_the_stable_code() {
        let e = MoiraError::new(Code::TooLarge, "too many");
        assert_eq!(e.to_string(), "MOIRA-E-TOO-LARGE: too many");
    }
}
