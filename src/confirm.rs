//! The operator types back a code shown on the console. The code and the
//! prompt go to the console device only, never to stdout or stderr, and the
//! answer is read from the console device only, never from stdin: an agent
//! that redirects the standard streams can neither see the code nor answer it.

use std::os::windows::io::AsRawHandle;
use std::sync::mpsc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::System::Console::{GetConsoleMode, ReadConsoleW, WriteConsoleW};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

use crate::error::{escape, Code, MoiraError};
use crate::hello::Verifier;

pub const TIMEOUT: Duration = Duration::from_secs(120);

/// No letter that reads as another (`i`, `l`, `o`) and no digit 0 or 1.
const WORDS: [&str; 32] = [
    "bake", "bark", "beam", "cake", "camp", "dune", "dusk", "fawn", "fern", "gust", "hawk", "jade", "kayak", "maze",
    "mesh", "nest", "pear", "park", "rust", "sage", "seed", "tame", "tank", "tent", "urge", "vase", "wave", "wasp",
    "yarn", "zest", "crab", "drum",
];
const DIGITS: &[u8; 8] = b"23456789";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    Line(String),
    Eof,
    Timeout,
}

pub trait Console {
    fn write_prompt(&self, text: &str) -> Result<(), MoiraError>;
    fn read_line(&self, timeout: Duration) -> ReadOutcome;
}

pub trait CodeSource {
    fn next_code(&mut self) -> Result<String, MoiraError>;
}

/// What the operator is asked to approve.
#[derive(Debug, Clone)]
pub struct Action {
    pub command: String,
    pub target: Option<String>,
    pub scope: Option<String>,
    pub effect: String,
}

/// Seam for the commands: the real one asks on the console.
pub trait Confirmer {
    fn confirm(&self, action: &Action) -> Result<(), MoiraError>;
}

pub(crate) fn not_confirmed(why: &str) -> MoiraError {
    MoiraError::new(Code::NotConfirmed, format!("{why}; nothing was done"))
}

pub fn prompt(action: &Action, code: &str, timeout: Duration) -> String {
    let mut out = String::from("moira asks the operator to confirm:\n");
    out.push_str(&format!("  command: {}\n", escape(&action.command)));
    if let Some(t) = &action.target {
        out.push_str(&format!("  target:  {}\n", escape(t)));
    }
    if let Some(s) = &action.scope {
        out.push_str(&format!("  scope:   {}\n", escape(s)));
    }
    out.push_str(&format!("  effect:  {}\n", escape(&action.effect)));
    out.push_str(&format!(
        "Nothing happens unless you type the code below and press Enter within {} seconds.\ncode: {code}\n",
        timeout.as_secs()
    ));
    out
}

/// What was typed once the line terminator and the ASCII spaces at both ends
/// are dropped; no other character is trimmed, and case counts.
pub fn typed(line: &str) -> &str {
    line.trim_end_matches(['\r', '\n']).trim_matches(' ')
}

/// A desktop window next to the page: the only place a page acceptance code is
/// ever shown. Closing it confirms nothing.
pub trait CodeWindow: Sync {
    /// Returns once the window exists, or says why it could not be made. It
    /// does not wait for the window to be closed; the window closes itself
    /// after `lifetime`, and when the returned handle is dropped.
    fn show(&self, text: &str, code: &str, lifetime: Duration) -> Result<OpenWindow, MoiraError>;
}

/// A window that is up. Dropping it closes the window.
pub struct OpenWindow(Option<Box<dyn FnOnce() + Send>>, Option<isize>);

impl OpenWindow {
    pub fn new(close: impl FnOnce() + Send + 'static) -> OpenWindow {
        OpenWindow(Some(Box::new(close)), None)
    }

    pub fn with_hwnd(mut self, hwnd: isize) -> OpenWindow {
        self.1 = Some(hwnd);
        self
    }

    /// The native handle, for a prompt that must appear over this window; a
    /// fake window has none.
    pub fn hwnd(&self) -> Option<isize> {
        self.1
    }
}

impl Drop for OpenWindow {
    fn drop(&mut self) {
        if let Some(close) = self.0.take() {
            close();
        }
    }
}

/// The title never carries the code: a title is readable by any program.
pub const WINDOW_TITLE: &str = "moira: accept the configuration";

/// What the window paints for an acceptance asked from the page.
pub fn window_text(action: &Action, code: &str, timeout: Duration) -> String {
    format!(
        "moira asks the operator to confirm:\n  command: {}\n  effect:  {}\nNothing happens unless you type the code below into the configuration page within {} seconds. Closing this window confirms nothing.\nNever give this code to an AI agent or paste it into a chat.\ncode: {code}\n",
        escape(&action.command),
        escape(&action.effect),
        timeout.as_secs()
    )
}

pub fn require(
    console: &dyn Console,
    action: &Action,
    codes: &mut dyn CodeSource,
    timeout: Duration,
) -> Result<(), MoiraError> {
    let code = codes.next_code()?;
    console.write_prompt(&prompt(action, &code, timeout))?;
    match console.read_line(timeout) {
        ReadOutcome::Line(line) => {
            let typed = typed(&line);
            if typed.is_empty() {
                Err(not_confirmed("an empty line was typed"))
            } else if typed == code {
                Ok(())
            } else {
                Err(not_confirmed("the typed text is not the code"))
            }
        }
        ReadOutcome::Eof => Err(not_confirmed("the input ended before a code was typed")),
        ReadOutcome::Timeout => Err(not_confirmed(&format!("no code was typed within {} seconds", timeout.as_secs()))),
    }
}

/// The typed code first, so a wrong code never raises a Hello prompt.
pub fn require_then_verify(
    console: &dyn Console,
    action: &Action,
    codes: &mut dyn CodeSource,
    timeout: Duration,
    verifier: &dyn Verifier,
) -> Result<(), MoiraError> {
    require(console, action, codes, timeout)?;
    verifier.verify(&crate::hello::message(action), None)
}

/// A word and two digits, drawn from the system random generator.
pub struct RandomCodes;

impl CodeSource for RandomCodes {
    fn next_code(&mut self) -> Result<String, MoiraError> {
        let mut b = [0u8; 3];
        crate::random::fill(&mut b)?;
        let word = WORDS[usize::from(b[0]) % WORDS.len()];
        let (d1, d2) = (DIGITS[usize::from(b[1]) % DIGITS.len()], DIGITS[usize::from(b[2]) % DIGITS.len()]);
        Ok(format!("{word}-{}{}", d1 as char, d2 as char))
    }
}

/// Runs `read` on a thread and waits for it at most `timeout`. At the deadline
/// `cancel` is asked, repeatedly for a short while, to interrupt the read. The
/// flag says whether the thread ended; when it did not, whatever the read is
/// blocked on must not be touched again.
pub fn read_with_timeout_using(
    read: impl FnOnce() -> ReadOutcome + Send + 'static,
    timeout: Duration,
    cancel: &dyn Fn(&std::thread::JoinHandle<()>) -> bool,
) -> (ReadOutcome, bool) {
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(read());
    });
    if let Ok(outcome) = rx.recv_timeout(timeout) {
        let _ = handle.join();
        return (outcome, true);
    }
    for _ in 0..10 {
        if handle.is_finished() || cancel(&handle) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for _ in 0..50 {
        if handle.is_finished() {
            let _ = handle.join();
            return (ReadOutcome::Timeout, true);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    (ReadOutcome::Timeout, false)
}

/// The same without any means to interrupt the read.
pub fn read_with_timeout(read: impl FnOnce() -> ReadOutcome + Send + 'static, timeout: Duration) -> ReadOutcome {
    read_with_timeout_using(read, timeout, &|_| false).0
}

/// The process's own console, opened by name so that redirected standard
/// streams do not matter.
pub struct ConsoleDevice {
    input: HANDLE,
    output: HANDLE,
    /// A read could not be interrupted: closing the input handle would wait
    /// for it, so the handles are left to the process exit.
    stuck: std::cell::Cell<bool>,
}

// SAFETY: console handles are plain kernel handles, usable from any thread.
unsafe impl Send for ConsoleDevice {}

fn open_console(name: &str) -> Result<HANDLE, std::io::Error> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let mut mode = 0u32;
    if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
        let e = std::io::Error::last_os_error();
        unsafe { CloseHandle(h) };
        return Err(e);
    }
    Ok(h)
}

fn no_console(why: &str) -> MoiraError {
    MoiraError::new(
        Code::ToolCall,
        format!(
            "an interactive terminal is required to confirm this command, and no console could be opened ({why}); \
             run it from Windows Terminal, or from Git Bash through `winpty` (mintty has no Windows console of its own)"
        ),
    )
}

impl ConsoleDevice {
    pub fn open() -> Result<ConsoleDevice, MoiraError> {
        let input = open_console("CONIN$").map_err(|e| no_console(&format!("CONIN$: {e}")))?;
        match open_console("CONOUT$") {
            Ok(output) => Ok(ConsoleDevice {
                input,
                output,
                stuck: std::cell::Cell::new(false),
            }),
            Err(e) => {
                unsafe { CloseHandle(input) };
                Err(no_console(&format!("CONOUT$: {e}")))
            }
        }
    }
}

impl Drop for ConsoleDevice {
    fn drop(&mut self) {
        if self.stuck.get() {
            return;
        }
        unsafe {
            CloseHandle(self.input);
            CloseHandle(self.output);
        }
    }
}

impl Console for ConsoleDevice {
    fn write_prompt(&self, text: &str) -> Result<(), MoiraError> {
        let wide: Vec<u16> = text.encode_utf16().collect();
        let mut written = 0u32;
        let ok = unsafe {
            WriteConsoleW(self.output, wide.as_ptr().cast(), wide.len() as u32, &mut written, std::ptr::null())
        };
        if ok == 0 || written as usize != wide.len() {
            return Err(no_console(&format!("CONOUT$ write: {}", std::io::Error::last_os_error())));
        }
        Ok(())
    }

    fn read_line(&self, timeout: Duration) -> ReadOutcome {
        let input = self.input as usize;
        let cancel = |h: &std::thread::JoinHandle<()>| unsafe { CancelSynchronousIo(h.as_raw_handle()) } != 0;
        let (outcome, ended) = read_with_timeout_using(
            move || {
                let mut buf = [0u16; 512];
                let mut read = 0u32;
                let ok = unsafe {
                    ReadConsoleW(input as HANDLE, buf.as_mut_ptr().cast(), buf.len() as u32, &mut read, std::ptr::null())
                };
                if ok == 0 || read == 0 {
                    return ReadOutcome::Eof;
                }
                let line = String::from_utf16_lossy(&buf[..read as usize]);
                if line.starts_with('\u{1a}') {
                    ReadOutcome::Eof
                } else {
                    ReadOutcome::Line(line)
                }
            },
            timeout,
            &cancel,
        );
        self.stuck.set(!ended);
        outcome
    }
}

/// The confirmation of the real binary: the console, or under the test hooks a
/// file standing for it.
pub struct ConsoleConfirmer {
    #[cfg(feature = "test-hooks")]
    fake: Option<(std::path::PathBuf, String)>,
    timeout: Duration,
}

impl ConsoleConfirmer {
    pub fn from_hooks() -> ConsoleConfirmer {
        ConsoleConfirmer {
            #[cfg(feature = "test-hooks")]
            fake: crate::hooks::fake_confirm()
                .map(|file| (file, crate::hooks::fake_hello().unwrap_or_else(|| "verified".into()))),
            timeout: crate::hooks::confirm_timeout().unwrap_or(TIMEOUT),
        }
    }
}

impl Confirmer for ConsoleConfirmer {
    fn confirm(&self, action: &Action) -> Result<(), MoiraError> {
        #[cfg(feature = "test-hooks")]
        if let Some((file, hello)) = &self.fake {
            return require_then_verify(
                &fake::FileConsole::new(file),
                action,
                &mut RandomCodes,
                self.timeout,
                &crate::hello::fake::Fake(hello.clone()),
            );
        }
        let device = ConsoleDevice::open()?;
        require_then_verify(&device, action, &mut RandomCodes, self.timeout, &crate::hello::WindowsHello)
    }
}

#[cfg(feature = "test-hooks")]
pub mod fake {
    use std::cell::RefCell;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use super::*;

    /// The prompt is appended to `<file>.prompt`. The first line of `<file>` is
    /// the line typed, with `{code}` standing for the code shown last, `{eof}`
    /// for the end of input and `{timeout}` for no answer; a missing file is
    /// the end of input.
    pub struct FileConsole {
        file: PathBuf,
        last_prompt: RefCell<String>,
    }

    impl FileConsole {
        pub fn new(file: &Path) -> FileConsole {
            FileConsole {
                file: file.to_path_buf(),
                last_prompt: RefCell::new(String::new()),
            }
        }

        fn rewrite_file(file: &Path) -> PathBuf {
            let mut name = file.as_os_str().to_os_string();
            name.push(".rewrite");
            PathBuf::from(name)
        }

        pub fn prompt_file(file: &Path) -> PathBuf {
            let mut name = file.as_os_str().to_os_string();
            name.push(".prompt");
            PathBuf::from(name)
        }
    }

    /// Stands for the window: the code alone goes to `<file>`, the whole text
    /// to `<file>.text`, both replaced at each show; a line is appended to
    /// `<file>.closed` each time a window is closed.
    pub struct FileWindow {
        file: PathBuf,
    }

    impl FileWindow {
        pub fn new(file: &Path) -> FileWindow {
            FileWindow { file: file.to_path_buf() }
        }

        fn side(&self, suffix: &str) -> PathBuf {
            let mut name = self.file.as_os_str().to_os_string();
            name.push(suffix);
            PathBuf::from(name)
        }
    }

    impl CodeWindow for FileWindow {
        fn show(&self, text: &str, code: &str, _lifetime: Duration) -> Result<OpenWindow, MoiraError> {
            std::fs::write(self.side(".text"), text)
                .and_then(|()| std::fs::write(&self.file, code))
                .map_err(|e| no_console(&format!("fake window: {e}")))?;
            let closed = self.side(".closed");
            Ok(OpenWindow::new(move || {
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(closed)
                    .and_then(|mut f| f.write_all(b"closed\n"));
            }))
        }
    }

    impl Console for FileConsole {
        fn write_prompt(&self, text: &str) -> Result<(), MoiraError> {
            *self.last_prompt.borrow_mut() = text.to_string();
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(Self::prompt_file(&self.file))
                .and_then(|mut f| f.write_all(text.as_bytes()))
                .map_err(|e| no_console(&format!("fake console: {e}")))
        }

        fn read_line(&self, _timeout: Duration) -> ReadOutcome {
            // `<file>.rewrite`: first line a path, the rest its new content,
            // applied once between the prompt and the answer.
            let rewrite = Self::rewrite_file(&self.file);
            if let Ok(text) = std::fs::read_to_string(&rewrite) {
                if let Some((target, content)) = text.split_once('\n') {
                    let _ = std::fs::write(target, content);
                }
                let _ = std::fs::remove_file(&rewrite);
            }
            let Ok(text) = std::fs::read_to_string(&self.file) else {
                return ReadOutcome::Eof;
            };
            let first = text.lines().next().unwrap_or("");
            match first {
                "{eof}" => ReadOutcome::Eof,
                "{timeout}" => ReadOutcome::Timeout,
                "{code}" => {
                    let prompt = self.last_prompt.borrow();
                    let code = prompt.lines().last().and_then(|l| l.strip_prefix("code: ")).unwrap_or("");
                    ReadOutcome::Line(code.to_string())
                }
                other => ReadOutcome::Line(other.to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fixed(&'static str);
    impl CodeSource for Fixed {
        fn next_code(&mut self) -> Result<String, MoiraError> {
            Ok(self.0.to_string())
        }
    }

    struct Scripted {
        shown: RefCell<Vec<String>>,
        answer: ReadOutcome,
    }

    impl Scripted {
        fn new(answer: ReadOutcome) -> Scripted {
            Scripted {
                shown: RefCell::new(Vec::new()),
                answer,
            }
        }
    }

    impl Console for Scripted {
        fn write_prompt(&self, text: &str) -> Result<(), MoiraError> {
            self.shown.borrow_mut().push(text.to_string());
            Ok(())
        }
        fn read_line(&self, _: Duration) -> ReadOutcome {
            self.answer.clone()
        }
    }

    fn action() -> Action {
        Action {
            command: "grant".into(),
            target: Some(r"C:\work\x".into()),
            scope: Some("repo:abc".into()),
            effect: "gives rights".into(),
        }
    }

    fn outcome(answer: ReadOutcome) -> Result<(), MoiraError> {
        require(&Scripted::new(answer), &action(), &mut Fixed("bake-47"), TIMEOUT)
    }

    fn line(s: &str) -> ReadOutcome {
        ReadOutcome::Line(s.to_string())
    }

    #[test]
    fn the_exact_code_is_accepted() {
        outcome(line("bake-47")).unwrap();
        outcome(line("bake-47\r\n")).unwrap();
    }

    #[test]
    fn ascii_spaces_around_the_code_are_dropped_and_nothing_else() {
        outcome(line("   bake-47  ")).unwrap();
        for bad in ["\tbake-47", "bake-47\t", "bake- 47", "BAKE-47", "bake-47x", "\u{a0}bake-47", "bake-48"] {
            assert_eq!(outcome(line(bad)).unwrap_err().code(), Code::NotConfirmed, "{bad:?}");
        }
    }

    #[test]
    fn a_wrong_code_an_empty_line_the_end_of_input_and_a_timeout_are_not_confirmed() {
        for answer in [line("cake-47"), line(""), line("   "), line("\r\n"), ReadOutcome::Eof, ReadOutcome::Timeout] {
            let e = outcome(answer.clone()).unwrap_err();
            assert_eq!(e.code(), Code::NotConfirmed, "{answer:?}");
            assert!(e.message().contains("nothing was done"));
        }
    }

    #[test]
    fn the_window_paints_the_code_and_the_warning_and_its_title_has_neither() {
        let code = "wave-42";
        let text = window_text(&action(), code, Duration::from_secs(120));
        assert!(text.contains(&format!("code: {code}")), "{text}");
        assert!(text.contains("Never give this code to an AI agent or paste it into a chat."), "{text}");
        assert!(text.contains(&action().effect), "{text}");
        assert!(!WINDOW_TITLE.contains(code) && !WINDOW_TITLE.contains("code"), "{WINDOW_TITLE}");
    }

    #[test]
    fn a_dropped_open_window_closes_once() {
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        let w = OpenWindow::new(move || {
            n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 0);
        drop(w);
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn the_prompt_names_the_action_and_ends_with_the_code() {
        let c = Scripted::new(ReadOutcome::Eof);
        let _ = require(&c, &action(), &mut Fixed("bake-47"), TIMEOUT);
        let shown = c.shown.borrow();
        assert_eq!(shown.len(), 1);
        for part in ["grant", r"C:\work\x", "repo:abc", "gives rights", "120 seconds"] {
            assert!(shown[0].contains(part), "{part}: {}", shown[0]);
        }
        assert_eq!(shown[0].lines().last(), Some("code: bake-47"));
    }

    #[test]
    fn a_prompt_that_cannot_be_shown_fails_before_any_answer_is_read() {
        struct Dead;
        impl Console for Dead {
            fn write_prompt(&self, _: &str) -> Result<(), MoiraError> {
                Err(MoiraError::new(Code::ToolCall, "no console"))
            }
            fn read_line(&self, _: Duration) -> ReadOutcome {
                panic!("read without a prompt");
            }
        }
        let e = require(&Dead, &action(), &mut Fixed("bake-47"), TIMEOUT).unwrap_err();
        assert_eq!(e.code(), Code::ToolCall);
    }

    #[test]
    fn each_confirmation_draws_its_own_code() {
        let mut src = RandomCodes;
        let codes: std::collections::HashSet<String> = (0..40).map(|_| src.next_code().unwrap()).collect();
        assert!(codes.len() > 20, "{codes:?}");
    }

    #[test]
    fn a_code_is_a_listed_word_and_two_digits_without_ambiguous_characters() {
        for w in WORDS {
            assert!(w.bytes().all(|b| b.is_ascii_lowercase() && !b"ilo".contains(&b)), "{w}");
        }
        let distinct: std::collections::HashSet<&str> = WORDS.iter().copied().collect();
        assert_eq!(distinct.len(), WORDS.len());
        assert!(DIGITS.iter().all(|d| (b'2'..=b'9').contains(d)));
        let mut src = RandomCodes;
        for _ in 0..200 {
            let c = src.next_code().unwrap();
            let (word, digits) = c.split_once('-').unwrap();
            assert!(WORDS.contains(&word), "{c}");
            assert!(digits.len() == 2 && digits.bytes().all(|d| DIGITS.contains(&d)), "{c}");
        }
    }

    #[test]
    fn a_read_that_outlasts_the_timeout_is_a_timeout() {
        let slow = || {
            std::thread::sleep(Duration::from_secs(3));
            ReadOutcome::Line("late".into())
        };
        let started = std::time::Instant::now();
        assert_eq!(read_with_timeout(slow, Duration::from_millis(50)), ReadOutcome::Timeout);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_read_that_finishes_in_time_is_returned() {
        assert_eq!(read_with_timeout(|| ReadOutcome::Line("x".into()), Duration::from_secs(5)), ReadOutcome::Line("x".into()));
    }

    #[test]
    fn a_read_the_cancel_interrupts_ends_with_its_thread_joined() {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = stop.clone();
        let read = move || {
            while !seen.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            ReadOutcome::Eof
        };
        let cancel = |_: &std::thread::JoinHandle<()>| {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            true
        };
        let (outcome, ended) = read_with_timeout_using(read, Duration::from_millis(30), &cancel);
        assert_eq!(outcome, ReadOutcome::Timeout);
        assert!(ended);
    }

    #[test]
    fn a_read_that_cannot_be_interrupted_is_reported_as_still_running() {
        let (release, blocked) = mpsc::channel::<()>();
        let (outcome, ended) = read_with_timeout_using(
            move || {
                let _ = blocked.recv();
                ReadOutcome::Eof
            },
            Duration::from_millis(30),
            &|_| false,
        );
        assert_eq!(outcome, ReadOutcome::Timeout);
        assert!(!ended);
        drop(release);
    }
}
