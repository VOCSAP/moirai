//! `moira config ui`: a configuration page served on the loopback interface.
//! The launcher starts a detached server process and prints its URL; the
//! server serves one page and a small JSON API, and stops on request, when
//! idle, or when asked to by `--stop`. Nothing here is reached by `rm`,
//! `mktemp` or the hooks.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

use crate::cli::{self, Context, Failure};
use crate::caller;
use crate::config::{self, Conflict, DocDefault, DocLocation, DocRights, Document, Mode};
use crate::confirm::{self, Action, CodeSource, CodeWindow, OpenWindow, RandomCodes};
use crate::hello::{self, Verifier, WindowsHello};
use crate::native_window::NativeWindow;
use crate::detach;
use crate::error::{escape, Code, MoiraError};
use crate::folders::{FolderSource, SystemFolders};
use crate::hooks;
use crate::paths::Dirs;
use crate::registry::{JournalRow, Origin, Registry, Right, JOURNAL_VIEW_ROWS, REFUSAL_ROWS};
use crate::render::{json_str, mask_session_scope};
use crate::startup;

const PAGE: &str = include_str!("ui/config.html");

pub const SERVER_FILE: &str = "ui.server";
pub const IDLE: Duration = Duration::from_secs(30 * 60);

const MAX_REQUEST_LINE: usize = 2 * 1024;
const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_BODY: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 8;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(100);
const LAUNCH_WAIT: Duration = Duration::from_secs(10);
const STOP_WAIT: Duration = Duration::from_secs(5);

const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn io_err(msg: impl Into<String>) -> MoiraError {
    MoiraError::new(Code::Io, msg)
}

// ---------------------------------------------------------------- server file

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub pid: i64,
    pub start: i64,
    pub port: u16,
    pub token: String,
}

impl ServerInfo {
    fn render(&self) -> String {
        format!("pid={}\nstart={}\nport={}\ntoken={}\n", self.pid, self.start, self.port, self.token)
    }

    pub fn parse(text: &str) -> Option<ServerInfo> {
        let mut lines = text.lines();
        let mut field = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix('=').map(str::to_string);
        let info = ServerInfo {
            pid: field("pid")?.parse().ok()?,
            start: field("start")?.parse().ok()?,
            port: field("port")?.parse().ok()?,
            token: field("token")?,
        };
        let token_ok = info.token.len() == TOKEN_LEN && info.token.bytes().all(|b| crate::mktemp::ALPHABET.contains(&b));
        (token_ok && lines.next().is_none()).then_some(info)
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#t={}", self.port, self.token)
    }

    /// The process of this run exists, runs this very executable, and owns the
    /// listening socket the file names: a forged file names none of these
    /// together, so it is never taken for a server.
    fn live(&self) -> bool {
        !detach::process_gone(self.pid, self.start) && runs_this_exe(self.pid) && owns_listener(self.pid, self.port)
    }
}

fn runs_this_exe(pid: i64) -> bool {
    let Ok(pid) = u32::try_from(pid) else { return false };
    let identity_of = |p: &str| {
        crate::path::normalize(p, Path::new(r"C:\"))
            .ok()
            .and_then(|wp| crate::identity::open(&wp).ok())
            .map(|r| r.identity)
    };
    let Some(image) = detach::image_path(pid) else { return false };
    let Some(me) = std::env::current_exe().ok().and_then(|p| p.to_str().map(str::to_string)) else { return false };
    matches!((identity_of(&image), identity_of(&me)), (Some(a), Some(b)) if a == b)
}

/// Whether `pid` has a socket listening on 127.0.0.1:`port`.
fn owns_listener(pid: i64, port: u16) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER};
    const AF_INET: u32 = 2;
    const INSUFFICIENT_BUFFER: u32 = 122;
    const LOOPBACK: u32 = 0x0100_007F;
    let Ok(pid) = u32::try_from(pid) else { return false };
    let mut size = 0u32;
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        let rc = unsafe {
            GetExtendedTcpTable(
                if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast() },
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        match rc {
            0 => {
                let word = |at: usize| buf.get(at..at + 4).map(|b| u32::from_ne_bytes(b.try_into().unwrap()));
                let rows = word(0).unwrap_or(0) as usize;
                return (0..rows).any(|i| {
                    let at = 4 + i * 24;
                    matches!(
                        (word(at + 4), word(at + 8), word(at + 20)),
                        (Some(addr), Some(local_port), Some(owner))
                            if addr == LOOPBACK && u16::from_be(local_port as u16) == port && owner == pid
                    )
                });
            }
            INSUFFICIENT_BUFFER => buf = vec![0u8; size as usize + 256],
            _ => return false,
        }
    }
    false
}

/// Whether the process runs elevated or above medium integrity; a token that
/// cannot be read counts as elevated.
pub fn process_is_elevated() -> bool {
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenElevation, TokenIntegrityLevel,
        TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    const MEDIUM_RID: u32 = 0x2000;
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(windows_sys::Win32::System::Threading::GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return true;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let got = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) != 0;
        let mut elevated = !got || elevation.TokenIsElevated != 0;
        let mut label = [0u64; 64];
        let got = GetTokenInformation(token, TokenIntegrityLevel, label.as_mut_ptr().cast(), (label.len() * 8) as u32, &mut len) != 0;
        if got {
            let sid = (*(label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())).Label.Sid;
            let count = *GetSidSubAuthorityCount(sid);
            elevated |= count == 0 || *GetSidSubAuthority(sid, u32::from(count) - 1) > MEDIUM_RID;
        } else {
            elevated = true;
        }
        windows_sys::Win32::Foundation::CloseHandle(token);
        elevated
    }
}

fn refuse_elevated(subject: &str, elevated: &dyn Fn() -> bool) -> Result<(), Failure> {
    if elevated() {
        return Err(Failure::refused(
            subject,
            &MoiraError::new(
                Code::Elevated,
                "the configuration page does not run from an elevated process: it would let a link in the data folders steer \
                 administrator file operations; run it from a normal terminal",
            ),
        ));
    }
    Ok(())
}

pub fn server_file(db_dir: &Path) -> std::path::PathBuf {
    db_dir.join(SERVER_FILE)
}

/// The raw text and its parse: a file that does not parse names no owner.
fn read_server_file(db_dir: &Path) -> Option<(String, Option<ServerInfo>)> {
    let text = std::fs::read_to_string(server_file(db_dir)).ok()?;
    let info = ServerInfo::parse(&text);
    Some((text, info))
}

/// Removes the file only while it still has the text that was read, so a
/// server that published in the meantime keeps its file.
fn remove_if_unchanged(db_dir: &Path, text: &str) {
    let path = server_file(db_dir);
    if std::fs::read_to_string(&path).is_ok_and(|now| now == text) {
        let _ = std::fs::remove_file(path);
    }
}

fn wide(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// A rename that fails when the target exists: publication is exclusive.
fn move_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    let ok = unsafe { MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0;
    if ok {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

enum Publication {
    Published,
    Occupied,
}

fn publish(db_dir: &Path, info: &ServerInfo) -> Result<Publication, MoiraError> {
    let target = server_file(db_dir);
    let tmp = db_dir.join(format!("{SERVER_FILE}.{}.tmp", std::process::id()));
    let fail = |what: &str, e: std::io::Error| io_err(format!("cannot {what} the server file {}: {e}", escape(&target.display().to_string())));
    std::fs::write(&tmp, info.render()).map_err(|e| fail("write", e))?;
    let outcome = (|| {
        for attempt in 0..2 {
            match move_exclusive(&tmp, &target) {
                Ok(()) => return Ok(Publication::Published),
                Err(_) if target.exists() => {
                    match read_server_file(db_dir) {
                        Some((_, Some(owner))) if owner.live() => return Ok(Publication::Occupied),
                        Some((text, _)) if attempt == 0 => remove_if_unchanged(db_dir, &text),
                        Some(_) => return Err(fail("replace a stale", std::io::Error::other("the file is still there"))),
                        None => {}
                    }
                }
                Err(e) => return Err(fail("publish", e)),
            }
        }
        Err(fail("publish", std::io::Error::other("the file keeps reappearing")))
    })();
    let _ = std::fs::remove_file(&tmp);
    outcome
}

/// Removes the server file on every exit path, while it names this server.
struct Published<'a> {
    db_dir: &'a Path,
    info: ServerInfo,
}

impl Drop for Published<'_> {
    fn drop(&mut self) {
        if let Some((text, Some(owner))) = read_server_file(self.db_dir) {
            if owner == self.info {
                remove_if_unchanged(self.db_dir, &text);
            }
        }
    }
}

// ---------------------------------------------------------------------- token

const TOKEN_LEN: usize = 52;

/// 32 random bytes in the base32 alphabet of the temporary folder names.
pub fn token_from(bytes: &[u8; 32]) -> String {
    let alphabet = crate::mktemp::ALPHABET;
    (0..TOKEN_LEN)
        .map(|i| {
            let bit = i * 5;
            let (byte, shift) = (bit / 8, bit % 8);
            let wide = (u16::from(bytes[byte]) << 8) | bytes.get(byte + 1).copied().map_or(0, u16::from);
            alphabet[((wide >> (11 - shift)) & 31) as usize] as char
        })
        .collect()
}

pub fn new_token() -> Result<String, MoiraError> {
    let mut b = [0u8; 32];
    crate::random::fill(&mut b)?;
    Ok(token_from(&b))
}

fn new_nonce() -> String {
    let mut b = [0u8; 16];
    // Failing to draw is not recoverable here: an unpredictable nonce is the point.
    crate::random::fill(&mut b).expect("the system random generator is available");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

// ----------------------------------------------------------------------- HTTP

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Post,
}

#[derive(Debug)]
struct Head {
    method: Method,
    path: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
struct Refusal {
    status: u16,
    message: &'static str,
}

fn refuse(status: u16, message: &'static str) -> Refusal {
    Refusal { status, message }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        414 => "URI Too Long",
        417 => "Expectation Failed",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

fn parse_head(head: &[u8]) -> Result<Head, Refusal> {
    let text = std::str::from_utf8(head).map_err(|_| refuse(400, "the request is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    if request_line.len() > MAX_REQUEST_LINE {
        return Err(refuse(414, "the request line is too long"));
    }
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(refuse(400, "malformed request line"));
    };
    let method = match method {
        "GET" => Method::Get,
        "POST" => Method::Post,
        m if !m.is_empty() && m.chars().all(is_token_char) => return Err(refuse(405, "only GET and POST are served")),
        _ => return Err(refuse(400, "malformed request line")),
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(refuse(400, "unsupported HTTP version"));
    }
    if !target.starts_with('/') || target.chars().any(|c| c.is_control() || c == '#') {
        return Err(refuse(400, "malformed request target"));
    }
    let path = target.split('?').next().unwrap_or_default().to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(refuse(431, "too many header lines"));
        }
        if line.starts_with([' ', '\t']) {
            return Err(refuse(400, "folded header lines are not accepted"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(refuse(400, "malformed header line"));
        };
        if name.is_empty() || !name.chars().all(is_token_char) {
            return Err(refuse(400, "malformed header name"));
        }
        let value = value.trim_matches([' ', '\t']);
        if value.chars().any(|c| (c.is_control() && c != '\t') || c == '\u{7f}') {
            return Err(refuse(400, "malformed header value"));
        }
        headers.push((name.to_ascii_lowercase(), value.to_string()));
    }
    for single in ["host", "origin", "content-length", "x-moira-token"] {
        if headers.iter().filter(|(n, _)| n == single).count() > 1 {
            return Err(refuse(400, "a header is repeated"));
        }
    }
    if headers.iter().any(|(n, _)| n == "transfer-encoding") {
        return Err(refuse(501, "Transfer-Encoding is not supported"));
    }
    if headers.iter().any(|(n, _)| n == "expect") {
        return Err(refuse(417, "Expect is not supported"));
    }
    Ok(Head { method, path, headers })
}

fn content_length(h: &Head) -> Result<usize, Refusal> {
    let Some(v) = h.header("content-length") else {
        return Err(refuse(411, "Content-Length is required"));
    };
    if v.is_empty() || v.len() > 9 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refuse(400, "malformed Content-Length"));
    }
    let n: usize = v.parse().map_err(|_| refuse(400, "malformed Content-Length"))?;
    if n > MAX_BODY {
        return Err(refuse(413, "the body is too large"));
    }
    Ok(n)
}

fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let pair = b.get(i + 1..i + 3)?;
                if !pair.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// `base`, `default_mode`, `default_trash`, then `path`, `mode`, `applies`,
/// `trash` for each row, then `rights_duration` and `rights_renew`,
/// in that order and no other key.
fn parse_form(body: &[u8]) -> Result<(String, Document), FormError> {
    let text = std::str::from_utf8(body).map_err(|_| "the form is not UTF-8")?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in text.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((url_decode(k).ok_or("malformed form")?, url_decode(v).ok_or("malformed form")?));
    }
    let tail = match pairs.as_slice() {
        [.., (a, _), (b, _)] if a == "rights_duration" && b == "rights_renew" => {
            let renew = pairs.pop().map(|(_, v)| v).unwrap_or_default();
            let duration = pairs.pop().map(|(_, v)| v).unwrap_or_default();
            (duration, renew)
        }
        _ => return Err("the form does not carry the rights fields".into()),
    };
    let head = ["base", "default_mode", "default_trash"];
    if pairs.len() < head.len() || pairs.iter().zip(head).any(|((k, _), h)| k != h) || (pairs.len() - head.len()) & 3 != 0 {
        return Err("the form does not have the expected fields in order".into());
    }
    let mode =|s: &str| Mode::parse(s).ok_or("unknown mode");
    let base = pairs[0].1.clone();
    let default = DocDefault {
        mode: mode(&pairs[1].1)?,
        trash: normalize_trash(&pairs[2].1)?,
    };
    let mut locations = Vec::new();
    for row in pairs[3..].chunks(4) {
        if row[0].0 != "path" || row[1].0 != "mode" || row[2].0 != "applies" || row[3].0 != "trash" {
            return Err("the form does not have the expected fields in order".into());
        }
        locations.push(DocLocation {
            path: row[0].1.clone(),
            mode: mode(&row[1].1)?,
            applies: match row[2].1.as_str() {
                "" => None,
                s => Some(config::Applies::parse(s).ok_or("unknown applies")?),
            },
            trash: if row[3].1.is_empty() { None } else { Some(normalize_trash(&row[3].1)?) },
        });
    }
    let (duration, renew) = tail;
    let renew_grant = match renew.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err("rights_renew is neither true nor false".into()),
    };
    let duration = normalize_trash(&duration).map_err(|_| {
        MoiraError::new(
            Code::Config,
            format!("rights duration {} is not a duration such as \"72h\" or \"3d\"", escape(&duration)),
        )
    })?;
    // The default policy is the absence of the table, so a page that saves it
    // unchanged does not add one.
    let rights = (duration != config::DEFAULT_RIGHT_DURATION || renew_grant).then_some(DocRights { duration, renew_grant });
    Ok((base, Document { locations, default, rights }))
}

#[derive(Debug)]
enum FormError {
    Malformed(&'static str),
    Invalid(MoiraError),
}

impl From<&'static str> for FormError {
    fn from(m: &'static str) -> FormError {
        FormError::Malformed(m)
    }
}

impl From<MoiraError> for FormError {
    fn from(e: MoiraError) -> FormError {
        FormError::Invalid(e)
    }
}

/// `none`, or `<n>h` / `<n>d` with `n` in decimal digits only: leading zeros
/// are dropped, a sign is refused (the loader would accept `+72h`). Whether
/// the value is in range is left to the loader.
fn normalize_trash(s: &str) -> Result<String, MoiraError> {
    if s.is_empty() || s == "none" {
        return Ok(s.to_string());
    }
    let (digits, unit) = s.split_at(s.char_indices().next_back().map_or(0, |(i, _)| i));
    if (unit == "h" || unit == "d") && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        let n = digits.trim_start_matches('0');
        return Ok(format!("{}{unit}", if n.is_empty() { "0" } else { n }));
    }
    Err(MoiraError::new(
        Code::Config,
        format!("trash = {} is neither \"none\" nor a duration such as \"72h\" or \"3d\"", escape(s)),
    ))
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: String,
    allow: Option<&'static str>,
    page: bool,
    stop_after: bool,
}

impl Reply {
    fn json(status: u16, body: String) -> Reply {
        Reply {
            status,
            content_type: "application/json; charset=utf-8",
            body,
            allow: None,
            page: false,
            stop_after: false,
        }
    }

    fn error(status: u16, message: &str) -> Reply {
        Reply::json(status, format!("{{{}\"status\":\"error\",\"error\":{}}}", hooks::json_banner(), json_str(message)))
    }

    fn status_error(status: u16, e: &MoiraError, label: &str) -> Reply {
        Reply::json(status, format!("{{{}\"status\":{},\"error\":{}}}", hooks::json_banner(), json_str(label), json_str(&e.to_string())))
    }
}

impl From<Refusal> for Reply {
    fn from(r: Refusal) -> Reply {
        let mut reply = Reply::error(r.status, r.message);
        if r.status == 405 {
            reply.allow = Some("GET, POST");
        }
        reply
    }
}

fn write_reply(stream: &mut TcpStream, reply: &Reply) -> std::io::Result<()> {
    let nonce = new_nonce();
    let body = if reply.page { reply.body.replace("{{NONCE}}", &nonce) } else { reply.body.clone() };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
         connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n",
        reply.status,
        status_text(reply.status),
        reply.content_type,
        body.len()
    );
    if let Some(allow) = reply.allow {
        head.push_str(&format!("Allow: {allow}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

// -------------------------------------------------------------------- payload

struct CheckInfo {
    ok: bool,
    changed: bool,
    content_changed: bool,
    text: String,
    error: Option<String>,
}

fn check_info(folders: &dyn FolderSource, dirs: &Dirs) -> CheckInfo {
    let report = cli::open_for_reading(dirs).and_then(|registry| config::check(folders, dirs, &registry));
    match report {
        Ok(report) => {
            let changed = report.any_changed();
            CheckInfo {
                ok: !changed,
                changed,
                content_changed: report.content_pending(),
                text: config::check_text(&report),
                error: report.locations_changed().then(|| report.refusal().to_string()),
            }
        }
        Err(e) => CheckInfo {
            ok: false,
            changed: false,
            content_changed: false,
            text: String::new(),
            error: Some(e.to_string()),
        },
    }
}

fn json_opt(s: &Option<String>) -> String {
    s.as_deref().map_or("null".to_string(), json_str)
}

fn check_json(c: &CheckInfo) -> String {
    format!(
        "{{\"ok\":{},\"changed\":{},\"content_changed\":{},\"text\":{},\"error\":{}}}",
        c.ok,
        c.changed,
        c.content_changed,
        json_str(&c.text),
        json_opt(&c.error)
    )
}

fn document_json(d: &Document) -> String {
    let rows: Vec<String> = d
        .locations
        .iter()
        .map(|l| {
            format!(
                "{{\"path\":{},\"mode\":{},\"applies\":{},\"trash\":{}}}",
                json_str(&l.path),
                json_str(l.mode.as_str()),
                json_str(l.applies.map_or("", config::Applies::as_str)),
                json_str(l.trash.as_deref().unwrap_or(""))
            )
        })
        .collect();
    let (duration, renew_grant) = d
        .rights
        .as_ref()
        .map_or((config::DEFAULT_RIGHT_DURATION, false), |r| (r.duration.as_str(), r.renew_grant));
    format!(
        "{{\"locations\":[{}],\"default\":{{\"mode\":{},\"trash\":{}}},\"rights\":{{\"duration\":{},\"renew_grant\":{renew_grant}}}}}",
        rows.join(","),
        json_str(d.default.mode.as_str()),
        json_str(&d.default.trash),
        json_str(duration)
    )
}

/// Scope > session > folder > files. A session is shown masked and always
/// as declared: the page serves the operator, who owns none of them. A
/// right no journal row accounts for sits under the group `unknown`.
fn journal_json(registry: &Registry, now: i64) -> Result<String, MoiraError> {
    type Folders<'a> = BTreeMap<(String, [u8; 24]), Vec<&'a JournalRow>>;
    let view = registry.journal_view(now)?;
    let current: HashMap<([u8; 24], &str), &Right> =
        view.rights.iter().map(|r| ((r.identity.to_bytes(), r.scope.as_str()), r)).collect();
    let mut tree: BTreeMap<&str, BTreeMap<(u8, &str), Folders>> = BTreeMap::new();
    for row in &view.rows {
        let group = match (&row.session, row.origin) {
            (Some(s), _) => (0, s.as_str()),
            (None, Origin::Grant) => (1, ""),
            (None, _) => (2, ""),
        };
        tree.entry(&row.scope)
            .or_default()
            .entry(group)
            .or_default()
            .entry((row.folder.clone(), row.identity.to_bytes()))
            .or_default()
            .push(row);
    }
    for r in &view.unjournaled {
        tree.entry(&r.scope)
            .or_default()
            .entry((3, ""))
            .or_default()
            .entry((r.path.clone(), r.identity.to_bytes()))
            .or_default();
    }

    let scopes: Vec<String> = tree
        .iter()
        .map(|(scope, groups)| {
            let sessions: Vec<String> = groups
                .iter()
                .map(|((rank, session), folders)| {
                    let (kind, shown) = match rank {
                        0 => ("declared", json_str(&mask_session_scope(&format!("session:{session}"), None))),
                        1 => ("operator", "null".to_string()),
                        2 => ("none", "null".to_string()),
                        _ => ("unknown", "null".to_string()),
                    };
                    let folders: Vec<String> = folders
                        .iter()
                        .map(|((path, identity), files)| {
                            let (state, expires) = match current.get(&(*identity, *scope)) {
                                Some(r) if r.expires_at > now => ("valid", r.expires_at.to_string()),
                                Some(r) => ("expired", r.expires_at.to_string()),
                                None => ("deleted", "null".to_string()),
                            };
                            let mut files = files.clone();
                            files.sort_by(|a, b| b.last_at.cmp(&a.last_at).then_with(|| a.file.cmp(&b.file)));
                            let files: Vec<String> = files
                                .iter()
                                .map(|f| {
                                    format!(
                                        "{{\"file\":{},\"origin\":{},\"first_at\":{},\"last_at\":{},\"count\":{}}}",
                                        json_str(&f.file),
                                        json_str(f.origin.as_str()),
                                        f.first_at,
                                        f.last_at,
                                        f.count
                                    )
                                })
                                .collect();
                            format!(
                                "{{\"path\":{},\"state\":{},\"expires_at\":{expires},\"files\":[{}]}}",
                                json_str(path),
                                json_str(state),
                                files.join(",")
                            )
                        })
                        .collect();
                    format!("{{\"kind\":{},\"session\":{shown},\"folders\":[{}]}}", json_str(kind), folders.join(","))
                })
                .collect();
            format!("{{\"scope\":{},\"sessions\":[{}]}}", json_str(&mask_session_scope(scope, None)), sessions.join(","))
        })
        .collect();
    Ok(format!(
        "{{{}\"status\":\"ok\",\"now\":{now},\"truncated\":{},\"limit\":{},\"scopes\":[{}]}}",
        hooks::json_banner(),
        view.truncated,
        JOURNAL_VIEW_ROWS,
        scopes.join(",")
    ))
}

/// The refusals of `moira rm`, newest first. Sessions are masked as in the
/// rights journal; the grouping by day and the counts are the page's.
fn refusals_json(registry: &Registry, now: i64) -> Result<String, MoiraError> {
    let view = registry.refusals_view(now)?;
    let rows: Vec<String> = view
        .rows
        .iter()
        .map(|r| {
            let session = r.session.as_deref().map_or("null".to_string(), |s| {
                json_str(&mask_session_scope(&format!("session:{s}"), None))
            });
            format!(
                "{{\"at\":{},\"session\":{session},\"scope\":{},\"operand\":{},\"path\":{},\"code\":{}}}",
                r.at,
                json_str(&mask_session_scope(&r.scope, None)),
                json_str(&r.operand),
                json_str(&r.path),
                json_str(&r.code)
            )
        })
        .collect();
    Ok(format!(
        "{{{}\"status\":\"ok\",\"now\":{now},\"truncated\":{},\"limit\":{},\"refusals\":[{}]}}",
        hooks::json_banner(),
        view.truncated,
        REFUSAL_ROWS,
        rows.join(",")
    ))
}

struct View {
    source: &'static str,
    fingerprint: String,
    canonical: bool,
    document: Option<Document>,
    error: Option<String>,
    raw: String,
}

fn invalid_view(fingerprint: String, e: &MoiraError, raw: String) -> View {
    View {
        source: "invalid",
        fingerprint,
        canonical: false,
        document: None,
        error: Some(e.to_string()),
        raw,
    }
}

fn read_view(dirs: &Dirs) -> View {
    let file = dirs.config_file();
    for p in [dirs.config_dir.as_path(), file.as_path()] {
        if config::is_reparse(p).unwrap_or(false) {
            let link = MoiraError::new(
                Code::Reparse,
                format!("{} is a link; the configuration behind it is not shown", escape(&p.display().to_string())),
            );
            return invalid_view(String::new(), &link, String::new());
        }
    }
    match std::fs::read(&file) {
        Ok(bytes) => {
            let fingerprint = config::content_fingerprint(&bytes);
            match String::from_utf8(bytes) {
                Ok(text) => match config::parse_document(&text) {
                    Ok(doc) => View {
                        source: "file",
                        fingerprint,
                        canonical: config::emit(&doc) == text,
                        document: Some(doc),
                        error: None,
                        raw: String::new(),
                    },
                    Err(e) => invalid_view(fingerprint, &e, text),
                },
                Err(e) => {
                    let not_utf8 = MoiraError::new(Code::Config, "the configuration file is not valid UTF-8");
                    invalid_view(fingerprint, &not_utf8, String::from_utf8_lossy(e.as_bytes()).into_owned())
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let gone = cli::open_for_reading(dirs).and_then(|registry| config::disappearance(dirs, &registry));
            match gone {
                Ok(None) => View {
                    source: "built-in",
                    fingerprint: String::new(),
                    canonical: true,
                    document: Some(config::builtin_document()),
                    error: None,
                    raw: String::new(),
                },
                Ok(Some(err)) | Err(err) => invalid_view(String::new(), &err, String::new()),
            }
        }
        Err(e) => {
            let unreadable = MoiraError::new(
                Code::Config,
                format!("cannot read the configuration file {}: {e}", escape(&file.display().to_string())),
            );
            invalid_view(String::new(), &unreadable, String::new())
        }
    }
}

fn view_json(v: &View, file: &Path, check: &CheckInfo, conflict: Option<Conflict>) -> String {
    let raw = if v.document.is_none() { format!(",\"raw\":{}", json_str(&v.raw)) } else { String::new() };
    format!(
        "{{{}\"file\":{},\"source\":{},\"fingerprint\":{},\"canonical\":{},\"document\":{},\"error\":{}{raw},\"conflict\":{},\"check\":{}}}",
        hooks::json_banner(),
        json_str(&file.display().to_string()),
        json_str(v.source),
        json_str(&v.fingerprint),
        v.canonical,
        v.document.as_ref().map_or("null".to_string(), document_json),
        json_opt(&v.error),
        conflict_json(conflict),
        check_json(check)
    )
}

// --------------------------------------------------------------------- server

/// How the page accepts the configuration: the window that shows the code,
/// how long a code lives, and whether the server was started from a tool
/// call, in which case it never starts an acceptance.
pub struct AcceptOptions<'a> {
    tool_call: bool,
    window: &'a dyn CodeWindow,
    verifier: &'a (dyn Verifier + Sync),
    timeout: Duration,
    min_gap: Duration,
}

/// A code is one of 2048: failed attempts are capped for the life of the
/// server, and starts are spaced out.
const MAX_FAILED_CODES: u32 = 3;
const MIN_START_GAP: Duration = Duration::from_secs(5);

impl AcceptOptions<'static> {
    pub fn new(tool_call: bool) -> AcceptOptions<'static> {
        AcceptOptions {
            tool_call,
            window: &NativeWindow,
            verifier: &WindowsHello,
            timeout: confirm::TIMEOUT,
            min_gap: MIN_START_GAP,
        }
    }
}

impl AcceptOptions<'_> {
    pub fn with_window<'b>(self, window: &'b dyn CodeWindow) -> AcceptOptions<'b>
    where
        Self: 'b,
    {
        AcceptOptions {
            tool_call: self.tool_call,
            window,
            verifier: self.verifier,
            timeout: self.timeout,
            min_gap: self.min_gap,
        }
    }

    pub fn with_verifier<'b>(self, verifier: &'b (dyn Verifier + Sync)) -> AcceptOptions<'b>
    where
        Self: 'b,
    {
        AcceptOptions {
            tool_call: self.tool_call,
            window: self.window,
            verifier,
            timeout: self.timeout,
            min_gap: self.min_gap,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_min_gap(mut self, gap: Duration) -> Self {
        self.min_gap = gap;
        self
    }
}


pub struct ServeOptions<'a> {
    pub listener: TcpListener,
    pub token: String,
    pub idle: Duration,
    pub dirs: Dirs,
    pub folders: &'a (dyn FolderSource + Sync),
    pub accept: AcceptOptions<'a>,
}

/// The one acceptance waiting for its code. The code lives here and in the
/// window, never in an answer.
struct Challenge {
    id: String,
    code: String,
    preview: config::Preview,
    expires: Instant,
    /// Closes the window when the challenge is dropped, however it ends.
    window: OpenWindow,
}

struct Shared<'a> {
    token: String,
    port: u16,
    dirs: Dirs,
    folders: &'a (dyn FolderSource + Sync),
    accept: AcceptOptions<'a>,
    pending: Mutex<Option<Challenge>>,
    save_lock: Mutex<()>,
    stop: AtomicBool,
    born: Instant,
    last_activity_ms: AtomicU64,
    active: AtomicUsize,
}

impl Shared<'_> {
    fn touch(&self) {
        self.last_activity_ms.store(self.born.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        self.born
            .elapsed()
            .saturating_sub(Duration::from_millis(self.last_activity_ms.load(Ordering::Relaxed)))
    }
}

struct ActiveGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves until `/api/stop`, the idle limit, or another live server owning the
/// server file. The file is removed on every exit path while it names this one.
pub fn serve(opts: ServeOptions) -> Result<(), MoiraError> {
    let port = opts.listener.local_addr().map_err(|e| io_err(format!("cannot read the listening address: {e}")))?.port();
    let info = ServerInfo {
        pid: i64::from(std::process::id()),
        start: detach::own_start()?,
        port,
        token: opts.token.clone(),
    };
    if let Publication::Occupied = publish(&opts.dirs.db_dir, &info)? {
        return Ok(());
    }
    let _published = Published {
        db_dir: &opts.dirs.db_dir,
        info,
    };
    opts.listener.set_nonblocking(true).map_err(|e| io_err(format!("cannot poll the listening socket: {e}")))?;
    let shared = Shared {
        token: opts.token.clone(),
        port,
        dirs: opts.dirs.clone(),
        folders: opts.folders,
        accept: opts.accept,
        pending: Mutex::new(None),
        save_lock: Mutex::new(()),
        stop: AtomicBool::new(false),
        born: Instant::now(),
        last_activity_ms: AtomicU64::new(0),
        active: AtomicUsize::new(0),
    };
    std::thread::scope(|scope| {
        while !shared.stop.load(Ordering::SeqCst) && shared.idle_for() < opts.idle {
            match opts.listener.accept() {
                Ok((stream, _)) => {
                    if shared.active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                        continue;
                    }
                    shared.active.fetch_add(1, Ordering::SeqCst);
                    let shared = &shared;
                    scope.spawn(move || {
                        let _count = ActiveGuard(&shared.active);
                        let _ = stream.set_nonblocking(false);
                        handle(stream, shared);
                    });
                }
                Err(_) => std::thread::sleep(POLL),
            }
        }
        shared.stop.store(true, Ordering::SeqCst);
    });
    Ok(())
}

enum Gone {
    Close,
    Timeout { received: bool },
}

struct Conn<'a> {
    stream: &'a mut TcpStream,
    buf: Vec<u8>,
    started: Instant,
    last: Instant,
    stop: &'a AtomicBool,
}

impl Conn<'_> {
    fn fill(&mut self) -> Result<usize, Gone> {
        loop {
            if self.stop.load(Ordering::SeqCst) {
                return Err(Gone::Close);
            }
            if self.started.elapsed() > REQUEST_DEADLINE || self.last.elapsed() > READ_TIMEOUT {
                return Err(Gone::Timeout {
                    received: !self.buf.is_empty(),
                });
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Ok(0),
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    self.last = Instant::now();
                    return Ok(n);
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => return Err(Gone::Close),
            }
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn handle(mut stream: TcpStream, sh: &Shared) {
    let _ = stream.set_read_timeout(Some(POLL));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
    let reply = {
        let mut conn = Conn {
            stream: &mut stream,
            buf: Vec::new(),
            started: Instant::now(),
            last: Instant::now(),
            stop: &sh.stop,
        };
        match read_and_route(&mut conn, sh) {
            Ok(reply) => reply,
            Err(Gone::Close) | Err(Gone::Timeout { received: false }) => return,
            Err(Gone::Timeout { received: true }) => refuse(408, "the request took too long").into(),
        }
    };
    let _ = write_reply(&mut stream, &reply);
    if reply.stop_after {
        sh.stop.store(true, Ordering::SeqCst);
        return;
    }
    // A client that is still sending must be able to read the answer: the
    // unread part is drained, within bounds, before the socket is closed.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let end = Instant::now() + Duration::from_secs(1);
    let mut left = MAX_BODY * 4;
    let mut sink = [0u8; 4096];
    while left > 0 && Instant::now() < end && !sh.stop.load(Ordering::SeqCst) {
        match stream.read(&mut sink) {
            Ok(0) => break,
            Ok(n) => left = left.saturating_sub(n),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
}

fn read_and_route(conn: &mut Conn, sh: &Shared) -> Result<Reply, Gone> {
    let head_end = loop {
        if let Some(i) = find(&conn.buf, b"\r\n\r\n") {
            break i;
        }
        if conn.buf.len() > MAX_HEAD + 4 {
            return Ok(refuse(431, "the request head is too large").into());
        }
        if find(&conn.buf, b"\r\n").is_none_or(|i| i > MAX_REQUEST_LINE) && conn.buf.len() > MAX_REQUEST_LINE + 2 {
            return Ok(refuse(414, "the request line is too long").into());
        }
        if conn.fill()? == 0 {
            return if conn.buf.is_empty() { Err(Gone::Close) } else { Ok(refuse(400, "the request ended early").into()) };
        }
    };
    if head_end > MAX_HEAD {
        return Ok(refuse(431, "the request head is too large").into());
    }
    let head = match parse_head(&conn.buf[..head_end]) {
        Ok(h) => h,
        Err(r) => return Ok(r.into()),
    };
    let body_start = head_end + 4;

    let host = format!("127.0.0.1:{}", sh.port);
    if head.header("host") != Some(host.as_str()) {
        return Ok(refuse(403, "the Host header is not the loopback address of this page").into());
    }
    let origin = format!("http://{host}");
    match head.header("origin") {
        Some(o) if o != origin => return Ok(refuse(403, "the Origin is not this page").into()),
        None if head.method == Method::Post => return Ok(refuse(403, "a POST needs the Origin of this page").into()),
        _ => {}
    }
    let api = head.path.starts_with("/api/");
    if api && !head.header("x-moira-token").is_some_and(|t| same_secret(t, &sh.token)) {
        return Ok(refuse(403, "the token is missing or wrong").into());
    }

    let route = (head.path.as_str(), head.method);
    match route {
        ("/", Method::Get) => {
            if head.header("content-length").is_some_and(|v| v != "0") {
                return Ok(refuse(400, "a GET carries no body").into());
            }
            Ok(Reply {
                status: 200,
                content_type: "text/html; charset=utf-8",
                body: PAGE.to_string(),
                allow: None,
                page: true,
                stop_after: false,
            })
        }
        ("/api/document", Method::Get) => {
            sh.touch();
            let view = read_view(&sh.dirs);
            let check = check_info(sh.folders, &sh.dirs);
            let conflict = match (view.source, &view.document) {
                ("file", Some(doc)) => config::conflict_of(&config::emit(doc), sh.folders),
                _ => None,
            };
            Ok(Reply::json(200, view_json(&view, &sh.dirs.config_file(), &check, conflict)))
        }
        ("/api/journal", Method::Get) => {
            sh.touch();
            let journal = cli::open_for_reading(&sh.dirs).and_then(|r| journal_json(&r, hooks::now()));
            Ok(match journal {
                Ok(body) => Reply::json(200, body),
                Err(e) => Reply::status_error(503, &e, "unavailable"),
            })
        }
        ("/api/refusals", Method::Get) => {
            sh.touch();
            let refusals = cli::open_for_reading(&sh.dirs).and_then(|r| refusals_json(&r, hooks::now()));
            Ok(match refusals {
                Ok(body) => Reply::json(200, body),
                Err(e) => Reply::status_error(503, &e, "unavailable"),
            })
        }
        ("/api/save", Method::Post)
        | ("/api/validate", Method::Post)
        | ("/api/stop", Method::Post)
        | ("/api/accept/start", Method::Post)
        | ("/api/accept/confirm", Method::Post) => {
            sh.touch();
            let len = match content_length(&head) {
                Ok(n) => n,
                Err(r) => return Ok(r.into()),
            };
            while conn.buf.len() < body_start + len {
                if conn.fill()? == 0 {
                    return Ok(refuse(400, "the body ended early").into());
                }
            }
            let body = conn.buf[body_start..body_start + len].to_vec();
            if head.path == "/api/stop" {
                let mut reply = Reply::json(200, format!("{{{}\"status\":\"stopping\"}}", hooks::json_banner()));
                reply.stop_after = true;
                return Ok(reply);
            }
            if !head.header("content-type").is_some_and(|t| t.starts_with("application/x-www-form-urlencoded")) {
                return Ok(refuse(400, "the content type is not application/x-www-form-urlencoded").into());
            }
            Ok(match head.path.as_str() {
                "/api/validate" => validate(sh, &body),
                "/api/accept/start" => accept_start(sh),
                "/api/accept/confirm" => accept_confirm(sh, &body),
                _ => save(sh, &body),
            })
        }
        ("/", _)
        | ("/api/document", _)
        | ("/api/journal", _)
        | ("/api/refusals", _)
        | ("/api/save", _)
        | ("/api/validate", _)
        | ("/api/stop", _)
        | ("/api/accept/start", _)
        | ("/api/accept/confirm", _) => Ok(refuse(405, "method not allowed here").into()),
        _ => Ok(refuse(404, "no such page").into()),
    }
}

fn conflict_json(c: Option<Conflict>) -> String {
    c.map_or("null".to_string(), |c| format!("{{\"first\":{},\"second\":{}}}", c.first, c.second))
}

/// A 422 that names the two rows when the refusal is the same-object rule.
fn invalid_reply(e: &MoiraError, doc: &Document, folders: &dyn FolderSource) -> Reply {
    let conflict = conflict_json(config::conflict_of(&config::emit(doc), folders));
    Reply::json(
        422,
        format!("{{{}\"status\":\"invalid\",\"error\":{},\"conflict\":{conflict}}}", hooks::json_banner(), json_str(&e.to_string())),
    )
}

/// Whether the document would load, with nothing read from `moira.db` and
/// nothing written.
fn validate(sh: &Shared, body: &[u8]) -> Reply {
    let (_, doc) = match parse_form(body) {
        Ok(parsed) => parsed,
        Err(FormError::Malformed(message)) => return Reply::error(400, message),
        Err(FormError::Invalid(e)) => return Reply::status_error(422, &e, "invalid"),
    };
    match config::validate(&config::emit(&doc), sh.folders) {
        Ok(()) => Reply::json(200, format!("{{{}\"status\":\"ok\",\"conflict\":null}}", hooks::json_banner())),
        Err(e) => invalid_reply(&e, &doc, sh.folders),
    }
}

fn save(sh: &Shared, body: &[u8]) -> Reply {
    let (base, doc) = match parse_form(body) {
        Ok(parsed) => parsed,
        Err(FormError::Malformed(message)) => return Reply::error(400, message),
        Err(FormError::Invalid(e)) => return Reply::status_error(422, &e, "invalid"),
    };
    let _serial = sh.save_lock.lock().unwrap_or_else(|e| e.into_inner());
    let registry = match cli::open_for_reading(&sh.dirs) {
        Ok(r) => r,
        Err(e) => return Reply::status_error(503, &e, "unavailable"),
    };
    match config::save_document(sh.folders, &sh.dirs, &registry, &doc, &base) {
        Ok((saved, fingerprint)) => {
            let check = check_info(sh.folders, &sh.dirs);
            Reply::json(
                200,
                format!(
                    "{{{}\"status\":{},\"fingerprint\":{},\"check\":{}}}",
                    hooks::json_banner(),
                    json_str(if saved == config::Saved::Written { "saved" } else { "unchanged" }),
                    json_str(&fingerprint),
                    check_json(&check)
                ),
            )
        }
        Err(config::SaveRefusal::Invalid(e)) => invalid_reply(&e, &doc, sh.folders),
        Err(config::SaveRefusal::Conflict(e)) => Reply::status_error(409, &e, "conflict"),
        Err(config::SaveRefusal::Unavailable(e)) => Reply::status_error(503, &e, "unavailable"),
    }
}

fn accept_refused(message: &str) -> Reply {
    Reply::json(409, format!("{{{}\"status\":\"refused\",\"error\":{}}}", hooks::json_banner(), json_str(message)))
}

fn pending_slot<'a, 'b>(sh: &'b Shared<'a>) -> std::sync::MutexGuard<'b, Option<Challenge>> {
    sh.pending.lock().unwrap_or_else(|e| e.into_inner())
}

/// Computes the acceptance, shows its code in the window and keeps it as the
/// one pending challenge; the answer carries an opaque id and the lifetime,
/// never the code.
fn accept_start(sh: &Shared) -> Reply {
    if sh.accept.tool_call {
        return accept_refused(
            "this page server was started from a Claude Code tool call, so it cannot accept the configuration; \
             launch `moira config ui` from a terminal started by the operator and accept from that page",
        );
    }
    let _serial = sh.save_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut registry = match Registry::open(&sh.dirs.db_dir) {
        Ok(r) => r,
        Err(e) => return Reply::status_error(503, &e, "unavailable"),
    };
    // Both limits live in the database: restarting the page server resets neither.
    let (failures, last_start) = match registry.accept_failures().and_then(|n| Ok((n, registry.accept_last_start()?))) {
        Ok(read) => read,
        Err(e) => return Reply::status_error(503, &e, "unavailable"),
    };
    if failures >= MAX_FAILED_CODES {
        return accept_refused(
            "too many wrong or expired codes: the page no longer starts an acceptance; \
             run `moira config accept` at a console to accept, which also lifts this limit",
        );
    }
    let now_ms = unix_millis();
    if let Some(last) = last_start {
        let waited = u128::try_from(now_ms.saturating_sub(last.min(now_ms))).unwrap_or(0);
        if let Some(wait) = sh.accept.min_gap.as_millis().checked_sub(waited).filter(|w| *w > 0) {
            return accept_refused(&format!(
                "an acceptance was started a moment ago; wait {} seconds before starting another",
                wait / 1000 + 1
            ));
        }
    }
    if let Err(e) = registry.record_accept_start(now_ms) {
        return Reply::status_error(503, &e, "unavailable");
    }
    pending_slot(sh).take();
    let preview = match config::preview(sh.folders, &sh.dirs, &registry) {
        Ok(p) => p,
        Err(e) => return accept_refused(&e.to_string()),
    };
    if preview.nothing_changed {
        return Reply::json(200, format!("{{{}\"status\":\"nothing\"}}", hooks::json_banner()));
    }
    let code = match RandomCodes.next_code() {
        Ok(c) => c,
        Err(e) => return Reply::status_error(503, &e, "unavailable"),
    };
    let action = Action {
        command: "config accept".into(),
        target: None,
        scope: None,
        effect: preview.effect.clone(),
    };
    let window = match sh.accept.window.show(&confirm::window_text(&action, &code, sh.accept.timeout), &code, sh.accept.timeout) {
        Ok(w) => w,
        Err(e) => return Reply::status_error(503, &e, "unavailable"),
    };
    let id = new_nonce();
    *pending_slot(sh) = Some(Challenge {
        id: id.clone(),
        code,
        preview,
        expires: Instant::now() + sh.accept.timeout,
        window,
    });
    Reply::json(
        200,
        format!(
            "{{{}\"status\":\"started\",\"challenge\":{},\"expires_in\":{}}}",
            hooks::json_banner(),
            json_str(&id),
            sh.accept.timeout.as_secs()
        ),
    )
}

fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A failure that cannot be recorded is not forgiven: the next start finds the
/// database unwritable and refuses.
fn count_failed_code(sh: &Shared) {
    let _ = Registry::open(&sh.dirs.db_dir).and_then(|mut registry| registry.record_accept_failure());
}

fn parse_confirm(body: &[u8]) -> Option<(String, String)> {
    let mut parts = std::str::from_utf8(body).ok()?.split('&');
    let (k1, v1) = parts.next()?.split_once('=')?;
    let (k2, v2) = parts.next()?.split_once('=')?;
    if parts.next().is_some() || url_decode(k1)? != "challenge" || url_decode(k2)? != "code" {
        return None;
    }
    Some((url_decode(v1)?, url_decode(v2)?))
}

/// One attempt per code: a challenge that is named is spent whatever the
/// outcome. What is recorded is what `moira config accept` records, from the
/// acceptance that was shown.
fn accept_confirm(sh: &Shared, body: &[u8]) -> Reply {
    let Some((id, typed)) = parse_confirm(body) else {
        return Reply::error(400, "the form does not carry a challenge and a code");
    };
    let _serial = sh.save_lock.lock().unwrap_or_else(|e| e.into_inner());
    let Some(challenge) = pending_slot(sh).take_if(|c| same_secret(&c.id, &id)) else {
        return accept_refused("no acceptance is waiting for a code; start again");
    };
    if Instant::now() >= challenge.expires {
        count_failed_code(sh);
        return accept_refused(&format!("the code expired after {} seconds; start again", sh.accept.timeout.as_secs()));
    }
    let typed = confirm::typed(&typed);
    if typed.is_empty() || !same_secret(typed, &challenge.code) {
        count_failed_code(sh);
        return accept_refused("the typed text is not the code shown in the moira window; start again");
    }
    // A Hello refusal spends the challenge but is not a wrong guess: it does not count toward the lock.
    let hello = Action { command: "config accept".into(), target: None, scope: None, effect: String::new() };
    if let Err(e) = sh.accept.verifier.verify(&hello::message(&hello), challenge.window.hwnd()) {
        return accept_refused(&e.to_string());
    }
    let accepted = Registry::open(&sh.dirs.db_dir)
        .and_then(|mut registry| config::accept_shown(sh.folders, &sh.dirs, &mut registry, hooks::now(), &challenge.preview));
    match accepted {
        Ok(_) => Reply::json(
            200,
            format!(
                "{{{}\"status\":\"accepted\",\"check\":{}}}",
                hooks::json_banner(),
                check_json(&check_info(sh.folders, &sh.dirs))
            ),
        ),
        Err(e) => accept_refused(&e.to_string()),
    }
}

// ------------------------------------------------------------------- commands

/// Process entry of `config ui --serve`.
pub fn serve_process(ctx: &Context) -> Result<String, Failure> {
    serve_process_with(ctx, &process_is_elevated)
}

pub fn serve_process_with(ctx: &Context, elevated: &dyn Fn() -> bool) -> Result<String, Failure> {
    refuse_elevated("config ui", elevated)?;
    let refuse = |e: MoiraError| Failure::refused("config ui", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .map_err(|e| refuse(io_err(format!("cannot listen on the loopback interface: {e}"))))?;
    let token = new_token().map_err(refuse)?;
    // Read now, before the server publishes its file: the launcher that
    // started this process waits for that file, so it is still in the chain.
    let tool_call = caller::is_tool_call_in(&ctx.env, ctx.ancestors, ctx.hosts);
    let timeout = hooks::confirm_timeout().unwrap_or(confirm::TIMEOUT);
    let accept = AcceptOptions::new(tool_call).with_timeout(timeout);
    #[cfg(feature = "test-hooks")]
    let sink = hooks::home().map(|home| confirm::fake::FileWindow::new(&home.join("accept-code.txt")));
    #[cfg(feature = "test-hooks")]
    let hello = hello::fake::Fake(hooks::fake_hello().unwrap_or_else(|| "verified".into()));
    #[cfg(feature = "test-hooks")]
    let accept = match &sink {
        Some(sink) => accept.with_window(sink).with_verifier(&hello),
        None => accept,
    };
    serve(ServeOptions {
        listener,
        token,
        idle: IDLE,
        dirs,
        folders: &SystemFolders,
        accept,
    })
    .map_err(refuse)?;
    Ok(String::new())
}

/// What the server file says, read without removing a stale one.
#[derive(Debug, PartialEq, Eq)]
pub enum PageServer {
    NotRunning,
    Running { port: u16, this_exe: bool },
}

pub fn page_server(db_dir: &Path) -> PageServer {
    match read_server_file(db_dir) {
        Some((_, Some(info))) if !detach::process_gone(info.pid, info.start) && owns_listener(info.pid, info.port) => {
            PageServer::Running {
                port: info.port,
                this_exe: runs_this_exe(info.pid),
            }
        }
        _ => PageServer::NotRunning,
    }
}

fn live_server(db_dir: &Path) -> Option<ServerInfo> {
    match read_server_file(db_dir)? {
        (_, Some(info)) if info.live() => Some(info),
        (text, _) => {
            remove_if_unchanged(db_dir, &text);
            None
        }
    }
}

/// Standard handles are marked non-inheritable so that a caller that captured
/// them sees the end of the stream when the launcher exits, not when the
/// server does.
fn spawn_server() -> Result<std::process::Child, MoiraError> {
    for h in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        unsafe {
            let handle = GetStdHandle(h);
            if !handle.is_null() {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
    let exe = std::env::current_exe().map_err(|e| io_err(format!("cannot locate the executable: {e}")))?;
    std::process::Command::new(exe)
        .args(["config", "ui", "--serve"])
        .current_dir(std::env::temp_dir())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| io_err(format!("cannot start the configuration server: {e}")))
}

/// `moira config ui`: the normal startup, except that a configuration that
/// does not load is what the page is for; then the URL of the running server,
/// started here when there is none.
pub fn launch(ctx: &Context) -> Result<String, Failure> {
    launch_with(ctx, &process_is_elevated)
}

pub fn launch_with(ctx: &Context, elevated: &dyn Fn() -> bool) -> Result<String, Failure> {
    refuse_elevated("config ui", elevated)?;
    let refuse = |e: MoiraError| Failure::refused("config ui", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    match startup::start(ctx.folders, &dirs, ctx.now) {
        Ok(started) => started.registry.check_clock(ctx.now).map_err(refuse)?,
        Err(e) if e.code() == Code::Config && dirs.db_file().is_file() => {}
        Err(e) => return Err(refuse(e)),
    }
    if let Some(info) = live_server(&dirs.db_dir) {
        return Ok(format!("{}\n", info.url()));
    }
    let mut child = spawn_server().map_err(|e| Failure::internal("config ui", &e))?;
    let deadline = Instant::now() + LAUNCH_WAIT;
    loop {
        if let Some(info) = live_server(&dirs.db_dir) {
            return Ok(format!("{}\n", info.url()));
        }
        let exited = matches!(child.try_wait(), Ok(Some(_)));
        if exited || Instant::now() >= deadline {
            if exited {
                // A server that lost the race to publish exits at once; the winner's file may be a moment away.
                std::thread::sleep(Duration::from_millis(200));
                if let Some(info) = live_server(&dirs.db_dir) {
                    return Ok(format!("{}\n", info.url()));
                }
            } else {
                let _ = child.kill();
            }
            return Err(Failure::internal(
                "config ui",
                &io_err("the configuration server did not publish its address within 10 seconds"),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn post_stop(info: &ServerInfo) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, info.port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else { return };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let request = format!(
        "POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:{p}\r\nX-Moira-Token: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        info.token,
        p = info.port
    );
    if s.write_all(request.as_bytes()).is_ok() {
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
    }
}

/// `moira config ui --stop`.
pub fn stop(ctx: &Context) -> Result<String, Failure> {
    stop_with(ctx, &process_is_elevated)
}

pub fn stop_with(ctx: &Context, elevated: &dyn Fn() -> bool) -> Result<String, Failure> {
    refuse_elevated("config ui --stop", elevated)?;
    let refuse = |e: MoiraError| Failure::refused("config ui --stop", &e);
    let dirs = ctx.dirs().map_err(refuse)?;
    let Some(info) = live_server(&dirs.db_dir) else {
        return Ok("no configuration page is running\n".to_string());
    };
    post_stop(&info);
    let deadline = Instant::now() + STOP_WAIT;
    while !detach::process_gone(info.pid, info.start) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    if !detach::process_gone(info.pid, info.start) && !detach::terminate(info.pid, info.start, 5000) {
        return Err(Failure::internal(
            "config ui --stop",
            &io_err(format!("the configuration server (process {}) could not be ended", info.pid)),
        ));
    }
    if let Some((text, Some(owner))) = read_server_file(&dirs.db_dir) {
        if owner == info {
            remove_if_unchanged(&dirs.db_dir, &text);
        }
    }
    Ok(format!("stopped the configuration page on port {}\n", info.port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(text: &str) -> Result<Head, Refusal> {
        parse_head(text.as_bytes())
    }

    fn status(text: &str) -> u16 {
        head(text).err().map_or(0, |r| r.status)
    }

    #[test]
    fn a_token_is_52_characters_of_the_base32_alphabet_and_depends_on_every_byte() {
        let t = token_from(&[0xff; 32]);
        assert_eq!(t.len(), 52);
        assert!(t.bytes().all(|b| crate::mktemp::ALPHABET.contains(&b)));
        assert_eq!(token_from(&[0; 32]), "a".repeat(52));
        for i in 0..32 {
            let mut b = [0u8; 32];
            b[i] = 1;
            assert_ne!(token_from(&b), token_from(&[0; 32]), "byte {i}");
        }
        let t = new_token().unwrap();
        assert_ne!(t, new_token().unwrap());
    }

    #[test]
    fn secrets_compare_by_content_and_length() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "abcd"));
        assert!(!same_secret("", "a"));
    }

    #[test]
    fn the_server_file_round_trips_and_refuses_anything_else() {
        let info = ServerInfo {
            pid: 12,
            start: 345,
            port: 6789,
            token: new_token().unwrap(),
        };
        assert_eq!(ServerInfo::parse(&info.render()), Some(info.clone()));
        assert_eq!(info.url(), format!("http://127.0.0.1:6789/#t={}", info.token));
        for bad in ["", "pid=1\n", &format!("{}x=1\n", info.render()), &info.render().replace("pid=12", "pid=x"), &info.render().replace("token=", "token=ZZ")] {
            assert_eq!(ServerInfo::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_well_formed_request_head_is_parsed_with_lower_case_names() {
        let h = head("GET /api/document?x=1 HTTP/1.1\r\nHost: a\r\nX-Moira-Token:  t ").unwrap();
        assert_eq!((h.method, h.path.as_str()), (Method::Get, "/api/document"));
        assert_eq!(h.header("x-moira-token"), Some("t"));
    }

    #[test]
    fn methods_versions_targets_and_headers_that_are_not_served_are_refused() {
        assert_eq!(status("OPTIONS / HTTP/1.1\r\nHost: a"), 405);
        assert_eq!(status("PUT / HTTP/1.1\r\nHost: a"), 405);
        assert_eq!(status("get / HTTP/1.1\r\nHost: a"), 405);
        assert_eq!(status("GE T / HTTP/1.1"), 400);
        assert_eq!(status("GET / HTTP/2"), 400);
        assert_eq!(status("GET http://x/ HTTP/1.1"), 400);
        assert_eq!(status("GET /#a HTTP/1.1"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nHost a"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\n folded: x"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nbad name: x"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nX: a\u{1}b"), 400);
        assert_eq!(status("POST / HTTP/1.1\r\nTransfer-Encoding: chunked"), 501);
        assert_eq!(status("POST / HTTP/1.1\r\nExpect: 100-continue"), 417);
        assert_eq!(head(&format!("GET /{} HTTP/1.1", "a".repeat(MAX_REQUEST_LINE))).err().unwrap().status, 414);
        let many: String = (0..=MAX_HEADERS).map(|i| format!("\r\nX-{i}: v")).collect();
        assert_eq!(status(&format!("GET / HTTP/1.1{many}")), 431);
        assert!(parse_head(b"GET / HTTP/1.1\r\nX: \xff").is_err());
    }

    #[test]
    fn a_repeated_host_origin_length_or_token_is_refused() {
        for name in ["Host", "Origin", "Content-Length", "X-Moira-Token", "host"] {
            let text = format!("POST / HTTP/1.1\r\n{name}: a\r\n{name}: a");
            assert_eq!(status(&text), 400, "{name}");
        }
        assert_eq!(status("POST / HTTP/1.1\r\nAccept: a\r\nAccept: b"), 0);
    }

    #[test]
    fn content_length_is_required_digits_and_bounded() {
        let h = |v: Option<&str>| {
            let line = v.map_or(String::new(), |v| format!("\r\nContent-Length: {v}"));
            head(&format!("POST /api/save HTTP/1.1{line}")).unwrap()
        };
        assert_eq!(content_length(&h(Some("12"))).unwrap(), 12);
        assert_eq!(content_length(&h(Some(&MAX_BODY.to_string()))).unwrap(), MAX_BODY);
        assert_eq!(content_length(&h(None)).err().unwrap().status, 411);
        assert_eq!(content_length(&h(Some(&(MAX_BODY + 1).to_string()))).err().unwrap().status, 413);
        for bad in ["", "-1", "1 2", "0x10", "+1", "99999999999999999999"] {
            assert_eq!(content_length(&h(Some(bad))).err().unwrap().status, 400, "{bad:?}");
        }
    }

    #[test]
    fn a_percent_escape_needs_two_hex_digits() {
        assert_eq!(url_decode("a%41%2b+b").as_deref(), Some("aA+ b"));
        for bad in ["%+1", "%1+", "%-1", "%g1", "%1", "%", "%0x", "% 1"] {
            assert_eq!(url_decode(bad), None, "{bad:?}");
        }
        assert!(parse_form(b"base=%+1&default_mode=touched&default_trash=1h&rights_duration=24h&rights_renew=false").is_err());
    }

    #[test]
    fn trash_is_written_in_its_canonical_form_before_the_document_is_built() {
        for (given, wanted) in [("072h", "72h"), ("0003d", "3d"), ("72h", "72h"), ("none", "none"), ("0h", "0h"), ("000d", "0d"), ("", "")] {
            assert_eq!(normalize_trash(given).unwrap(), wanted, "{given:?}");
        }
        for bad in ["+72h", "-1h", "1.5h", "72", "h", "72H", "7 2h", "none ", "None", "\u{661}h", "72m"] {
            assert_eq!(normalize_trash(bad).unwrap_err().code(), Code::Config, "{bad:?}");
        }
        let (_, d) = parse_form(b"base=&default_mode=touched&default_trash=0072h&path=a&mode=created&applies=&trash=007d&rights_duration=24h&rights_renew=false").unwrap();
        assert_eq!(d.default.trash, "72h");
        assert_eq!(d.locations[0].trash.as_deref(), Some("7d"));
        assert!(matches!(
            parse_form(b"base=&default_mode=touched&default_trash=%2B72h&rights_duration=24h&rights_renew=false"),
            Err(FormError::Invalid(_))
        ));
        assert!(matches!(
            parse_form(b"base=&default_mode=touched&default_trash=1h&path=a&mode=created&applies=&trash=-1h&rights_duration=24h&rights_renew=false"),
            Err(FormError::Invalid(_))
        ));
    }

    #[test]
    fn the_form_is_decoded_in_order_and_nothing_else_is_accepted() {
        let (base, doc) = parse_form(
            b"base=ab12&default_mode=created&default_trash=72h&path=C%3A%5Cx+y%C3%A9&mode=protected&applies=self&trash=&path=%2Fz&mode=touched&applies=&trash=none&rights_duration=24h&rights_renew=false",
        )
        .unwrap();
        assert_eq!(base, "ab12");
        assert_eq!(doc.locations[0].path, "C:\\x y\u{e9}");
        assert_eq!(doc.locations[0].applies, Some(config::Applies::SelfOnly));
        assert_eq!(doc.locations[0].trash, None);
        assert_eq!(doc.locations[1].trash.as_deref(), Some("none"));
        assert_eq!(doc.default.mode, Mode::Created);
        assert!(parse_form(b"base=&default_mode=touched&default_trash=1h&rights_duration=24h&rights_renew=false").unwrap().1.locations.is_empty());
        for missing in [
            &b"base=&default_mode=touched&default_trash=1h"[..],
            b"base=&default_mode=touched&default_trash=1h&rights_duration=24h",
            b"base=&default_mode=touched&default_trash=1h&rights_renew=false",
            b"base=&default_mode=touched&default_trash=1h&rights_renew=false&rights_duration=24h",
        ] {
            assert!(matches!(parse_form(missing), Err(FormError::Malformed(_))), "{}", String::from_utf8_lossy(missing));
        }
        for bad in [
            &b""[..],
            b"default_mode=touched&default_trash=1h&base=&rights_duration=24h&rights_renew=false",
            b"base=&default_mode=odd&default_trash=1h&rights_duration=24h&rights_renew=false",
            b"base=&default_mode=touched&default_trash=1h&path=a&mode=touched&trash=&applies=&rights_duration=24h&rights_renew=false",
            b"base=&default_mode=touched&default_trash=1h&path=a&mode=odd&applies=&trash=&rights_duration=24h&rights_renew=false",
            b"base=&default_mode=touched&default_trash=1h&path=a&mode=touched&applies=up&trash=&rights_duration=24h&rights_renew=false",
            b"base=%zz&default_mode=touched&default_trash=1h&rights_duration=24h&rights_renew=false",
            b"base=%ff&default_mode=touched&default_trash=1h&rights_duration=24h&rights_renew=false",
        ] {
            assert!(parse_form(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
