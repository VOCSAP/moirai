//! The configuration page server: an in-process server on a real loopback
//! listener driven by a raw TCP client, and the launcher end to end with the
//! test-hooks binary. No browser. Every folder lives under a temporary folder
//! owned by the test.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use common::*;
use moira::config::{self, Applies, DocDefault, DocLocation, Document, Mode};
use moira::ui::{self, ServeOptions};

// ------------------------------------------------------------------ the client

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

fn parse_response(raw: &[u8]) -> Resp {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no response head in {text:?}"));
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers: Vec<(String, String)> = lines
        .map(|l| {
            let (n, v) = l.split_once(':').unwrap();
            (n.to_string(), v.trim().to_string())
        })
        .collect();
    assert!(
        !headers.iter().any(|(n, _)| n.to_ascii_lowercase().starts_with("access-control-")),
        "an Access-Control header was sent: {headers:?}"
    );
    Resp {
        status,
        headers,
        body: body.to_string(),
    }
}

fn exchange(port: u16, request: &[u8]) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(request).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    parse_response(&raw)
}

#[derive(Clone)]
struct Rq {
    method: String,
    path: String,
    host: Option<String>,
    origin: Option<String>,
    token: Option<String>,
    content_type: Option<String>,
    content_length: Option<usize>,
    body: Vec<u8>,
    extra: Vec<String>,
}

impl Rq {
    fn bytes(&self) -> Vec<u8> {
        let mut head = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        for (name, v) in [
            ("Host", &self.host),
            ("Origin", &self.origin),
            ("X-Moira-Token", &self.token),
            ("Content-Type", &self.content_type),
        ] {
            if let Some(v) = v {
                head.push_str(&format!("{name}: {v}\r\n"));
            }
        }
        if let Some(n) = self.content_length {
            head.push_str(&format!("Content-Length: {n}\r\n"));
        }
        for e in &self.extra {
            head.push_str(&format!("{e}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

struct Row<'a>(&'a str, &'a str, &'a str, &'a str);

fn form(base: &str, default_mode: &str, default_trash: &str, rows: &[Row]) -> String {
    form_rights(base, default_mode, default_trash, rows, "24h", "false")
}

fn form_rights(base: &str, default_mode: &str, default_trash: &str, rows: &[Row], duration: &str, renew: &str) -> String {
    let mut out = format!("base={}&default_mode={}&default_trash={}", urlencode(base), default_mode, urlencode(default_trash));
    for Row(path, mode, applies, trash) in rows {
        out.push_str(&format!(
            "&path={}&mode={}&applies={}&trash={}",
            urlencode(path),
            mode,
            urlencode(applies),
            urlencode(trash)
        ));
    }
    out.push_str(&format!("&rights_duration={}&rights_renew={renew}", urlencode(duration)));
    out
}

// ---------------------------------------------------------- the in-process server

struct Snapshot {
    config: Option<Vec<u8>>,
    db: Vec<u8>,
    state: Vec<u8>,
}

fn snapshot(w: &World) -> Snapshot {
    Snapshot {
        config: std::fs::read(w.config_file()).ok(),
        db: w.db_bytes(),
        state: w.state_bytes(),
    }
}

fn same(a: &Snapshot, b: &Snapshot, what: &str) {
    assert_eq!(a.config, b.config, "{what}: config.toml");
    assert_eq!(a.db, b.db, "{what}: database");
    assert_eq!(a.state, b.state, "{what}: state file");
}

struct Srv {
    w: World,
    port: u16,
    token: String,
    join: Option<std::thread::JoinHandle<Result<(), moira::error::MoiraError>>>,
}

impl Srv {
    fn start(w: World) -> Srv {
        Srv::start_idle(w, Duration::from_secs(600))
    }

    fn start_idle(w: World, idle: Duration) -> Srv {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = ui::new_token().unwrap();
        let fake: &'static Fake = Box::leak(Box::new(w.fake.clone()));
        let (dirs, t) = (w.dirs.clone(), token.clone());
        let join = std::thread::spawn(move || {
            ui::serve(ServeOptions {
                listener,
                token: t,
                idle,
                dirs,
                folders: fake,
                accept: ui::AcceptOptions::new(false),
            })
        });
        let file = ui::server_file(&w.dirs.db_dir);
        let until = Instant::now() + Duration::from_secs(5);
        while !file.exists() && !join.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        Srv {
            w,
            port,
            token,
            join: Some(join),
        }
    }

    fn rq(&self, method: &str, path: &str) -> Rq {
        let post = method == "POST";
        Rq {
            method: method.into(),
            path: path.into(),
            host: Some(format!("127.0.0.1:{}", self.port)),
            origin: post.then(|| format!("http://127.0.0.1:{}", self.port)),
            token: path.starts_with("/api/").then(|| self.token.clone()),
            content_type: None,
            content_length: post.then_some(0),
            body: Vec::new(),
            extra: Vec::new(),
        }
    }

    fn send(&self, rq: &Rq) -> Resp {
        exchange(self.port, &rq.bytes())
    }

    fn get(&self, path: &str) -> Resp {
        self.send(&self.rq("GET", path))
    }

    fn document(&self) -> serde_json::Value {
        let r = self.get("/api/document");
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    }

    fn post_form(&self, body: &str) -> Resp {
        self.post_to("/api/save", body)
    }

    fn post_to(&self, path: &str, body: &str) -> Resp {
        let mut rq = self.rq("POST", path);
        rq.content_type = Some("application/x-www-form-urlencoded".into());
        rq.content_length = Some(body.len());
        rq.body = body.as_bytes().to_vec();
        self.send(&rq)
    }

    fn stop(&mut self) {
        if let Some(join) = self.join.take() {
            let r = self.send(&self.rq("POST", "/api/stop"));
            assert_eq!(r.status, 200, "{}", r.body);
            join.join().unwrap().unwrap();
        }
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            stop_server_quietly(self.port, &self.rq("POST", "/api/stop").bytes(), join);
        }
    }
}

fn loc(path: &str, mode: Mode, applies: Option<Applies>, trash: Option<&str>) -> DocLocation {
    DocLocation {
        path: path.to_string(),
        mode,
        applies,
        trash: trash.map(str::to_string),
    }
}

/// A configuration file with a `touched` folder under the test, accepted.
fn configured() -> (World, std::path::PathBuf) {
    let w = World::new();
    let plain = w.dir("plain");
    let doc = Document {
        locations: vec![loc(plain.to_str().unwrap(), Mode::Touched, None, Some("none"))],
        default: DocDefault {
            mode: Mode::Created,
            trash: "72h".into(),
        },
        rights: None,
    };
    std::fs::write(w.config_file(), config::emit(&doc)).unwrap();
    {
        let mut reg = w.registry();
        config::accept_locations(&w.fake, &w.dirs, &mut reg, w.now).unwrap();
    }
    (w, plain)
}

// -------------------------------------------------------------------- the tests

#[test]
#[should_panic(expected = "the failure of the test itself")]
fn a_test_that_fails_after_its_server_stopped_reports_its_failure_instead_of_aborting_the_binary() {
    let srv = Srv::start_idle(World::new(), Duration::from_millis(200));
    let until = Instant::now() + Duration::from_secs(5);
    while !srv.join.as_ref().unwrap().is_finished() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(srv.join.as_ref().unwrap().is_finished(), "the idle server stopped");
    panic!("the failure of the test itself");
}

#[test]
fn the_page_shows_the_effective_rights_policy_defaults_included() {
    let (w, _) = configured();
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["document"]["rights"]["duration"], "24h");
    assert_eq!(doc["document"]["rights"]["renew_grant"], false);
    assert!(doc["check"]["text"].as_str().unwrap().contains("rights: duration=1d renew_grant=false\n"), "{doc}");
}

#[test]
fn a_save_with_a_rights_policy_writes_the_table_and_the_rewrite_keeps_it() {
    let (w, plain) = configured();
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let plain_text = plain.to_str().unwrap();
    let rows = [Row(plain_text, "touched", "", "none")];
    let saved = srv.post_form(&form_rights(&base, "created", "72h", &rows, "0072h", "true"));
    assert_eq!(saved.status, 200, "{}", saved.body);
    let text = std::fs::read_to_string(srv.w.config_file()).unwrap();
    assert!(text.ends_with("\n[rights]\nduration = \"72h\"\nrenew_grant = true\n"), "{text}");
    let doc = srv.document();
    assert_eq!(doc["canonical"], true);
    assert_eq!(doc["document"]["rights"]["duration"], "72h");
    assert_eq!(doc["document"]["rights"]["renew_grant"], true);
    assert!(doc["check"]["text"].as_str().unwrap().contains("rights: duration=3d renew_grant=true\n"));

    let again = srv.post_form(&form_rights(doc["fingerprint"].as_str().unwrap(), "created", "72h", &rows, "72h", "true"));
    assert_eq!(again.json()["status"], "unchanged", "{}", again.body);
}

#[test]
fn saving_the_default_policy_adds_no_table() {
    let (w, plain) = configured();
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let rows = [Row(plain.to_str().unwrap(), "touched", "", "none")];
    let r = srv.post_form(&form_rights(&base, "created", "72h", &rows, "24h", "false"));
    assert_eq!(r.json()["status"], "unchanged", "{}", r.body);
    assert!(!std::fs::read_to_string(srv.w.config_file()).unwrap().contains("[rights]"));
}

#[test]
fn a_form_without_the_rights_fields_is_refused_and_keeps_the_table_of_the_file() {
    let (w, plain) = configured();
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let rows = [Row(plain.to_str().unwrap(), "touched", "", "none")];
    let saved = srv.post_form(&form_rights(&base, "created", "72h", &rows, "1h", "true"));
    assert_eq!(saved.status, 200, "{}", saved.body);
    let before = std::fs::read(srv.w.config_file()).unwrap();
    let fp = saved.json()["fingerprint"].as_str().unwrap().to_string();

    let full = form(&fp, "created", "72h", &rows);
    let bare = full.split("&rights_duration=").next().unwrap();
    let only_duration = format!("{bare}&rights_duration=24h");
    let only_renew = format!("{bare}&rights_renew=false");
    let swapped = format!("{bare}&rights_renew=false&rights_duration=24h");
    for posted in [bare, only_duration.as_str(), only_renew.as_str(), swapped.as_str()] {
        let r = srv.post_form(posted);
        assert_eq!(r.status, 400, "{posted}: {}", r.body);
        assert_eq!(std::fs::read(srv.w.config_file()).unwrap(), before, "{posted}");
    }
}

#[test]
fn the_page_refuses_an_invalid_rights_policy_and_leaves_the_file_alone() {
    let (w, plain) = configured();
    let before = std::fs::read(w.config_file()).unwrap();
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let rows = [Row(plain.to_str().unwrap(), "touched", "", "none")];
    for bad in ["59m", "31d", "0h", "-1h", "+0h", "+24h", "abc", "none", "", "721h"] {
        let r = srv.post_form(&form_rights(&base, "created", "72h", &rows, bad, "false"));
        assert_eq!(r.status, 422, "{bad}: {}", r.body);
        assert_eq!(std::fs::read(srv.w.config_file()).unwrap(), before, "{bad}");
    }
    let r = srv.post_form(&form_rights(&base, "created", "72h", &rows, "72h", "maybe"));
    assert_eq!(r.status, 400, "{}", r.body);
    assert_eq!(std::fs::read(srv.w.config_file()).unwrap(), before);
}

#[test]
fn the_page_carries_a_fresh_nonce_on_every_inline_script_and_style_and_every_security_header() {
    let srv = Srv::start(World::new());
    let nonce_of = |r: &Resp| {
        let csp = r.header("content-security-policy").unwrap().to_string();
        let n = csp.split("script-src 'nonce-").nth(1).unwrap().split('\'').next().unwrap().to_string();
        assert!(csp.contains(&format!("style-src 'nonce-{n}'")), "{csp}");
        assert_eq!(
            csp.replace(&n, "N"),
            "default-src 'none'; script-src 'nonce-N'; style-src 'nonce-N'; connect-src 'self'; img-src data:; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        );
        n
    };
    let a = srv.get("/");
    let b = srv.get("/");
    assert_eq!(a.status, 200);
    assert!(a.header("content-type").unwrap().starts_with("text/html"));
    let (na, nb) = (nonce_of(&a), nonce_of(&b));
    assert_ne!(na, nb);
    assert!(na.len() >= 22, "a nonce of at least 128 bits");
    for (r, n) in [(&a, &na), (&b, &nb)] {
        assert!(!r.body.contains("{{NONCE}}"));
        let mut tags = 0;
        for open in ["<script", "<style"] {
            for piece in r.body.split(open).skip(1) {
                let tag = piece.split('>').next().unwrap();
                assert!(tag.contains(&format!("nonce=\"{n}\"")), "{open}{tag}");
                tags += 1;
            }
        }
        assert!(tags >= 2, "the page has an inline script and an inline style");
    }
    for r in [&a, &srv.get("/missing"), &srv.get("/api/document")] {
        assert_eq!(r.header("cache-control"), Some("no-store"));
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(r.header("referrer-policy"), Some("no-referrer"));
        assert_eq!(r.header("x-frame-options"), Some("DENY"));
        assert!(r.header("content-security-policy").is_some());
    }
}

#[test]
fn the_served_page_carries_the_tablist_and_both_panels() {
    let srv = Srv::start(World::new());
    let page = srv.get("/");
    assert_eq!(page.status, 200);
    for needle in [
        "role=\"tablist\"",
        "id=\"tab-config\"",
        "id=\"tab-journal\"",
        "aria-controls=\"panel-config\"",
        "aria-controls=\"panel-journal\"",
        "id=\"panel-config\" role=\"tabpanel\"",
        "id=\"panel-journal\" role=\"tabpanel\"",
        "id=\"btn-journal-refresh\"",
    ] {
        assert!(page.body.contains(needle), "{needle}");
    }
}

#[test]
fn the_served_page_carries_the_language_switch_and_both_languages() {
    let srv = Srv::start(World::new());
    let page = srv.get("/");
    assert_eq!(page.status, 200);
    for needle in [
        "id=\"lang-switch\" role=\"radiogroup\"",
        "id=\"lang-fr\"",
        "id=\"lang-en\"",
        "name=\"ui-lang\"",
        "<html lang=\"en\">",
        "Rights journal",
        "Journal des droits",
        "function detectLanguage()",
    ] {
        assert!(page.body.contains(needle), "{needle}");
    }
    assert!(!page.body.contains("data-i18n=\"\""), "every keyed element names its key");
}

#[test]
fn a_request_without_the_right_host_origin_or_token_is_refused_and_changes_nothing() {
    let (w, _) = configured();
    let before = snapshot(&w);
    let srv = Srv::start(w);
    let port = srv.port;
    let body = form("", "created", "72h", &[]);
    let post = |srv: &Srv| {
        let mut rq = srv.rq("POST", "/api/save");
        rq.content_type = Some("application/x-www-form-urlencoded".into());
        rq.content_length = Some(body.len());
        rq.body = body.as_bytes().to_vec();
        rq
    };
    let mut cases: Vec<(&str, Rq)> = Vec::new();
    let mut add = |label, rq: Rq| cases.push((label, rq));
    for path in ["/api/document", "/api/nothing"] {
        let mut rq = srv.rq("GET", path);
        rq.token = None;
        add("no token", rq.clone());
        rq.token = Some("wrong".into());
        add("wrong token", rq.clone());
        rq.token = Some(srv.token[..51].to_string());
        add("truncated token", rq.clone());
        rq.token = Some(format!("{}a", srv.token));
        add("extended token", rq);
    }
    let mut rq = srv.rq("GET", "/api/document");
    rq.host = Some(format!("localhost:{port}"));
    add("localhost name", rq.clone());
    rq.host = Some(format!("127.0.0.1:{}", port.wrapping_add(1)));
    add("another port", rq.clone());
    rq.host = Some(format!("example.com:{port}"));
    add("another name", rq.clone());
    rq.host = Some("127.0.0.1".into());
    add("no port", rq.clone());
    rq.host = None;
    add("no host", rq);
    let mut rq = srv.rq("GET", "/");
    rq.host = Some(format!("localhost:{port}"));
    add("page on another host", rq);
    let mut rq = srv.rq("GET", "/api/document");
    rq.origin = Some("http://evil.example".into());
    add("get with another origin", rq);
    let mut rq = post(&srv);
    rq.origin = None;
    add("post without origin", rq.clone());
    rq.origin = Some("http://evil.example".into());
    add("post with another origin", rq.clone());
    rq.origin = Some("null".into());
    add("post with a null origin", rq.clone());
    rq.origin = Some(format!("http://localhost:{port}"));
    add("post with a localhost origin", rq.clone());
    rq.origin = Some(format!("https://127.0.0.1:{port}"));
    add("post with another scheme", rq);
    let mut rq = post(&srv);
    rq.token = None;
    add("post without token", rq.clone());
    rq.token = Some("wrong".into());
    add("post with a wrong token", rq);
    let mut rq = srv.rq("POST", "/api/stop");
    rq.token = None;
    add("stop without token", rq);
    let mut rq = srv.rq("POST", "/api/stop");
    rq.origin = None;
    add("stop without origin", rq);

    for (label, rq) in &cases {
        let r = srv.send(rq);
        assert_eq!(r.status, 403, "{label}: {}", r.body);
    }
    let options = {
        let mut rq = srv.rq("OPTIONS", "/api/save");
        rq.token = None;
        srv.send(&rq)
    };
    assert_eq!(options.status, 405);
    assert!(options.header("allow").is_some());
    assert_eq!(srv.send(&srv.rq("PUT", "/api/save")).status, 405);
    assert_eq!(srv.send(&srv.rq("GET", "/api/save")).status, 405);
    assert_eq!(srv.send(&srv.rq("POST", "/")).status, 405);
    assert_eq!(srv.send(&srv.rq("GET", "/api/nothing")).status, 404);
    same(&before, &snapshot(&srv.w), "after refused requests");
    assert_eq!(srv.document()["source"], "file", "the server is still up");
}

#[test]
fn the_request_limits_answer_their_statuses() {
    let srv = Srv::start(World::new());
    let mut rq = srv.rq("GET", "/api/document");
    rq.extra.push(format!("X-Big: {}", "a".repeat(17 * 1024)));
    assert_eq!(srv.send(&rq).status, 431);
    let mut rq = srv.rq("GET", "/api/document");
    rq.extra = (0..65).map(|i| format!("X-{i}: v")).collect();
    assert_eq!(srv.send(&rq).status, 431);
    let mut rq = srv.rq("GET", &format!("/{}", "a".repeat(3000)));
    rq.token = None;
    assert_eq!(srv.send(&rq).status, 414);

    let mut rq = srv.rq("POST", "/api/save");
    rq.content_length = Some(64 * 1024 + 1);
    assert_eq!(srv.send(&rq).status, 413);
    let mut rq = srv.rq("POST", "/api/save");
    rq.content_length = None;
    assert_eq!(srv.send(&rq).status, 411);
    let mut rq = srv.rq("POST", "/api/save");
    rq.extra.push("Transfer-Encoding: chunked".into());
    assert_eq!(srv.send(&rq).status, 501);
    let mut rq = srv.rq("POST", "/api/save");
    rq.extra.push("Expect: 100-continue".into());
    assert_eq!(srv.send(&rq).status, 417);
    let mut rq = srv.rq("GET", "/api/document");
    rq.extra.push(format!("Host: 127.0.0.1:{}", srv.port));
    assert_eq!(srv.send(&rq).status, 400);
    let mut rq = srv.rq("POST", "/api/save");
    rq.extra.push("Content-Length: 0".into());
    assert_eq!(srv.send(&rq).status, 400);
    let mut rq = srv.rq("GET", "/api/document");
    rq.extra.push("X-Bad: \u{1}".into());
    assert_eq!(srv.send(&rq).status, 400);
    assert_eq!(exchange(srv.port, b"GET /api/document HTTP/1.1\r\nHost: a\r\nX-Bad: \xff\xfe\r\n\r\n").status, 400);
    assert_eq!(exchange(srv.port, b"nonsense\r\n\r\n").status, 400);
    let mut rq = srv.rq("POST", "/api/save");
    rq.content_type = Some("text/plain".into());
    rq.content_length = Some(3);
    rq.body = b"abc".to_vec();
    assert_eq!(srv.send(&rq).status, 400);
    let big = "a".repeat(64 * 1024);
    let mut rq = srv.rq("POST", "/api/save");
    rq.content_type = Some("application/x-www-form-urlencoded".into());
    rq.content_length = Some(big.len());
    rq.body = big.into_bytes();
    assert_eq!(srv.send(&rq).status, 400, "the largest body is read and then judged as a form");
}

#[test]
fn a_silent_connection_is_closed_after_the_read_timeout_and_delays_nobody() {
    let srv = Srv::start(World::new());
    let mut idle = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
    let t = Instant::now();
    for _ in 0..3 {
        let began = Instant::now();
        assert_eq!(srv.get("/").status, 200);
        assert!(began.elapsed() < Duration::from_secs(2), "a valid request waited for the silent connection");
    }
    let mut sink = [0u8; 16];
    let n = idle.read(&mut sink).unwrap_or(0);
    let waited = t.elapsed();
    assert_eq!(n, 0, "the silent connection is closed without an answer");
    assert!(waited >= Duration::from_secs(4) && waited < Duration::from_secs(9), "{waited:?}");
}

#[test]
fn a_ninth_simultaneous_connection_is_closed_at_once() {
    let srv = Srv::start(World::new());
    let held: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(("127.0.0.1", srv.port)).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(500));
    let mut ninth = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    ninth.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let t = Instant::now();
    let mut sink = [0u8; 16];
    let n = ninth.read(&mut sink).unwrap_or(0);
    assert_eq!(n, 0);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    drop(held);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(srv.get("/").status, 200, "the server takes requests again");
}

#[test]
fn a_save_writes_exactly_the_emitted_document_and_the_same_save_again_writes_nothing() {
    let (w, plain) = configured();
    let (db, state) = (w.db_bytes(), w.state_bytes());
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["source"], "file");
    assert_eq!(doc["canonical"], true);
    assert_eq!(doc["check"]["ok"], true);
    assert!(doc["check"]["text"].as_str().unwrap().starts_with("source: file\n"));
    let base = doc["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(base.len(), 16);

    let extra = srv.w.dir("extra");
    let plain_text = plain.to_str().unwrap().to_string();
    let extra_text = extra.to_str().unwrap().to_string();
    let rows = [Row(&plain_text, "created", "", "12h"), Row(&extra_text, "protected", "tree", "")];
    let r = srv.post_form(&form(&base, "touched", "3d", &rows));
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["status"], "saved");
    let expected = Document {
        locations: vec![
            loc(&plain_text, Mode::Created, None, Some("12h")),
            loc(&extra_text, Mode::Protected, Some(Applies::Tree), None),
        ],
        default: DocDefault {
            mode: Mode::Touched,
            trash: "3d".into(),
        },
        rights: None,
    };
    let text = config::emit(&expected);
    assert_eq!(std::fs::read_to_string(srv.w.config_file()).unwrap(), text);
    assert_eq!(j["fingerprint"], config::content_fingerprint(text.as_bytes()));
    assert_eq!(j["check"]["ok"], false, "the saved content waits for `moira config accept`");
    assert!(j["check"]["text"].as_str().unwrap().contains("mode=created"));

    let modified = std::fs::metadata(srv.w.config_file()).unwrap().modified().unwrap();
    std::thread::sleep(Duration::from_millis(60));
    let again = srv.post_form(&form(j["fingerprint"].as_str().unwrap(), "touched", "3d", &rows));
    assert_eq!(again.json()["status"], "unchanged", "{}", again.body);
    assert_eq!(std::fs::metadata(srv.w.config_file()).unwrap().modified().unwrap(), modified);
    assert_eq!(srv.w.db_bytes(), db, "the database is untouched");
    assert_eq!(srv.w.state_bytes(), state, "the state file is untouched");
    let leftovers: Vec<String> = listing(&srv.w.dirs.config_dir).unwrap();
    assert_eq!(leftovers, vec!["config.toml".to_string(), "state".to_string()]);
}

#[test]
fn a_document_build_refuses_answers_422_with_its_sentence_and_the_file_is_unchanged() {
    let (w, plain) = configured();
    let before = snapshot(&w);
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let p = plain.to_str().unwrap();
    for rows in [
        vec![Row(p, "protected", "self", "1d")],
        vec![Row(p, "touched", "", "")],
        vec![Row(p, "touched", "tree", "1d")],
        vec![Row(p, "created", "", "366d")],
    ] {
        let r = srv.post_form(&form(&base, "created", "72h", &rows));
        assert_eq!(r.status, 422, "{}", r.body);
        let j = r.json();
        assert_eq!(j["status"], "invalid");
        assert!(j["error"].as_str().unwrap().starts_with("MOIRA-E-CONFIG: "), "{j}");
    }
    let twice = srv.post_form(&form(&base, "created", "72h", &[Row(p, "created", "", "1d"), Row(p, "touched", "", "none")]));
    assert_eq!(twice.status, 422, "{}", twice.body);
    assert!(twice.json()["error"].as_str().unwrap().contains("designate the same object"), "{}", twice.body);
    let bad_default = srv.post_form(&form(&base, "protected", "72h", &[]));
    assert_eq!(bad_default.status, 422);
    assert!(bad_default.json()["error"].as_str().unwrap().contains("[default] mode cannot be"), "{}", bad_default.body);
    same(&before, &snapshot(&srv.w), "after refused documents");
}

#[test]
fn two_rows_on_one_object_are_reported_by_position_on_validate_and_on_save() {
    let (w, plain) = configured();
    let other = w.dir("other");
    let before = snapshot(&w);
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let (p, o) = (plain.to_str().unwrap(), other.to_str().unwrap());
    let rows = [Row(p, "created", "", "1d"), Row(o, "touched", "", "none"), Row(p, "touched", "", "none")];
    let body = form(&base, "created", "72h", &rows);

    let v = srv.post_to("/api/validate", &body);
    assert_eq!(v.status, 422, "{}", v.body);
    let j = v.json();
    assert_eq!(j["status"], "invalid");
    assert_eq!(j["conflict"]["first"], 0, "{j}");
    assert_eq!(j["conflict"]["second"], 2, "{j}");
    assert!(j["error"].as_str().unwrap().contains("locations #1 "), "{j}");

    let s = srv.post_form(&body);
    assert_eq!(s.status, 422, "{}", s.body);
    assert_eq!(s.json()["conflict"]["first"], 0);
    assert_eq!(s.json()["conflict"]["second"], 2);

    let fixed = srv.post_to("/api/validate", &form(&base, "created", "72h", &rows[..2]));
    assert_eq!(fixed.status, 200, "{}", fixed.body);
    assert_eq!(fixed.json()["status"], "ok");
    assert!(fixed.json()["conflict"].is_null());

    let other_refusal = srv.post_to("/api/validate", &form(&base, "created", "72h", &[Row(p, "touched", "tree", "1d")]));
    assert_eq!(other_refusal.status, 422);
    assert!(other_refusal.json()["conflict"].is_null(), "only the same-object rule carries a conflict");
    same(&before, &snapshot(&srv.w), "validate writes nothing");
}

#[test]
fn a_file_with_two_rows_on_one_object_loads_editable_with_the_conflict() {
    let (w, plain) = configured();
    let other = w.dir("other");
    let third = w.dir("third");
    let (p, o) = (plain.to_str().unwrap(), other.to_str().unwrap());
    let doc = Document {
        locations: vec![
            loc(o, Mode::Touched, None, Some("none")),
            loc(p, Mode::Touched, None, Some("none")),
            loc(third.to_str().unwrap(), Mode::Created, None, Some("1d")),
            loc(p, Mode::Created, None, Some("1d")),
        ],
        default: DocDefault {
            mode: Mode::Created,
            trash: "72h".into(),
        },
        rights: None,
    };
    std::fs::write(w.config_file(), config::emit(&doc)).unwrap();
    let srv = Srv::start(w);
    let d = srv.document();
    assert_eq!(d["source"], "file");
    assert_eq!(d["document"]["locations"].as_array().unwrap().len(), 4, "{d}");
    assert_eq!(d["conflict"]["first"], 1, "{d}");
    assert_eq!(d["conflict"]["second"], 3, "{d}");
    assert!(d["error"].is_null(), "an inconsistency is not a read error: {d}");
}

#[test]
fn a_consistent_file_loads_with_no_conflict() {
    let (w, _) = configured();
    let srv = Srv::start(w);
    assert!(srv.document()["conflict"].is_null());
}

#[test]
fn a_file_changed_after_the_page_read_it_is_a_conflict_and_keeps_the_other_writers_bytes() {
    let (w, plain) = configured();
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    std::fs::write(srv.w.config_file(), "# written by someone else\n").unwrap();
    let r = srv.post_form(&form(&base, "created", "72h", &[Row(plain.to_str().unwrap(), "touched", "", "none")]));
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.json()["status"], "conflict");
    assert_eq!(std::fs::read_to_string(srv.w.config_file()).unwrap(), "# written by someone else\n");
}

#[test]
fn a_file_that_does_not_parse_is_shown_read_only_and_never_replaced() {
    let (w, _) = configured();
    let junk = "schema = [\n";
    std::fs::write(w.config_file(), junk).unwrap();
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["source"], "invalid");
    assert!(doc["document"].is_null());
    assert_eq!(doc["raw"], junk);
    assert!(doc["error"].as_str().unwrap().starts_with("MOIRA-E-CONFIG: "), "{doc}");
    assert_eq!(doc["check"]["ok"], false);
    let fp = doc["fingerprint"].as_str().unwrap().to_string();
    let r = srv.post_form(&form(&fp, "created", "72h", &[]));
    assert_eq!(r.status, 422, "{}", r.body);
    assert_eq!(std::fs::read_to_string(srv.w.config_file()).unwrap(), junk);

    std::fs::write(srv.w.config_file(), "schema = 1\nbogus = 2\n").unwrap();
    assert_eq!(srv.document()["source"], "invalid", "a schema shape error is invalid too");
}

#[test]
fn a_configuration_that_disappeared_after_it_was_accepted_is_an_error_view_and_no_save_replaces_it() {
    let (w, _) = configured();
    std::fs::remove_file(w.config_file()).unwrap();
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["source"], "invalid");
    assert!(doc["document"].is_null());
    assert!(doc["error"].as_str().unwrap().contains("has disappeared"), "{doc}");
    let r = srv.post_form(&form("", "created", "72h", &[]));
    assert_eq!(r.status, 422, "{}", r.body);
    assert!(!srv.w.config_file().exists());
}

#[test]
fn with_no_file_and_nothing_accepted_the_built_in_table_is_offered_and_a_save_creates_the_file() {
    let w = World::new();
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["source"], "built-in");
    assert_eq!(doc["fingerprint"], "");
    assert!(doc["document"]["locations"].as_array().unwrap().len() >= 4);
    assert!(doc["check"]["text"].as_str().unwrap().starts_with("source: built-in\n"));
    let body = {
        let d = &doc["document"];
        let rows: Vec<(String, String, String, String)> = d["locations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| (l["path"].as_str().unwrap().into(), l["mode"].as_str().unwrap().into(), l["applies"].as_str().unwrap().into(), l["trash"].as_str().unwrap().into()))
            .collect();
        let rows: Vec<Row> = rows.iter().map(|(a, b, c, d)| Row(a, b, c, d)).collect();
        form("", d["default"]["mode"].as_str().unwrap(), d["default"]["trash"].as_str().unwrap(), &rows)
    };
    let r = srv.post_form(&body);
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["status"], "saved");
    assert_eq!(std::fs::read_to_string(srv.w.config_file()).unwrap(), config::emit(&config::builtin_document()));
    let listing = srv.w.run_as(&session_env(), &operator_chain, &["ls"]).unwrap();
    assert!(!listing.contains("MOIRA-E"), "{listing}");
    let after = srv.document();
    assert_eq!(after["source"], "file");
    assert_eq!(after["canonical"], true);
}

#[test]
fn a_file_with_comments_is_not_canonical_until_a_save_rewrites_it() {
    let (w, plain) = configured();
    let text = format!(
        "# my notes\nschema = 1\n\n[[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n\n[default]\nmode = \"created\"\ntrash = \"72h\"\n",
        plain.display()
    );
    std::fs::write(w.config_file(), text).unwrap();
    let srv = Srv::start(w);
    assert_eq!(srv.document()["canonical"], false);
}

#[test]
fn ui_saves_change_no_fingerprint_but_a_replaced_folder_is_reported_changed_and_cannot_be_accepted_over_http() {
    let (w, plain) = configured();
    let srv = Srv::start(w);
    let base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let p = plain.to_str().unwrap().to_string();
    let added = srv.w.dir("added");
    let a = added.to_str().unwrap().to_string();
    let r = srv.post_form(&form(&base, "touched", "5h", &[Row(&p, "created", "", "7d"), Row(&a, "touched", "", "none")]));
    assert_eq!(r.status, 200, "{}", r.body);
    let checked = srv.w.run(&["config", "check"]).unwrap_err().stdout;
    assert!(!checked.contains("fingerprint=changed") && checked.contains("content: changed"), "{checked}");

    // The folder at the configured path is replaced by another one.
    let moved = srv.w.root().join("plain-old");
    std::fs::rename(&plain, &moved).unwrap();
    std::fs::create_dir(&plain).unwrap();
    let (db, state) = (srv.w.db_bytes(), srv.w.state_bytes());
    let doc = srv.document();
    assert_eq!(doc["check"]["ok"], false);
    assert_eq!(doc["check"]["changed"], true);
    assert!(doc["check"]["text"].as_str().unwrap().contains("fingerprint=changed"));
    assert!(doc["check"]["error"].as_str().unwrap().contains("moira config accept"));
    let cli_check = srv.w.run(&["config", "check"]).unwrap_err();
    assert_eq!(cli_check.code, 1);
    assert_eq!(doc["check"]["text"].as_str().unwrap(), cli_check.stdout, "the page shows the text `config check` printed");

    let fp = doc["fingerprint"].as_str().unwrap().to_string();
    let saved = srv.post_form(&form(&fp, "touched", "5h", &[Row(&p, "created", "", "7d"), Row(&a, "touched", "", "none")]));
    assert_eq!(saved.json()["check"]["changed"], true, "a save does not clear a changed location");
    for path in ["/api/accept", "/api/config/accept", "/api/fingerprints"] {
        for method in ["GET", "POST"] {
            let r = srv.send(&srv.rq(method, path));
            assert!(r.status == 404 || r.status == 405, "{method} {path}: {}", r.status);
        }
    }
    assert!(srv.w.run(&["config", "check"]).unwrap_err().stdout.contains("fingerprint=changed"));
    assert_eq!(srv.w.db_bytes(), db);
    assert_eq!(srv.w.state_bytes(), state);
}

#[test]
fn stop_ends_the_server_and_removes_its_file_and_an_idle_server_stops_by_itself() {
    let w = World::new();
    let file = ui::server_file(&w.dirs.db_dir);
    let mut srv = Srv::start(w);
    assert!(file.exists());
    let text = std::fs::read_to_string(&file).unwrap();
    let info = ui::ServerInfo::parse(&text).unwrap();
    assert_eq!((info.pid, info.port, info.token.as_str()), (i64::from(std::process::id()), srv.port, srv.token.as_str()));
    srv.stop();
    assert!(!file.exists());

    let w = World::new();
    let file = ui::server_file(&w.dirs.db_dir);
    let t = Instant::now();
    let mut srv = Srv::start_idle(w, Duration::from_millis(300));
    srv.join.take().unwrap().join().unwrap().unwrap();
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert!(!file.exists());
}

#[test]
fn authenticated_api_requests_keep_an_idle_server_alive_and_a_request_after_the_idle_stop_fails() {
    let w = World::new();
    let mut srv = Srv::start_idle(w, Duration::from_millis(700));
    for _ in 0..4 {
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(srv.get("/api/document").status, 200);
    }
    srv.join.take().unwrap().join().unwrap().unwrap();
    assert!(TcpStream::connect_timeout(&format!("127.0.0.1:{}", srv.port).parse().unwrap(), Duration::from_secs(1)).is_err());
}

#[test]
fn neither_the_page_nor_a_refused_request_restarts_the_idle_timer() {
    let w = World::new();
    let mut srv = Srv::start_idle(w, Duration::from_millis(900));
    let began = Instant::now();
    let mut unauthenticated = srv.rq("GET", "/api/document");
    unauthenticated.token = None;
    for i in 0..30 {
        if srv.join.as_ref().unwrap().is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
        let bytes = if i % 2 == 0 { unauthenticated.bytes() } else { srv.rq("GET", "/").bytes() };
        let _ = TcpStream::connect(("127.0.0.1", srv.port)).and_then(|mut s| {
            s.write_all(&bytes)?;
            s.read_to_end(&mut Vec::new())
        });
    }
    srv.join.take().unwrap().join().unwrap().unwrap();
    assert!(began.elapsed() < Duration::from_secs(5), "the server stopped by itself despite GET / and refused requests: {:?}", began.elapsed());
}

#[test]
fn a_live_server_file_keeps_its_owner_and_a_stale_one_is_replaced() {
    let w = World::new();
    let file = ui::server_file(&w.dirs.db_dir);
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let owner = ui::ServerInfo {
        pid: i64::from(std::process::id()),
        start: moira::detach::own_start().unwrap(),
        port: held.local_addr().unwrap().port(),
        token: ui::new_token().unwrap(),
    };
    let text = format!("pid={}\nstart={}\nport={}\ntoken={}\n", owner.pid, owner.start, owner.port, owner.token);
    std::fs::write(&file, &text).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake: &'static Fake = Box::leak(Box::new(w.fake.clone()));
    ui::serve(ServeOptions {
        listener,
        token: ui::new_token().unwrap(),
        idle: Duration::from_secs(60),
        dirs: w.dirs.clone(),
        folders: fake,
        accept: ui::AcceptOptions::new(false),
    })
    .unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text, "a second server leaves the first one's file alone");

    let stale = text.replace(&format!("pid={}", owner.pid), "pid=4000000000");
    std::fs::write(&file, stale).unwrap();
    let mut srv = Srv::start(w);
    let until = Instant::now() + Duration::from_secs(5);
    while !std::fs::read_to_string(&file).is_ok_and(|t| t.contains(&srv.token)) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    let now = ui::ServerInfo::parse(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(now.token, srv.token);
    srv.stop();
    assert!(!file.exists());
}

#[test]
fn the_server_file_is_left_alone_when_it_names_another_server_at_exit() {
    let w = World::new();
    let file = ui::server_file(&w.dirs.db_dir);
    let mut srv = Srv::start(w);
    let other = format!("pid={}\nstart=1\nport=2\ntoken={}\n", i64::from(std::process::id()), ui::new_token().unwrap());
    std::fs::write(&file, &other).unwrap();
    srv.stop();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), other);
}

#[test]
fn the_ui_commands_parse_and_the_internal_flag_is_not_advertised() {
    let w = World::new();
    for bad in [
        &["config", "ui", "x"][..],
        &["config", "ui", "--stop", "--stop"],
        &["config", "ui", "--nope"],
        &["config", "ui", "--serve", "--stop"],
        &["config", "ui", "--stop", "x"],
    ] {
        let f = w.run(bad).unwrap_err();
        assert_eq!(f.code, 2, "{bad:?}: {}", f.stderr);
    }
    assert!(moira::cli::USAGE.contains("config ui [--stop]"));
    assert!(!moira::cli::USAGE.contains("--serve"));
    // Allowed from a tool call; `--stop` with nothing running changes nothing.
    if ui::process_is_elevated() {
        eprintln!("skipped: an elevated test run gets MOIRA-E-ELEVATED for config ui --stop (a CI runner's admin token)");
    } else {
        let out = w.run_as(&tool_env(), &tool_chain, &["config", "ui", "--stop"]).unwrap();
        assert_eq!(out, "no configuration page is running\n");
    }
    expect_code(w.run_as(&tool_env(), &tool_chain, &["config", "accept"]), moira::error::Code::ToolCall, 1);
}

#[test]
fn trash_is_stored_in_canonical_form_and_a_sign_or_a_zero_is_refused() {
    let (w, plain) = configured();
    let srv = Srv::start(w);
    let mut base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let p = plain.to_str().unwrap().to_string();
    let r = srv.post_form(&form(&base, "created", "0072h", &[Row(&p, "touched", "", "007d")]));
    assert_eq!(r.status, 200, "{}", r.body);
    let text = std::fs::read_to_string(srv.w.config_file()).unwrap();
    assert!(text.contains("trash = \"7d\"") && text.contains("trash = \"72h\""), "{text}");
    assert!(!text.contains("007") && !text.contains("0072"), "{text}");
    base = r.json()["fingerprint"].as_str().unwrap().to_string();
    let before = std::fs::read(srv.w.config_file()).unwrap();
    for bad in ["+72h", "0h", "-1h", "72"] {
        let r = srv.post_form(&form(&base, "created", "72h", &[Row(&p, "touched", "", bad)]));
        assert_eq!(r.status, 422, "{bad}: {}", r.body);
        assert!(r.json()["error"].as_str().unwrap().contains("is neither"), "{bad}: {}", r.body);
        let r = srv.post_form(&form(&base, "created", bad, &[]));
        assert_eq!(r.status, 422, "default {bad}: {}", r.body);
    }
    assert_eq!(std::fs::read(srv.w.config_file()).unwrap(), before);
    // The loader itself refuses a zero duration.
    assert!(config::validate(&config::emit(&config::parse_document(&text).unwrap()).replace("\"7d\"", "\"0h\""), &srv.w.fake).is_err());
}

fn configured_two() -> (World, std::path::PathBuf, std::path::PathBuf) {
    let w = World::new();
    let (plain, second) = (w.dir("plain"), w.dir("second"));
    let doc = Document {
        locations: vec![
            loc(plain.to_str().unwrap(), Mode::Touched, None, Some("none")),
            loc(second.to_str().unwrap(), Mode::Created, None, Some("72h")),
        ],
        default: DocDefault {
            mode: Mode::Created,
            trash: "72h".into(),
        },
        rights: None,
    };
    std::fs::write(w.config_file(), config::emit(&doc)).unwrap();
    {
        let mut reg = w.registry();
        config::accept_locations(&w.fake, &w.dirs, &mut reg, w.now).unwrap();
    }
    (w, plain, second)
}

#[test]
fn reordering_removing_or_rewording_a_location_never_reports_a_changed_fingerprint() {
    let (w, plain, second) = configured_two();
    let (db, state) = (w.db_bytes(), w.state_bytes());
    let srv = Srv::start(w);
    let mut base = srv.document()["fingerprint"].as_str().unwrap().to_string();
    let p = plain.to_str().unwrap().to_string();
    let s = second.to_str().unwrap().to_string();
    let reworded = p.replace('\\', "/");
    assert_ne!(reworded, p);
    let steps: Vec<(&str, Vec<Row>)> = vec![
        ("reorder", vec![Row(&s, "created", "", "72h"), Row(&p, "touched", "", "none")]),
        ("remove", vec![Row(&p, "touched", "", "none")]),
        ("reword a path", vec![Row(&reworded, "touched", "", "none")]),
        ("add back", vec![Row(&reworded, "touched", "", "none"), Row(&s, "created", "", "72h")]),
        ("reorder back", vec![Row(&s, "created", "", "72h"), Row(&p, "touched", "", "none")]),
    ];
    for (label, rows) in steps {
        let r = srv.post_form(&form(&base, "created", "72h", &rows));
        assert_eq!(r.status, 200, "{label}: {}", r.body);
        let j = r.json();
        let text = j["check"]["text"].as_str().unwrap();
        assert!(!text.contains("fingerprint=changed"), "{label}: {text}");
        assert!(text.contains("content: changed"), "{label}: {text}");
        assert_eq!(j["check"]["changed"], true, "{label}");
        assert_eq!(j["check"]["ok"], false, "{label}");
        assert_eq!(j["check"]["content_changed"], true, "{label}");
        assert!(j["check"]["error"].is_null(), "{label}: a pending content change is not an error view");
        base = j["fingerprint"].as_str().unwrap().to_string();
        let f = srv.w.run(&["config", "check"]).unwrap_err();
        assert!(!f.stdout.contains("fingerprint=changed"), "{label}: {}", f.stdout);
        assert!(f.stderr.contains("config accept"), "{label}: {}", f.stderr);
    }
    assert_eq!(srv.w.db_bytes(), db);
    assert_eq!(srv.w.state_bytes(), state);
}

fn junction(w: &World, link: &std::path::Path, target: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    assert!(link.starts_with(w.root()) && target.starts_with(w.root()), "a test link stays inside the test folder");
    let out = std::process::Command::new("cmd")
        .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn a_configuration_reached_through_a_link_is_not_shown() {
    let (w, _) = configured();
    let secret = w.dir("elsewhere");
    std::fs::write(secret.join("config.toml"), "SECRET = 1\n").unwrap();
    std::fs::remove_file(w.config_file()).unwrap();
    junction(&w, &w.config_file(), &secret);
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["source"], "invalid");
    assert!(doc["error"].as_str().unwrap().contains("MOIRA-E-REPARSE"), "{doc}");
    assert_eq!(doc["raw"], "");
    assert!(!doc.to_string().contains("SECRET"));
    drop(srv);

    let (w, _) = configured();
    let moved = w.root().join("cfg-moved");
    std::fs::rename(&w.dirs.config_dir, &moved).unwrap();
    junction(&w, &w.dirs.config_dir, &moved);
    let srv = Srv::start(w);
    let doc = srv.document();
    assert_eq!(doc["source"], "invalid");
    assert!(doc["error"].as_str().unwrap().contains("MOIRA-E-REPARSE"), "{doc}");
    assert_eq!(doc["raw"], "");
    assert!(doc["document"].is_null());
}

#[test]
fn an_elevated_process_is_refused_by_the_launcher_the_server_and_stop() {
    let w = World::bare();
    let yes = || true;
    for (label, result) in [
        ("launch", w.with_context(|ctx| ui::launch_with(ctx, &yes))),
        ("serve", w.with_context(|ctx| ui::serve_process_with(ctx, &yes))),
        ("stop", w.with_context(|ctx| ui::stop_with(ctx, &yes))),
    ] {
        let f = result.expect_err(label);
        assert_eq!(f.code, 1, "{label}: {}", f.stderr);
        assert!(f.stderr.contains("MOIRA-E-ELEVATED"), "{label}: {}", f.stderr);
    }
    assert!(!w.dirs.db_dir.exists() && !w.dirs.config_dir.exists(), "a refused launch creates nothing");
    let no = || false;
    let out = w.with_context(|ctx| ui::stop_with(ctx, &no)).unwrap();
    assert_eq!(out, "no configuration page is running\n");
    let _ = ui::process_is_elevated();
}

// ----------------------------------------------------- the launcher, end to end

#[cfg(feature = "test-hooks")]
mod binary {
    use super::*;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    fn skip_elevated() -> bool {
        let elevated = ui::process_is_elevated();
        if elevated {
            eprintln!("skipped: the configuration page refuses an elevated process (a CI runner's admin token)");
        }
        elevated
    }

    struct Bin {
        sb: Sandbox,
        home: PathBuf,
        trash: PathBuf,
        _real: RealTrash,
    }

    impl Bin {
        fn new() -> Bin {
            let sb = sandbox();
            let real = RealTrash::watch(&sb.root);
            Bin {
                home: sb.root.join("home"),
                trash: sb.root.join("trash-root"),
                sb,
                _real: real,
            }
        }

        fn command(&self, extra: &[(&str, &str)]) -> Command {
            let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
            c.env_clear();
            for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
                if let Some(v) = std::env::var_os(k) {
                    c.env(k, v);
                }
            }
            c.env("MOIRA_TEST", "1").env("MOIRA_HOME", &self.home).env("MOIRA_TRASH_ROOT", &self.trash);
            for (k, v) in extra {
                c.env(k, v);
            }
            c.current_dir(&self.sb.root);
            c
        }

        /// Runs the binary with its streams piped and waits for the pipes to
        /// reach end of file, which only happens when no other process holds
        /// them.
        fn run(&self, extra: &[(&str, &str)], args: &[&str]) -> (std::process::Output, Duration) {
            let mut c = self.command(extra);
            c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let t = Instant::now();
            let child = c.spawn().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(child.wait_with_output());
            });
            let out = rx.recv_timeout(Duration::from_secs(30)).expect("the command and its pipes ended").unwrap();
            (out, t.elapsed())
        }

        fn server_file(&self) -> PathBuf {
            ui::server_file(&self.home)
        }
    }

    impl Drop for Bin {
        fn drop(&mut self) {
            if let Some(info) = std::fs::read_to_string(self.server_file()).ok().and_then(|t| ui::ServerInfo::parse(&t)) {
                moira::detach::terminate(info.pid, info.start, 5000);
            }
        }
    }

    fn url_of(out: &std::process::Output) -> (u16, String) {
        let text = String::from_utf8(out.stdout.clone()).unwrap();
        assert_eq!(text.matches('\n').count(), 1, "{text:?}");
        let url = text.trim_end_matches('\n');
        let rest = url.strip_prefix("http://127.0.0.1:").unwrap_or_else(|| panic!("{url}"));
        let (port, token) = rest.split_once("/#t=").unwrap();
        assert_eq!(token.len(), 52);
        assert!(token.bytes().all(|b| b"abcdefghijklmnopqrstuvwxyz234567".contains(&b)));
        (port.parse().unwrap(), token.to_string())
    }

    /// The two end-to-end tests count server processes of this binary.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn serve_processes() -> usize {
        let script = format!(
            "(Get-CimInstance Win32_Process -Filter \"Name='moira.exe'\" | Where-Object {{ $_.ExecutablePath -eq '{}' -and $_.CommandLine -like '*--serve*' }} | Measure-Object).Count",
            env!("CARGO_BIN_EXE_moira").replace('/', "\\")
        );
        let out = Command::new("powershell").args(["-NoProfile", "-Command", &script]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)))
    }

    fn wait_gone(pid: i64, start: i64) -> bool {
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until {
            if moira::detach::process_gone(pid, start) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn page(port: u16) -> Resp {
        exchange(port, format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes())
    }

    #[test]
    fn the_launcher_starts_one_detached_server_and_stop_ends_it() {
        if skip_elevated() {
            return;
        }
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let bin = Bin::new();
        assert_eq!(serve_processes(), 0, "no server of this binary is running at the start");

        let (out, took) = bin.run(&[], &["config", "ui"]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        let (port, token) = url_of(&out);
        assert!(bin.home.join("moira.db").is_file() && bin.home.join("state").is_file(), "the first start created the data folder");
        assert_eq!(page(port).status, 200);
        let info = ui::ServerInfo::parse(&std::fs::read_to_string(bin.server_file()).unwrap()).unwrap();
        assert_eq!((info.port, info.token.as_str()), (port, token.as_str()));
        assert_eq!(serve_processes(), 1);

        let (again, _) = bin.run(&[], &["config", "ui"]);
        assert_eq!(again.status.code(), Some(0));
        assert_eq!(url_of(&again), (port, token.clone()), "the second launch prints the running server's URL");
        assert_eq!(serve_processes(), 1, "no second server process");

        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0), "{}", String::from_utf8_lossy(&stopped.stderr));
        assert_eq!(String::from_utf8_lossy(&stopped.stdout), format!("stopped the configuration page on port {port}\n"));
        assert!(wait_gone(info.pid, info.start), "the server process is gone");
        assert!(!bin.server_file().exists());

        let (none, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(none.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&none.stdout), "no configuration page is running\n");

        // A file naming a dead process is replaced by the next launch.
        let dead = format!("pid=4000000000\nstart=1\nport=9\ntoken={}\n", ui::new_token().unwrap());
        std::fs::write(bin.server_file(), &dead).unwrap();
        let (fresh, _) = bin.run(&[], &["config", "ui"]);
        assert_eq!(fresh.status.code(), Some(0), "{}", String::from_utf8_lossy(&fresh.stderr));
        let (port2, _) = url_of(&fresh);
        assert_ne!(port2, 9);
        assert_eq!(page(port2).status, 200);
        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0));

        // A configuration that does not load is what the page is for.
        std::fs::write(bin.home.join("config.toml"), "schema = [\n").unwrap();
        let (broken, _) = bin.run(&[], &["config", "ui"]);
        assert_eq!(broken.status.code(), Some(0), "{}", String::from_utf8_lossy(&broken.stderr));
        let (port3, token3) = url_of(&broken);
        let doc = exchange(
            port3,
            format!("GET /api/document HTTP/1.1\r\nHost: 127.0.0.1:{port3}\r\nX-Moira-Token: {token3}\r\n\r\n").as_bytes(),
        );
        assert_eq!(doc.status, 200);
        assert_eq!(doc.json()["source"], "invalid");
        assert_eq!(std::fs::read_to_string(bin.home.join("config.toml")).unwrap(), "schema = [\n");
        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0));

        // From a tool call: `config ui` and `--stop` are allowed, `config accept` is not.
        let claude = [("CLAUDECODE", "1"), ("MOIRA_FAKE_CHAIN", r"C:\tools\claude.exe")];
        let (launched, _) = bin.run(&claude, &["config", "ui"]);
        assert_eq!(launched.status.code(), Some(0), "{}", String::from_utf8_lossy(&launched.stderr));
        let _ = url_of(&launched);
        let (accept, _) = bin.run(&claude, &["config", "accept"]);
        assert_eq!(accept.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&accept.stderr).contains("MOIRA-E-TOOL-CALL"), "{}", String::from_utf8_lossy(&accept.stderr));
        let info = ui::ServerInfo::parse(&std::fs::read_to_string(bin.server_file()).unwrap()).unwrap();
        let (stopped, _) = bin.run(&claude, &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0), "{}", String::from_utf8_lossy(&stopped.stderr));
        assert!(wait_gone(info.pid, info.start));
        assert_eq!(serve_processes(), 0, "no server of this binary is left running");
    }

    #[test]
    fn a_server_file_naming_a_live_foreign_process_is_neither_stopped_nor_trusted() {
        if skip_elevated() {
            return;
        }
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let bin = Bin::new();
        let (first, _) = bin.run(&[], &["config", "ui"]);
        assert_eq!(first.status.code(), Some(0));
        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0));

        // A harmless process of another image, alive, with a file that names it.
        let mut other = Command::new("ping")
            .args(["-n", "120", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = moira::detach::start_of(other.id()).expect("the foreign process can be examined");
        let forged = format!("pid={}\nstart={start}\nport=9\ntoken={}\n", other.id(), ui::new_token().unwrap());

        std::fs::write(bin.server_file(), &forged).unwrap();
        let (none, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(none.status.code(), Some(0), "{}", String::from_utf8_lossy(&none.stderr));
        assert_eq!(String::from_utf8_lossy(&none.stdout), "no configuration page is running\n");
        std::thread::sleep(Duration::from_millis(300));
        assert!(other.try_wait().unwrap().is_none(), "--stop ended a process that is not a configuration server");

        std::fs::write(bin.server_file(), &forged).unwrap();
        let (launched, _) = bin.run(&[], &["config", "ui"]);
        assert_eq!(launched.status.code(), Some(0), "{}", String::from_utf8_lossy(&launched.stderr));
        let (port, _) = url_of(&launched);
        assert_ne!(port, 9, "the forged file was taken for a running server");
        assert_eq!(page(port).status, 200);
        let info = ui::ServerInfo::parse(&std::fs::read_to_string(bin.server_file()).unwrap()).unwrap();
        assert_ne!(i64::from(other.id()), info.pid);
        assert!(other.try_wait().unwrap().is_none());
        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0));
        assert!(wait_gone(info.pid, info.start));
        other.kill().unwrap();
        let _ = other.wait();
    }

    #[test]
    fn two_launchers_at_once_leave_one_server_and_both_print_its_url() {
        if skip_elevated() {
            return;
        }
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let bin = Bin::new();
        // Create the data folder first, so the two launchers only race for the server file.
        let (first, _) = bin.run(&[], &["config", "ui"]);
        assert_eq!(first.status.code(), Some(0));
        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0));
        let spawn = || {
            let mut c = bin.command(&[]);
            c.args(["config", "ui"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
            c.spawn().unwrap()
        };
        let (a, b) = (spawn(), spawn());
        let (oa, ob) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
        assert_eq!(oa.status.code(), Some(0), "{}", String::from_utf8_lossy(&oa.stderr));
        assert_eq!(ob.status.code(), Some(0), "{}", String::from_utf8_lossy(&ob.stderr));
        assert_eq!(url_of(&oa), url_of(&ob));
        let info = ui::ServerInfo::parse(&std::fs::read_to_string(bin.server_file()).unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        let (stopped, _) = bin.run(&[], &["config", "ui", "--stop"]);
        assert_eq!(stopped.status.code(), Some(0));
        assert!(wait_gone(info.pid, info.start));
    }
}
