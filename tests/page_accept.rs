//! Accepting the configuration from the page: the code is shown in a window
//! (a file under the test hooks), never in an HTTP answer, and the operator
//! types it back into the page. In-process server on a real loopback
//! listener driven by a raw TCP client, and the real binary end to end.

#![cfg(feature = "test-hooks")]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::*;
use moira::config::{self, DocDefault, Document, Mode};
use moira::confirm::fake::FileWindow;
use moira::hello::fake::Fake as HelloFake;
use moira::ui::{self, AcceptOptions, ServeOptions};

struct Resp {
    status: u16,
    raw: String,
    body: String,
}

impl Resp {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

fn exchange(port: u16, request: &[u8]) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(request).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no response head in {text:?}"));
    Resp {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        body: body.to_string(),
        raw: text.clone(),
    }
}

fn request(port: u16, token: &str, method: &str, path: &str, body: &str) -> Resp {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if method == "POST" {
        head.push_str(&format!(
            "Origin: http://127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    if path.starts_with("/api/") {
        head.push_str(&format!("X-Moira-Token: {token}\r\n"));
    }
    head.push_str("\r\n");
    head.push_str(body);
    exchange(port, head.as_bytes())
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// A world whose config.toml waits to be accepted; no folder is named, so two
/// worlds with the same text record the same bytes.
fn unaccepted(default_trash: &str) -> World {
    let w = World::new();
    write_config(&w, default_trash);
    w
}

fn config_text(default_trash: &str) -> String {
    let doc = Document {
        locations: vec![],
        default: DocDefault {
            mode: Mode::Created,
            trash: default_trash.into(),
        },
        rights: None,
    };
    config::emit(&doc)
}

fn write_config(w: &World, default_trash: &str) {
    std::fs::write(w.config_file(), config_text(default_trash)).unwrap();
}

struct Srv {
    w: std::sync::Arc<World>,
    port: u16,
    token: String,
    code_file: PathBuf,
    log: Mutex<Vec<String>>,
    join: Option<std::thread::JoinHandle<Result<(), moira::error::MoiraError>>>,
}

impl Srv {
    fn start(w: World) -> Srv {
        Srv::start_with(w, false, moira::confirm::TIMEOUT)
    }

    fn start_with(w: World, tool_call: bool, timeout: Duration) -> Srv {
        let code_file = w.root().join("shown-code.txt");
        Srv::launch(std::sync::Arc::new(w), tool_call, timeout, Duration::ZERO, code_file, "verified")
    }

    fn start_hello(w: World, hello: &str) -> Srv {
        let code_file = w.root().join("shown-code.txt");
        Srv::launch(std::sync::Arc::new(w), false, moira::confirm::TIMEOUT, Duration::ZERO, code_file, hello)
    }

    fn start_gap(w: World, gap: Duration) -> Srv {
        let code_file = w.root().join("shown-code.txt");
        Srv::launch(std::sync::Arc::new(w), false, moira::confirm::TIMEOUT, gap, code_file, "verified")
    }

    /// The window cannot be made: its folder does not exist.
    fn start_broken_window(w: World) -> Srv {
        let code_file = w.root().join("no-such-folder").join("shown-code.txt");
        Srv::launch(std::sync::Arc::new(w), false, moira::confirm::TIMEOUT, Duration::ZERO, code_file, "verified")
    }

    /// Stops this server and starts another one on the same data folder.
    fn restarted(&mut self, gap: Duration) -> Srv {
        self.stop_and_join();
        Srv::launch(self.w.clone(), false, moira::confirm::TIMEOUT, gap, self.code_file.clone(), "verified")
    }

    fn launch(
        w: std::sync::Arc<World>,
        tool_call: bool,
        timeout: Duration,
        gap: Duration,
        code_file: PathBuf,
        hello: &str,
    ) -> Srv {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = ui::new_token().unwrap();
        let fake: &'static Fake = Box::leak(Box::new(w.fake.clone()));
        let window: &'static FileWindow = Box::leak(Box::new(FileWindow::new(&code_file)));
        let verifier: &'static HelloFake = Box::leak(Box::new(HelloFake(hello.into())));
        let (dirs, t) = (w.dirs.clone(), token.clone());
        let join = std::thread::spawn(move || {
            ui::serve(ServeOptions {
                listener,
                token: t,
                idle: Duration::from_secs(600),
                dirs,
                folders: fake,
                accept: AcceptOptions::new(tool_call)
                    .with_window(window)
                    .with_verifier(verifier)
                    .with_timeout(timeout)
                    .with_min_gap(gap),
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
            code_file,
            log: Mutex::new(Vec::new()),
            join: Some(join),
        }
    }

    fn call(&self, method: &str, path: &str, body: &str) -> Resp {
        let r = request(self.port, &self.token, method, path, body);
        self.log.lock().unwrap().push(r.raw.clone());
        r
    }

    fn begin(&self) -> Resp {
        self.call("POST", "/api/accept/start", "")
    }

    fn confirm(&self, challenge: &str, code: &str) -> Resp {
        self.call("POST", "/api/accept/confirm", &format!("challenge={}&code={}", urlencode(challenge), urlencode(code)))
    }

    fn shown_code(&self) -> String {
        std::fs::read_to_string(&self.code_file).unwrap().trim().to_string()
    }

    fn state(&self) -> Vec<u8> {
        self.w.state_bytes()
    }

    fn closed_windows(&self) -> usize {
        std::fs::read_to_string(format!("{}.closed", self.code_file.display())).map_or(0, |t| t.lines().count())
    }

    fn stop_and_join(&mut self) {
        if let Some(join) = self.join.take() {
            let _ = request(self.port, &self.token, "POST", "/api/stop", "");
            join.join().unwrap().unwrap();
        }
    }

    fn check_ok(&self) -> bool {
        self.call("GET", "/api/document", "").json()["check"]["ok"].as_bool().unwrap()
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            let port = self.port;
            let stop = format!(
                "POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Length: 0\r\nX-Moira-Token: {}\r\n\r\n",
                self.token
            );
            stop_server_quietly(port, stop.as_bytes(), join);
        }
    }
}

fn challenge_of(r: &Resp) -> String {
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["status"], "started", "{}", r.body);
    r.json()["challenge"].as_str().unwrap().to_string()
}

#[test]
fn the_code_goes_to_the_window_only_and_the_typed_code_records_the_acceptance() {
    let srv = Srv::start(unaccepted("48h"));
    assert!(!srv.check_ok());
    let before = srv.state();

    let started = srv.begin();
    let id = challenge_of(&started);
    assert!(started.json()["expires_in"].as_u64().unwrap() > 0);
    let code = srv.shown_code();
    assert!(!code.is_empty());
    let text = std::fs::read_to_string(format!("{}.text", srv.code_file.display())).unwrap();
    assert!(text.contains("content differences"), "the window shows the differences: {text}");
    assert!(text.contains(&code), "the window shows the code: {text}");
    assert_eq!(srv.state(), before, "starting records nothing");

    let done = srv.confirm(&id, &code);
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(done.json()["status"], "accepted");
    assert!(srv.check_ok(), "the configuration is accepted");
    assert_ne!(srv.state(), before);

    let page = srv.call("GET", "/", "");
    let every: Vec<String> = srv.log.lock().unwrap().clone();
    for (i, r) in every.iter().chain([&page.raw]).enumerate() {
        assert!(!r.contains(&code), "the code is in the response {i}: {r}");
    }
}

#[test]
fn the_code_never_reaches_an_answer_whatever_the_session() {
    let srv = Srv::start(unaccepted("48h"));
    let mut codes = Vec::new();
    let id = challenge_of(&srv.begin());
    codes.push(srv.shown_code());
    assert_eq!(srv.confirm(&id, "wrong-00").status, 409);
    let id = challenge_of(&srv.begin());
    codes.push(srv.shown_code());
    let _ = srv.begin();
    codes.push(srv.shown_code());
    let _ = srv.confirm(&id, &codes[1]);
    let id = challenge_of(&srv.begin());
    codes.push(srv.shown_code());
    assert_eq!(srv.confirm(&id, &codes[3]).status, 200);
    let _ = srv.call("GET", "/", "");
    let _ = srv.call("GET", "/api/document", "");
    let _ = srv.call("GET", "/api/journal", "");
    for r in srv.log.lock().unwrap().iter() {
        for c in &codes {
            assert!(!r.contains(c.as_str()), "code {c} is in a response: {r}");
        }
    }
}

#[test]
fn a_wrong_code_spends_the_challenge_and_the_right_one_no_longer_works() {
    let srv = Srv::start(unaccepted("48h"));
    let before = srv.state();
    let id = challenge_of(&srv.begin());
    let code = srv.shown_code();
    let wrong = srv.confirm(&id, "wave-22");
    assert_eq!(wrong.status, 409, "{}", wrong.body);
    assert_eq!(wrong.json()["status"], "refused");
    let again = srv.confirm(&id, &code);
    assert_eq!(again.status, 409, "{}", again.body);
    assert_eq!(srv.state(), before);
    assert!(!srv.check_ok());

    let id = challenge_of(&srv.begin());
    assert_eq!(srv.confirm(&id, &srv.shown_code()).status, 200, "starting again works");
}

#[test]
fn an_empty_code_and_a_changed_case_are_refused_and_surrounding_spaces_are_dropped() {
    let srv = Srv::start(unaccepted("48h"));
    let id = challenge_of(&srv.begin());
    assert_eq!(srv.confirm(&id, "").status, 409);

    let id = challenge_of(&srv.begin());
    let code = srv.shown_code();
    assert_eq!(srv.confirm(&id, &code.to_uppercase()).status, 409, "case counts, as on the console");

    let id = challenge_of(&srv.begin());
    let padded = format!("  {}  ", srv.shown_code());
    assert_eq!(srv.confirm(&id, &padded).status, 200);
}

#[test]
fn a_refused_hello_after_the_right_code_records_nothing_spends_the_challenge_and_is_not_a_failure() {
    let srv = Srv::start_hello(unaccepted("48h"), "canceled");
    let before = srv.state();
    for _ in 0..4 {
        let id = challenge_of(&srv.begin());
        let code = srv.shown_code();
        let refused = srv.confirm(&id, &code);
        assert_eq!(refused.status, 409, "{}", refused.body);
        assert_eq!(refused.json()["status"], "refused");
        assert!(refused.json()["error"].as_str().unwrap().contains("Windows Hello"), "{}", refused.body);
        assert_eq!(srv.state(), before, "nothing is recorded");
        assert!(!srv.check_ok());
        let again = srv.confirm(&id, &code);
        assert!(again.json()["error"].as_str().unwrap().contains("no acceptance is waiting"), "{}", again.body);
    }
}

#[test]
fn a_wrong_code_never_asks_hello() {
    let srv = Srv::start_hello(unaccepted("48h"), "error");
    let id = challenge_of(&srv.begin());
    let wrong = srv.confirm(&id, "wrong-00");
    assert_eq!(wrong.status, 409, "{}", wrong.body);
    let why = wrong.json()["error"].as_str().unwrap().to_string();
    assert!(why.contains("not the code shown"), "{why}");
    assert!(!why.contains("Hello"), "{why}");
}

#[test]
fn an_expired_challenge_is_refused() {
    let srv = Srv::start_with(unaccepted("48h"), false, Duration::from_millis(200));
    let before = srv.state();
    let id = challenge_of(&srv.begin());
    let code = srv.shown_code();
    std::thread::sleep(Duration::from_millis(400));
    let late = srv.confirm(&id, &code);
    assert_eq!(late.status, 409, "{}", late.body);
    assert!(late.json()["error"].as_str().unwrap().contains("expired"), "{}", late.body);
    assert_eq!(srv.state(), before);
}

#[test]
fn a_new_start_invalidates_the_previous_challenge() {
    let srv = Srv::start(unaccepted("48h"));
    let before = srv.state();
    let first = challenge_of(&srv.begin());
    let first_code = srv.shown_code();
    let second = challenge_of(&srv.begin());
    assert_ne!(first, second);
    let second_code = srv.shown_code();
    assert_eq!(srv.confirm(&first, &first_code).status, 409);
    assert_eq!(srv.confirm(&first, &second_code).status, 409);
    assert_eq!(srv.state(), before);
    assert_eq!(srv.confirm(&second, &second_code).status, 200, "the newest challenge is still pending");
}

#[test]
fn a_configuration_that_changed_after_the_start_is_refused_and_nothing_is_recorded() {
    let srv = Srv::start(unaccepted("48h"));
    let before = srv.state();
    let id = challenge_of(&srv.begin());
    let code = srv.shown_code();
    write_config(&srv.w, "96h");
    let r = srv.confirm(&id, &code);
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.json()["error"].as_str().unwrap().contains("changed"), "{}", r.body);
    assert_eq!(srv.state(), before);
    assert!(!srv.check_ok());
}

#[test]
fn an_accepted_file_has_nothing_to_accept_and_opens_no_window() {
    let w = unaccepted("48h");
    let mut reg = w.registry();
    config::accept_locations(&w.fake, &w.dirs, &mut reg, w.now).unwrap();
    drop(reg);
    let srv = Srv::start(w);
    let r = srv.begin();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["status"], "nothing", "{}", r.body);
    assert!(!srv.code_file.exists(), "no window was opened");
}

#[test]
fn a_server_started_from_a_tool_call_refuses_to_start_but_still_saves() {
    let w = unaccepted("48h");
    let srv = Srv::start_with(w, true, moira::confirm::TIMEOUT);
    let r = srv.begin();
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.json()["status"], "refused");
    assert!(r.json()["error"].as_str().unwrap().contains("moira config ui"), "{}", r.body);
    assert!(!srv.code_file.exists(), "no window was opened");
    let doc = srv.call("GET", "/api/document", "").json();
    let base = doc["fingerprint"].as_str().unwrap().to_string();
    let form = format!(
        "base={}&default_mode=created&default_trash=48h&rights_duration=24h&rights_renew=false",
        urlencode(&base)
    );
    let saved = srv.call("POST", "/api/save", &form);
    assert_eq!(saved.status, 200, "{}", saved.body);
}

#[test]
fn the_console_and_the_page_record_the_same_bytes_on_twin_homes() {
    let console = unaccepted("48h");
    console.run(&["config", "accept"]).unwrap();
    let console_state = console.state_bytes();

    let page = Srv::start(unaccepted("48h"));
    let id = challenge_of(&page.begin());
    assert_eq!(page.confirm(&id, &page.shown_code()).status, 200);
    assert_eq!(page.state(), console_state, "the state file is byte-identical");
    assert!(page.check_ok());
}

#[test]
fn after_three_failed_codes_start_is_refused_for_the_life_of_the_server() {
    let srv = Srv::start_with(unaccepted("48h"), false, Duration::from_millis(1500));
    let id = challenge_of(&srv.begin());
    assert_eq!(srv.confirm(&id, "wrong-00").status, 409);
    let id = challenge_of(&srv.begin());
    assert_eq!(srv.confirm(&id, "").status, 409);
    let id = challenge_of(&srv.begin());
    std::thread::sleep(Duration::from_millis(1800));
    let late = srv.confirm(&id, &srv.shown_code());
    assert!(late.json()["error"].as_str().unwrap().contains("expired"), "{}", late.body);

    let shown = srv.shown_code();
    for _ in 0..2 {
        let locked = srv.begin();
        assert_eq!(locked.status, 409, "{}", locked.body);
        let why = locked.json()["error"].as_str().unwrap().to_string();
        assert!(why.contains("moira config accept") && why.contains("console"), "{why}");
    }
    assert_eq!(srv.shown_code(), shown, "no new window was opened");
    assert!(!srv.check_ok());
}

fn fail_three_times(srv: &Srv) {
    for _ in 0..3 {
        let id = challenge_of(&srv.begin());
        assert_eq!(srv.confirm(&id, "wrong-00").status, 409);
    }
}

#[test]
fn the_failure_cap_survives_a_restart_of_the_server() {
    let mut first = Srv::start(unaccepted("48h"));
    fail_three_times(&first);
    let second = first.restarted(Duration::ZERO);
    let r = second.begin();
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.json()["error"].as_str().unwrap().contains("moira config accept"), "{}", r.body);
    assert!(!second.check_ok(), "nothing was accepted");
}

#[test]
fn the_minimum_delay_between_starts_survives_a_restart_of_the_server() {
    let mut first = Srv::start_gap(unaccepted("48h"), Duration::from_secs(5));
    let _ = challenge_of(&first.begin());
    let second = first.restarted(Duration::from_secs(5));
    let r = second.begin();
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.json()["error"].as_str().unwrap().contains("wait"), "{}", r.body);
}

#[test]
fn only_an_acceptance_resets_the_failure_cap_and_the_console_one_does() {
    let mut first = Srv::start(unaccepted("48h"));
    fail_three_times(&first);
    let second = first.restarted(Duration::ZERO);
    assert_eq!(second.begin().status, 409);
    second.w.run(&["config", "accept"]).unwrap();
    write_config(&second.w, "96h");
    let id = challenge_of(&second.begin());
    assert_eq!(second.confirm(&id, &second.shown_code()).status, 200, "the page accepts again");
}

#[test]
fn a_page_acceptance_resets_the_failure_count() {
    let mut first = Srv::start(unaccepted("48h"));
    for _ in 0..2 {
        let id = challenge_of(&first.begin());
        assert_eq!(first.confirm(&id, "wrong-00").status, 409);
    }
    let id = challenge_of(&first.begin());
    assert_eq!(first.confirm(&id, &first.shown_code()).status, 200);
    write_config(&first.w, "96h");
    let mut second = first.restarted(Duration::ZERO);
    fail_three_times(&second);
    assert_eq!(second.begin().status, 409, "three fresh failures after the reset close it again");
    second.stop_and_join();
}

#[test]
fn a_correct_code_on_the_first_try_is_not_held_back_by_the_caps() {
    let srv = Srv::start_gap(unaccepted("48h"), Duration::from_secs(5));
    let id = challenge_of(&srv.begin());
    assert_eq!(srv.confirm(&id, &srv.shown_code()).status, 200);
    assert!(srv.check_ok());
}

#[test]
fn two_starts_within_the_minimum_delay_refuse_the_second_and_keep_the_first_challenge() {
    let srv = Srv::start_gap(unaccepted("48h"), Duration::from_secs(5));
    let id = challenge_of(&srv.begin());
    let code = srv.shown_code();
    let second = srv.begin();
    assert_eq!(second.status, 409, "{}", second.body);
    let why = second.json()["error"].as_str().unwrap().to_string();
    assert!(why.contains("wait") && why.contains("seconds"), "{why}");
    assert_eq!(srv.shown_code(), code, "no new window was opened");
    assert_eq!(srv.closed_windows(), 0, "the first window stays");
    assert_eq!(srv.confirm(&id, &code).status, 200, "the first challenge still stands");
}

#[test]
fn a_start_after_the_minimum_delay_goes_through() {
    let srv = Srv::start_gap(unaccepted("48h"), Duration::from_millis(300));
    let _ = challenge_of(&srv.begin());
    std::thread::sleep(Duration::from_millis(400));
    let _ = challenge_of(&srv.begin());
}

#[test]
fn the_window_closes_when_the_challenge_is_replaced_consumed_or_the_server_stops() {
    let mut srv = Srv::start(unaccepted("48h"));
    let first = challenge_of(&srv.begin());
    assert_eq!(srv.closed_windows(), 0);
    let _ = challenge_of(&srv.begin());
    assert_eq!(srv.closed_windows(), 1, "replaced");
    let _ = first;

    let id = challenge_of(&srv.begin());
    assert_eq!(srv.closed_windows(), 2);
    assert_eq!(srv.confirm(&id, "wrong-00").status, 409);
    assert_eq!(srv.closed_windows(), 3, "consumed by a wrong code");

    let _ = challenge_of(&srv.begin());
    srv.stop_and_join();
    assert_eq!(srv.closed_windows(), 4, "closed when the server stops");
}

#[test]
fn a_window_that_cannot_be_made_refuses_the_start_and_leaves_no_challenge() {
    let srv = Srv::start_broken_window(unaccepted("48h"));
    let before = srv.state();
    let r = srv.begin();
    assert_eq!(r.status, 503, "{}", r.body);
    let late = srv.confirm("00000000000000000000000000000000", "wave-22");
    assert_eq!(late.status, 409);
    assert_eq!(srv.state(), before);
}

#[test]
fn the_accept_routes_are_behind_the_token_and_post_only() {
    let srv = Srv::start(unaccepted("48h"));
    for path in ["/api/accept/start", "/api/accept/confirm"] {
        let no_token = request(srv.port, "wrong", "POST", path, "");
        assert_eq!(no_token.status, 403, "{path}");
        let get = srv.call("GET", path, "");
        assert_eq!(get.status, 405, "{path}");
    }
    assert!(!srv.code_file.exists());
}

// ------------------------------------------------------- the real binary

mod binary {
    use super::*;
    use std::process::{Command, Stdio};

    struct Bin {
        sb: Sandbox,
        home: PathBuf,
        _real: RealTrash,
    }

    impl Bin {
        fn new() -> Bin {
            let sb = sandbox();
            let real = RealTrash::watch(&sb.root);
            Bin {
                home: sb.root.join("home"),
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
            c.env("MOIRA_TEST", "1")
                .env("MOIRA_HOME", &self.home)
                .env("MOIRA_TRASH_ROOT", self.sb.root.join("trash-root"));
            for (k, v) in extra {
                c.env(k, v);
            }
            c.current_dir(&self.sb.root);
            c
        }

        fn run(&self, extra: &[(&str, &str)], args: &[&str]) -> std::process::Output {
            let mut c = self.command(extra);
            c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
            let child = c.spawn().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(child.wait_with_output());
            });
            rx.recv_timeout(Duration::from_secs(30)).expect("the command and its pipes ended").unwrap()
        }

        fn stop(&self, extra: &[(&str, &str)]) {
            let info = std::fs::read_to_string(ui::server_file(&self.home)).ok().and_then(|t| ui::ServerInfo::parse(&t));
            let _ = self.run(extra, &["config", "ui", "--stop"]);
            if let Some(info) = info {
                moira::detach::terminate(info.pid, info.start, 5000);
            }
        }
    }

    impl Drop for Bin {
        fn drop(&mut self) {
            if let Some(info) = std::fs::read_to_string(ui::server_file(&self.home)).ok().and_then(|t| ui::ServerInfo::parse(&t)) {
                moira::detach::terminate(info.pid, info.start, 5000);
            }
        }
    }

    fn url_of(out: &std::process::Output) -> (u16, String) {
        let text = String::from_utf8(out.stdout.clone()).unwrap();
        let rest = text.trim_end().strip_prefix("http://127.0.0.1:").unwrap_or_else(|| panic!("{text}"));
        let (port, token) = rest.split_once("/#t=").unwrap();
        (port.parse().unwrap(), token.to_string())
    }

    const OPERATOR: &[(&str, &str)] = &[("MOIRA_FAKE_CHAIN", r"C:\Windows\explorer.exe")];
    const TOOL: &[(&str, &str)] = &[("CLAUDECODE", "1"), ("MOIRA_FAKE_CHAIN", r"C:\tools\claude.exe")];

    #[test]
    fn the_server_process_decides_from_how_it_was_launched() {
        if moira::ui::process_is_elevated() {
            eprintln!("skipped: the configuration page refuses an elevated process (a CI runner's admin token)");
            return;
        }
        let bin = Bin::new();
        let first = bin.run(OPERATOR, &["config", "ui"]);
        assert_eq!(first.status.code(), Some(0), "{}", String::from_utf8_lossy(&first.stderr));
        bin.stop(OPERATOR);
        std::fs::write(bin.home.join("config.toml"), config_text("48h")).unwrap();

        let launched = bin.run(OPERATOR, &["config", "ui"]);
        assert_eq!(launched.status.code(), Some(0), "{}", String::from_utf8_lossy(&launched.stderr));
        let (port, token) = url_of(&launched);
        let start = request(port, &token, "POST", "/api/accept/start", "");
        assert_eq!(start.status, 200, "{}", start.body);
        let id = start.json()["challenge"].as_str().unwrap().to_string();
        let code = std::fs::read_to_string(bin.home.join("accept-code.txt")).unwrap().trim().to_string();
        let done = request(
            port,
            &token,
            "POST",
            "/api/accept/confirm",
            &format!("challenge={}&code={}", urlencode(&id), urlencode(&code)),
        );
        assert_eq!(done.status, 200, "{}", done.body);
        for r in [&start, &done] {
            assert!(!r.raw.contains(&code), "the code is in an answer: {}", r.raw);
        }
        let check = bin.run(OPERATOR, &["config", "check"]);
        assert_eq!(check.status.code(), Some(0), "{}", String::from_utf8_lossy(&check.stderr));
        bin.stop(OPERATOR);

        std::fs::write(bin.home.join("config.toml"), config_text("96h")).unwrap();
        let _ = std::fs::remove_file(bin.home.join("accept-code.txt"));
        let from_tool = bin.run(TOOL, &["config", "ui"]);
        assert_eq!(from_tool.status.code(), Some(0), "{}", String::from_utf8_lossy(&from_tool.stderr));
        let (port, token) = url_of(&from_tool);
        let refused = request(port, &token, "POST", "/api/accept/start", "");
        assert_eq!(refused.status, 409, "{}", refused.body);
        assert!(refused.json()["error"].as_str().unwrap().contains("moira config ui"), "{}", refused.body);
        assert!(!bin.home.join("accept-code.txt").exists(), "no window was opened");
        bin.stop(TOOL);
    }
}
