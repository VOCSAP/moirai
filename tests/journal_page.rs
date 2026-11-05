//! The rights journal as the configuration page serves it: an in-process
//! server on a real loopback listener driven by a raw TCP client. The route is
//! read only, guarded like the document route, and never opens windows.db.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use common::*;
use moira::identity::Identity;
use moira::registry::{Journal, Origin, Right};
use moira::render::mask_session_scope;
use moira::ui::{self, ServeOptions};
use serde_json::Value;

const S1: &str = "11111111-1111-4111-8111-111111111111";
const S2: &str = "22222222-2222-4222-8222-222222222222";
const ODD: &str = "C:\\folder4\\\u{e9} \u{201c}q\u{201d} <b>.txt";

struct Resp {
    status: u16,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
}

fn exchange(port: u16, request: &str) -> Resp {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no response head in {text:?}"));
    Resp {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        body: body.to_string(),
    }
}

struct Srv {
    w: World,
    port: u16,
    token: String,
    join: Option<std::thread::JoinHandle<Result<(), moira::error::MoiraError>>>,
}

impl Srv {
    fn start(w: World) -> Srv {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = ui::new_token().unwrap();
        let fake: &'static Fake = Box::leak(Box::new(w.fake.clone()));
        let (dirs, t) = (w.dirs.clone(), token.clone());
        let join = std::thread::spawn(move || {
            ui::serve(ServeOptions {
                listener,
                token: t,
                idle: Duration::from_secs(600),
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
        Srv { w, port, token, join: Some(join) }
    }

    fn request(&self, method: &str, host: &str, origin: Option<&str>, token: Option<&str>) -> Resp {
        self.request_at("/api/journal", method, host, origin, token)
    }

    fn request_at(&self, path: &str, method: &str, host: &str, origin: Option<&str>, token: Option<&str>) -> Resp {
        let mut rq = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(o) = origin {
            rq.push_str(&format!("Origin: {o}\r\n"));
        }
        if let Some(t) = token {
            rq.push_str(&format!("X-Moira-Token: {t}\r\n"));
        }
        if method == "POST" {
            rq.push_str("Content-Length: 0\r\n");
        }
        rq.push_str("\r\n");
        exchange(self.port, &rq)
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn journal(&self) -> Resp {
        self.request("GET", &self.host(), None, Some(&self.token))
    }

    fn refusals(&self) -> Resp {
        self.request_at("/api/refusals", "GET", &self.host(), None, Some(&self.token))
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            let rq = format!(
                "POST /api/stop HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nX-Moira-Token: {}\r\nContent-Length: 0\r\n\r\n",
                self.host(),
                self.host(),
                self.token
            );
            stop_server_quietly(self.port, rq.as_bytes(), join);
        }
    }
}

fn right(n: u8, scope: &str, origin: Origin, expires_at: i64) -> Right {
    Right {
        identity: Identity::new(1, [n; 16]),
        path: format!(r"C:\folder{n}"),
        scope: scope.into(),
        origin,
        created_at: 10,
        last_seen_at: 10,
        expires_at,
        moved_in_floor: None,
    }
}

fn find<'a>(items: &'a Value, key: &str, want: &str) -> &'a Value {
    items.as_array().unwrap().iter().find(|x| x[key] == want).unwrap_or_else(|| panic!("no {key} = {want} in {items}"))
}

fn masked(session: &str) -> String {
    mask_session_scope(&format!("session:{session}"), None)
}

/// Rights of three states and four kinds of session group, in two scopes.
fn populated() -> World {
    let w = World::new();
    let t = real_now();
    let scope_a = format!("session:{S1}");
    let mut r = w.registry();
    let write = |session: Option<&'static str>, origin, file: &'static str, now| Journal { session, origin, file, now };

    let valid = right(1, &scope_a, Origin::Hook, t + 3_600);
    r.put_right_journaled(&valid, Some(&write(Some(S1), Origin::Hook, r"C:\folder1\a.txt", t - 100))).unwrap();
    r.put_right_journaled(&valid, Some(&write(Some(S1), Origin::Hook, r"C:\folder1\a.txt", t - 50))).unwrap();
    r.put_right_journaled(&valid, Some(&write(Some(S2), Origin::Hook, r"C:\folder1\a.txt", t - 40))).unwrap();

    let expired = right(2, &scope_a, Origin::Mktemp, t - 10);
    r.put_right_journaled(&expired, Some(&write(None, Origin::Mktemp, r"C:\folder2", t - 5_000))).unwrap();

    let granted = right(3, &scope_a, Origin::Grant, t + 3_600);
    r.put_right_journaled(&granted, Some(&write(None, Origin::Grant, r"C:\folder3", t - 20))).unwrap();

    let deleted = right(4, "repo:abcdef", Origin::Hook, t + 3_600);
    r.put_right_journaled(&deleted, Some(&write(Some(S2), Origin::Hook, ODD, t - 30))).unwrap();
    rusqlite::Connection::open(w.dirs.db_file()).unwrap().execute("DELETE FROM rights WHERE path = 'C:\\folder4'", []).unwrap();

    r.put_right(&right(5, "repo:abcdef", Origin::Hook, t + 3_600)).unwrap();
    drop(r);
    w
}

#[test]
fn the_journal_is_served_grouped_by_scope_session_folder_and_files_with_the_state_of_each_folder() {
    let srv = Srv::start(populated());
    let r = srv.journal();
    assert_eq!(r.status, 200, "{}", r.body);
    let j = r.json();
    assert_eq!(j["status"], "ok");

    let a = find(&j["scopes"], "scope", &masked(S1));
    let sessions = &a["sessions"];
    let declared = find(sessions, "session", &masked(S1));
    assert_eq!(declared["kind"], "declared");
    assert_eq!(find(sessions, "session", &masked(S2))["kind"], "declared", "the other session has its own group");
    let folder = &declared["folders"][0];
    assert_eq!((folder["path"].as_str(), folder["state"].as_str()), (Some(r"C:\folder1"), Some("valid")));
    assert!(folder["expires_at"].is_i64());
    let file = &folder["files"][0];
    assert_eq!((file["file"].as_str(), file["origin"].as_str(), file["count"].as_i64()), (Some(r"C:\folder1\a.txt"), Some("hook"), Some(2)));
    assert!(file["first_at"].as_i64().unwrap() < file["last_at"].as_i64().unwrap());

    let expired = find(&find(sessions, "kind", "none")["folders"], "path", r"C:\folder2");
    assert_eq!(expired["state"], "expired");
    let granted = find(&find(sessions, "kind", "operator")["folders"], "path", r"C:\folder3");
    assert_eq!(granted["state"], "valid");
}

#[test]
fn a_folder_whose_right_is_gone_shows_deleted_and_a_right_with_no_row_shows_under_an_unknown_session() {
    let srv = Srv::start(populated());
    let j = srv.journal().json();
    let repo = find(&j["scopes"], "scope", "repo:abcdef");
    let by_session = find(&repo["sessions"], "kind", "declared");
    let deleted = &by_session["folders"][0];
    assert_eq!((deleted["state"].as_str(), deleted["expires_at"].is_null()), (Some("deleted"), true));
    assert_eq!(deleted["files"][0]["file"], ODD);

    let unknown = find(&repo["sessions"], "kind", "unknown");
    assert!(unknown["session"].is_null());
    let orphan = &unknown["folders"][0];
    assert_eq!((orphan["path"].as_str(), orphan["state"].as_str()), (Some(r"C:\folder5"), Some("valid")));
    assert!(orphan["files"].as_array().unwrap().is_empty());
}

#[test]
fn no_session_id_is_shown_in_full_and_every_one_is_masked_as_ls_masks_it() {
    let srv = Srv::start(populated());
    let r = srv.journal();
    for id in [S1, S2] {
        assert!(!r.body.contains(id), "{id} appears in {}", r.body);
    }
    let j = r.json();
    assert!(r.body.contains(&masked(S2)));
    assert!(j["scopes"].as_array().unwrap().iter().any(|s| s["scope"] == masked(S1)));
}

#[test]
fn the_route_is_guarded_like_the_document_route() {
    let srv = Srv::start(populated());
    let host = srv.host();
    let origin = format!("http://{host}");
    assert_eq!(srv.request("GET", &host, None, None).status, 403, "no token");
    assert_eq!(srv.request("GET", &host, None, Some("wrong-token-wrong-token")).status, 403, "wrong token");
    assert_eq!(srv.request("GET", "127.0.0.1:1", None, Some(&srv.token)).status, 403, "wrong Host");
    assert_eq!(srv.request("GET", &host, Some("http://example.com"), Some(&srv.token)).status, 403, "wrong Origin");
    assert_eq!(srv.request("GET", &host, Some(&origin), Some(&srv.token)).status, 200, "the page's own Origin");
    assert_eq!(srv.request("POST", &host, Some(&origin), Some(&srv.token)).status, 405, "no write verb");
}

#[test]
fn reading_the_journal_writes_nothing_and_needs_no_windows_database() {
    let w = populated();
    assert!(!moira::windows::file_in(&w.dirs.db_dir).exists());
    let before = w.db_bytes();
    let srv = Srv::start(w);
    let r = srv.journal();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(srv.w.db_bytes(), before);
    assert!(!moira::windows::file_in(&srv.w.dirs.db_dir).exists(), "the page never creates windows.db");
}

#[test]
fn a_garbage_or_locked_windows_database_changes_nothing_to_the_view() {
    let w = populated();
    let windows_db = moira::windows::file_in(&w.dirs.db_dir);
    std::fs::write(&windows_db, b"this is not a database").unwrap();
    let srv = Srv::start(w);
    let plain = srv.journal();
    assert_eq!(plain.status, 200, "{}", plain.body);

    let _locked = std::fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&windows_db).unwrap();
    let again = srv.journal();
    let without_now = |r: &Resp| {
        let mut j = r.json();
        j.as_object_mut().unwrap().remove("now");
        j
    };
    assert_eq!((again.status, without_now(&again)), (200, without_now(&plain)));
}

#[test]
fn a_database_not_at_the_current_schema_gets_a_clear_message_and_is_not_migrated() {
    let w = populated();
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    conn.pragma_update(None, "user_version", version - 1).unwrap();
    drop(conn);
    let srv = Srv::start(w);
    let r = srv.journal();
    assert_eq!(r.status, 503, "{}", r.body);
    let j = r.json();
    assert_eq!(j["status"], "unavailable");
    assert!(j["error"].as_str().unwrap().contains("schema version"), "{j}");
    let after: i64 = rusqlite::Connection::open(srv.w.dirs.db_file()).unwrap().query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    assert_eq!(after, version - 1);
}

#[test]
fn the_page_caps_the_rows_newest_first_flags_the_cut_and_leaves_out_rows_past_the_retention() {
    let w = populated();
    let t = real_now();
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    let insert = |prefix: &str, count: i64, from: i64| {
        conn.execute(
            "INSERT INTO rights_journal (session_id, identity, scope, folder, file, origin, first_at, last_at, count)
             WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
             SELECT ?4, ?1, 'repo:abcdef', 'C:\\folder5', ?5 || i, 'hook', ?3 + i, ?3 + i, 1 FROM n",
            rusqlite::params![Identity::new(1, [5; 16]).to_bytes().as_slice(), count, from, S1, prefix],
        )
        .unwrap();
    };
    insert("recent", 5_001, t - 86_400);
    insert("ancient", 3, t - 31 * 86_400);
    drop(conn);

    let srv = Srv::start(w);
    let r = srv.journal();
    assert_eq!(r.status, 200);
    assert!(r.body.len() < 2_000_000, "{} bytes", r.body.len());
    let j = r.json();
    assert_eq!((j["truncated"].as_bool(), j["limit"].as_i64()), (Some(true), Some(5_000)));
    let files = j["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["sessions"].as_array().unwrap())
        .flat_map(|s| s["folders"].as_array().unwrap())
        .flat_map(|f| f["files"].as_array().unwrap())
        .map(|f| f["file"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert!(!files.iter().any(|f| f.starts_with("ancient")), "rows past the retention are not served");
    assert_eq!(files.iter().filter(|f| f.starts_with("recent")).count(), 5_000 - 5, "the cap counts every row; the five newer populated ones take their share");
    assert!(files.contains(&"recent5000".to_string()), "the newest row is kept");
    assert!(!files.contains(&"recent0".to_string()), "the oldest of the cut is dropped");
}

#[cfg(feature = "test-hooks")]
#[test]
fn rights_held_before_the_upgrade_show_under_an_unknown_session_once_the_binary_has_migrated_the_database() {
    use std::process::{Command, Stdio};

    let mut w = World::bare();
    let home = w.root().join("home");
    for d in ["touch", "plain"] {
        std::fs::create_dir_all(w.root().join(d)).unwrap();
    }
    let cfg = |d: &str| w.root().join(d).display().to_string();
    moira::registry::Registry::create(&home).unwrap();
    std::fs::write(
        home.join("config.toml"),
        format!(
            "schema = 1\n[[location]]\npath = '{}'\nmode = \"touched\"\ntrash = \"none\"\n[default]\nmode = \"created\"\ntrash = \"none\"\n",
            cfg("touch")
        ),
    )
    .unwrap();
    accept_config(&home);

    let before = Right {
        identity: Identity::new(7, [7; 16]),
        path: r"C:\held-before".into(),
        scope: format!("session:{S1}"),
        origin: Origin::Hook,
        created_at: 10,
        last_seen_at: 10,
        expires_at: real_now() + 3_600,
        moved_in_floor: None,
    };
    moira::registry::Registry::open(&home).unwrap().put_right(&before).unwrap();
    {
        let conn = rusqlite::Connection::open(home.join("moira.db")).unwrap();
        conn.execute_batch("DROP TABLE rights_journal; DROP TABLE rm_refusals;").unwrap();
        conn.pragma_update(None, "user_version", 6).unwrap();
    }
    w.dirs = moira::paths::Dirs { config_dir: home.clone(), db_dir: home.clone() };

    let mut c = Command::new(env!("CARGO_BIN_EXE_moira"));
    c.env_clear();
    for k in ["SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    let answer = w.root().join("answer.txt");
    std::fs::write(&answer, "{code}\n").unwrap();
    c.env("MOIRA_TEST", "1")
        .env("MOIRA_HOME", &home)
        .env("MOIRA_TRASH_ROOT", w.root().join("trash-root"))
        .env("MOIRA_FAULT", "incremental_unbounded")
        .env("MOIRA_NOW", real_now().to_string())
        .env("MOIRA_FAKE_CHAIN", format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap()))
        .env("MOIRA_FAKE_CONFIRM", &answer)
        .env("CLAUDE_CODE_SESSION_ID", S1)
        .args(["mktemp", "--in"])
        .arg(w.root().join("plain"))
        .current_dir(w.root())
        .stdin(Stdio::null());
    let out = c.output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));

    let srv = Srv::start(w);
    let j = srv.journal().json();
    assert_eq!(j["status"], "ok");
    let scope = find(&j["scopes"], "scope", &masked(S1));
    let unknown = find(&scope["sessions"], "kind", "unknown");
    assert_eq!(unknown["folders"][0]["path"], r"C:\held-before");
    assert_eq!(unknown["folders"].as_array().unwrap().len(), 1);
    let declared = find(&scope["sessions"], "kind", "declared");
    assert_eq!(declared["folders"][0]["files"][0]["origin"], "mktemp", "the migrated database journals new rights");
}

fn refused<'a>(operand: &'a str, path: &'a str, code: &'a str) -> moira::registry::RefusedTarget<'a> {
    moira::registry::RefusedTarget { operand, path, code }
}

#[test]
fn the_refusals_are_served_newest_first_with_the_sessions_masked_and_the_paths_escaped() {
    let w = World::new();
    let t = real_now();
    let mut r = w.registry();
    r.record_refusals(Some(S1), &format!("session:{S1}"), t - 100, &[refused(ODD, r"C:\folder4", "MOIRA-E-NOT-GRANTED")]);
    r.record_refusals(None, "repo:abcdef", t - 50, &[refused("a\u{1b}b", "", "MOIRA-E-PATH")]);
    drop(r);
    let srv = Srv::start(w);
    let resp = srv.refusals();
    assert_eq!(resp.status, 200, "{}", resp.body);
    assert!(!resp.body.contains(S1), "no session id in full: {}", resp.body);
    let j = resp.json();
    assert_eq!((j["status"].as_str(), j["truncated"].as_bool(), j["limit"].as_i64()), (Some("ok"), Some(false), Some(5_000)));
    let rows = j["refusals"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[0]["code"].as_str(), rows[0]["session"].is_null(), rows[0]["scope"].as_str()), (Some("MOIRA-E-PATH"), true, Some("repo:abcdef")));
    assert_eq!(rows[0]["operand"], "a\\x1bb");
    assert_eq!((rows[1]["operand"].as_str(), rows[1]["path"].as_str()), (Some(ODD), Some(r"C:\folder4")));
    assert_eq!(rows[1]["session"], masked(S1));
    assert_eq!(rows[1]["scope"], masked(S1));
}

#[test]
fn with_no_refusal_the_route_answers_an_empty_list() {
    let srv = Srv::start(World::new());
    let j = srv.refusals().json();
    assert_eq!((j["status"].as_str(), j["refusals"].as_array().map(Vec::len)), (Some("ok"), Some(0)));
}

#[test]
fn the_refusal_route_is_guarded_like_the_journal_route_and_writes_nothing() {
    let w = World::new();
    let mut r = w.registry();
    r.record_refusals(None, "s", real_now(), &[refused("a", "", "MOIRA-E-IO")]);
    drop(r);
    let before = w.db_bytes();
    let srv = Srv::start(w);
    let (host, token) = (srv.host(), srv.token.clone());
    let origin = format!("http://{host}");
    let at = |method, host: &str, origin, token| srv.request_at("/api/refusals", method, host, origin, token).status;
    assert_eq!(at("GET", &host, None, None), 403, "no token");
    assert_eq!(at("GET", &host, None, Some("wrong-token-wrong-token")), 403, "wrong token");
    assert_eq!(at("GET", "127.0.0.1:1", None, Some(&token)), 403, "wrong Host");
    assert_eq!(at("GET", &host, Some("http://example.com"), Some(&token)), 403, "wrong Origin");
    assert_eq!(at("GET", &host, Some(&origin), Some(&token)), 200);
    assert_eq!(at("POST", &host, Some(&origin), Some(&token)), 405, "no write verb");
    assert_eq!(srv.w.db_bytes(), before);
}

#[test]
fn a_database_not_at_the_current_schema_gets_the_same_clear_message_on_the_refusal_route() {
    let w = World::new();
    let conn = rusqlite::Connection::open(w.dirs.db_file()).unwrap();
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    conn.pragma_update(None, "user_version", version - 1).unwrap();
    drop(conn);
    let srv = Srv::start(w);
    let r = srv.refusals();
    assert_eq!(r.status, 503, "{}", r.body);
    assert!(r.json()["error"].as_str().unwrap().contains("schema version"));
}

#[test]
fn the_page_carries_the_two_notices_renders_the_journal_without_markup_injection_and_offers_no_action() {
    let srv = Srv::start(populated());
    let rq = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", srv.host());
    let page = exchange(srv.port, &rq);
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Journal des droits"));
    assert!(page.body.contains("les dossiers que la commande nomme et ceux qu'un générateur crée seul sont observés"));
    assert!(page.body.contains("renew_grant = false, une écriture observée ne renouvelle rien"));
    assert!(page.body.contains("après celle du grant lui-même"));
    assert!(page.body.contains("unicode-bidi: isolate"), "paths are isolated against format characters");
    assert!(!page.body.contains("innerHTML"), "every journal value goes through textContent");
    assert!(!page.body.contains("touché"), "a write is an écriture observée");
    assert!(page.body.contains("Rights journal"));
    assert!(page.body.contains("the folders the command names and those a generator creates on its own are observed"));
    assert!(page.body.contains("renew_grant = false, an observed write renews nothing"));
    assert!(page.body.contains("after that of the grant itself"));
}
