//! Cost of the flat zone inventory (children of a folder with identity,
//! attributes and creation time): enumeration methods, SQLite storage layouts
//! and diff by identity.
//!
//! Usage: inventory.exe [--runs N] [--no-synthetic] <folder>...
//!
//! Synthetic folders live under a fresh folder of %TEMP% created by this run.
//! Cleanup removes that tree entry by entry (remove_file / remove_dir, never
//! recursive, never through a reparse point); leftovers are printed and the
//! exit code is 1.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::{self, File};
use std::mem::{offset_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_EXTD_DIR_INFO, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

const REPARSE_POINT: u32 = 0x400;
const DEFAULT_RUNS: usize = 20;

#[derive(Clone, PartialEq)]
struct Entry {
    name: String,
    id: u128,
    attrs: u32,
    created: i64,
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn open_path(p: &Path, access: u32) -> Result<Handle, u32> {
    let w = wide(p);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        Err(unsafe { GetLastError() })
    } else {
        Ok(Handle(h))
    }
}

fn file_id(p: &Path) -> Result<u128, u32> {
    let h = open_path(p, 0)?;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(((info.nFileIndexHigh as u128) << 32) | info.nFileIndexLow as u128)
}

/// Method A: `read_dir`, attributes and creation time from the directory
/// entry (no extra syscall), identity from one open per entry when `with_id`.
fn enum_readdir(dir: &Path, with_id: bool) -> (Vec<Entry>, usize) {
    let mut out = Vec::new();
    let mut errs = 0;
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return (out, 1),
    };
    for e in rd {
        let Ok(e) = e else {
            errs += 1;
            continue;
        };
        let Ok(m) = e.metadata() else {
            errs += 1;
            continue;
        };
        let id = if with_id {
            match file_id(&e.path()) {
                Ok(i) => i,
                Err(_) => {
                    errs += 1;
                    0
                }
            }
        } else {
            0
        };
        out.push(Entry {
            name: e.file_name().to_string_lossy().into_owned(),
            id,
            attrs: m.file_attributes(),
            created: m.creation_time() as i64,
        });
    }
    (out, errs)
}

unsafe fn rd<T: Copy>(base: *const u8, off: usize) -> T {
    std::ptr::read_unaligned(base.add(off) as *const T)
}

/// Method B: one handle on the folder, `FileIdExtdDirectoryInfo` in a loop.
fn enum_ex(dir: &Path, buf: &mut [u64]) -> (Vec<Entry>, usize) {
    let mut out = Vec::new();
    let mut errs = 0;
    let Ok(h) = open_path(dir, FILE_LIST_DIRECTORY) else {
        return (out, 1);
    };
    let mut class = FileIdExtdDirectoryRestartInfo;
    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(h.0, class, buf.as_mut_ptr() as *mut c_void, (buf.len() * 8) as u32)
        };
        class = FileIdExtdDirectoryInfo;
        if ok == 0 {
            if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
                errs += 1;
            }
            break;
        }
        let base = buf.as_ptr() as *const u8;
        let mut off = 0usize;
        loop {
            unsafe {
                let p = base.add(off);
                let next: u32 = rd(p, offset_of!(FILE_ID_EXTD_DIR_INFO, NextEntryOffset));
                let nbytes: u32 = rd(p, offset_of!(FILE_ID_EXTD_DIR_INFO, FileNameLength));
                let nptr = p.add(offset_of!(FILE_ID_EXTD_DIR_INFO, FileName)) as *const u16;
                let name = std::slice::from_raw_parts(nptr, nbytes as usize / 2);
                if name != [46] && name != [46, 46] {
                    let id: [u8; 16] = rd(p, offset_of!(FILE_ID_EXTD_DIR_INFO, FileId));
                    out.push(Entry {
                        name: String::from_utf16_lossy(name),
                        id: u128::from_le_bytes(id),
                        attrs: rd(p, offset_of!(FILE_ID_EXTD_DIR_INFO, FileAttributes)),
                        created: rd(p, offset_of!(FILE_ID_EXTD_DIR_INFO, CreationTime)),
                    });
                }
                if next == 0 {
                    break;
                }
                off += next as usize;
            }
        }
    }
    (out, errs)
}

struct Stat {
    times: Vec<Duration>,
    n_min: usize,
    n_max: usize,
    errs: usize,
}

fn pct(sorted: &[Duration], p: f64) -> Duration {
    let rank = (p * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

impl Stat {
    fn sorted(&self) -> Vec<Duration> {
        let mut t = self.times.clone();
        t.sort();
        t
    }
}

fn bench(runs: usize, mut f: impl FnMut() -> (usize, usize)) -> Stat {
    let mut st = Stat { times: Vec::new(), n_min: usize::MAX, n_max: 0, errs: 0 };
    for _ in 0..runs {
        let t = Instant::now();
        let (n, e) = f();
        st.times.push(t.elapsed());
        st.n_min = st.n_min.min(n);
        st.n_max = st.n_max.max(n);
        st.errs = st.errs.max(e);
    }
    st
}

fn print_enum_header() {
    println!(
        "{:<12} {:>9}  {:<12} {:>9} {:>9} {:>9} {:>9} {:>5}",
        "folder", "entries", "method", "p50_ms", "p95_ms", "max_ms", "us/entry", "errs"
    );
}

fn print_enum_row(label: &str, method: &str, st: &Stat) {
    let s = st.sorted();
    let entries = if st.n_min == st.n_max {
        st.n_max.to_string()
    } else {
        format!("{}-{}", st.n_min, st.n_max)
    };
    let per = if st.n_max > 0 { ms(pct(&s, 0.5)) * 1000.0 / st.n_max as f64 } else { 0.0 };
    println!(
        "{:<12} {:>9}  {:<12} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>5}",
        label,
        entries,
        method,
        ms(pct(&s, 0.5)),
        ms(pct(&s, 0.95)),
        ms(*s.last().unwrap()),
        per,
        st.errs
    );
}

fn agreement(a: &[Entry], b: &[Entry]) -> String {
    let by_name: HashMap<&str, &Entry> = b.iter().map(|e| (e.name.as_str(), e)).collect();
    let mut only_a = 0;
    let mut mismatch = 0;
    for e in a {
        match by_name.get(e.name.as_str()) {
            None => only_a += 1,
            Some(o) => {
                if o.id != e.id || o.attrs != e.attrs || o.created != e.created {
                    mismatch += 1;
                }
            }
        }
    }
    let only_b = b.len().saturating_sub(a.len() - only_a);
    format!("A={} B={} only_A={} only_B={} field_mismatch={}", a.len(), b.len(), only_a, only_b, mismatch)
}

fn measure_folder(label: &str, dir: &Path, runs: usize) {
    let mut buf64 = vec![0u64; 64 * 1024 / 8];
    let mut buf1m = vec![0u64; 1024 * 1024 / 8];
    enum_ex(dir, &mut buf1m);
    let a0 = bench(runs, || {
        let (v, e) = enum_readdir(dir, false);
        (v.len(), e)
    });
    print_enum_row(label, "A0 readdir", &a0);
    let a = bench(runs, || {
        let (v, e) = enum_readdir(dir, true);
        (v.len(), e)
    });
    print_enum_row(label, "A readdir+id", &a);
    let b64 = bench(runs, || {
        let (v, e) = enum_ex(dir, &mut buf64);
        (v.len(), e)
    });
    print_enum_row(label, "B ex 64K", &b64);
    let b1m = bench(runs, || {
        let (v, e) = enum_ex(dir, &mut buf1m);
        (v.len(), e)
    });
    print_enum_row(label, "B ex 1M", &b1m);
    let (va, _) = enum_readdir(dir, true);
    let (vb, _) = enum_ex(dir, &mut buf1m);
    println!("{label}: check {}", agreement(&va, &vb));
}

fn encode_blob(inv: &[Entry]) -> Vec<u8> {
    let mut v = Vec::with_capacity(inv.len() * 48 + 4);
    v.extend_from_slice(&(inv.len() as u32).to_le_bytes());
    for e in inv {
        v.extend_from_slice(&e.id.to_le_bytes());
        v.extend_from_slice(&e.attrs.to_le_bytes());
        v.extend_from_slice(&e.created.to_le_bytes());
        v.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        v.extend_from_slice(e.name.as_bytes());
    }
    v
}

fn decode_blob(b: &[u8]) -> Vec<Entry> {
    let n = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(n);
    let mut o = 4;
    for _ in 0..n {
        let id = u128::from_le_bytes(b[o..o + 16].try_into().unwrap());
        let attrs = u32::from_le_bytes(b[o + 16..o + 20].try_into().unwrap());
        let created = i64::from_le_bytes(b[o + 20..o + 28].try_into().unwrap());
        let len = u16::from_le_bytes(b[o + 28..o + 30].try_into().unwrap()) as usize;
        let name = String::from_utf8_lossy(&b[o + 30..o + 30 + len]).into_owned();
        o += 30 + len;
        out.push(Entry { name, id, attrs, created });
    }
    out
}

fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))?;
    conn.execute_batch("PRAGMA synchronous=OFF")?;
    Ok(conn)
}

fn remove_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        let _ = fs::remove_file(PathBuf::from(s));
    }
}

fn db_size(path: &Path) -> u64 {
    let mut total = 0;
    for suffix in ["", "-wal"] {
        let mut s = path.as_os_str().to_owned();
        s.push(suffix);
        total += fs::metadata(PathBuf::from(s)).map(|m| m.len()).unwrap_or(0);
    }
    total
}

#[derive(Clone, Copy)]
enum Layout {
    Rows,
    Blob,
}

impl Layout {
    fn name(self) -> &'static str {
        match self {
            Layout::Rows => "rows",
            Layout::Blob => "blob",
        }
    }
}

fn write_db(layout: Layout, path: &Path, inv: &[Entry]) -> rusqlite::Result<(Duration, u64)> {
    remove_db(path);
    let t = Instant::now();
    let mut conn = open_db(path)?;
    match layout {
        Layout::Rows => {
            conn.execute_batch(
                "CREATE TABLE inv(id BLOB NOT NULL, name TEXT NOT NULL, attrs INTEGER NOT NULL, created INTEGER NOT NULL)",
            )?;
            let tx = conn.transaction()?;
            {
                let mut st = tx.prepare("INSERT INTO inv VALUES (?1, ?2, ?3, ?4)")?;
                for e in inv {
                    st.execute(params![&e.id.to_le_bytes()[..], e.name, e.attrs, e.created])?;
                }
            }
            tx.commit()?;
        }
        Layout::Blob => {
            conn.execute_batch("CREATE TABLE inv_blob(zone TEXT PRIMARY KEY, data BLOB NOT NULL)")?;
            let blob = encode_blob(inv);
            conn.execute("INSERT INTO inv_blob VALUES ('z', ?1)", params![blob])?;
        }
    }
    let elapsed = t.elapsed();
    let size = db_size(path);
    Ok((elapsed, size))
}

fn read_db(layout: Layout, path: &Path) -> rusqlite::Result<(Duration, usize)> {
    let t = Instant::now();
    let conn = open_db(path)?;
    let inv = match layout {
        Layout::Rows => {
            let mut st = conn.prepare("SELECT id, name, attrs, created FROM inv")?;
            let rows = st.query_map([], |r| {
                let id: Vec<u8> = r.get(0)?;
                Ok(Entry {
                    id: u128::from_le_bytes(id.try_into().unwrap()),
                    name: r.get(1)?,
                    attrs: r.get(2)?,
                    created: r.get(3)?,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        }
        Layout::Blob => {
            let blob: Vec<u8> = conn.query_row("SELECT data FROM inv_blob WHERE zone = 'z'", [], |r| r.get(0))?;
            decode_blob(&blob)
        }
    };
    let elapsed = t.elapsed();
    Ok((elapsed, inv.len()))
}

/// Entries of `new` absent from `old`, entries of `old` absent from `new`, and
/// entries present in both whose name, attributes or creation time differ.
fn diff(old: &[Entry], new: &[Entry]) -> (usize, usize, usize) {
    let map: HashMap<u128, &Entry> = old.iter().map(|e| (e.id, e)).collect();
    let (mut added, mut changed, mut seen) = (0, 0, 0);
    for e in new {
        match map.get(&e.id) {
            None => added += 1,
            Some(o) => {
                seen += 1;
                if *o != e {
                    changed += 1;
                }
            }
        }
    }
    (added, old.len() - seen, changed)
}

fn print_store_header() {
    println!(
        "{:>9}  {:<6} {:<6} {:>9} {:>9} {:>9} {:>10}",
        "entries", "layout", "op", "p50_ms", "p95_ms", "max_ms", "size_kb"
    );
}

fn print_store_row(n: usize, layout: &str, op: &str, times: &[Duration], size: Option<u64>) {
    let mut s = times.to_vec();
    s.sort();
    let size = size.map(|b| format!("{}", b / 1024)).unwrap_or_else(|| "-".into());
    println!(
        "{:>9}  {:<6} {:<6} {:>9.2} {:>9.2} {:>9.2} {:>10}",
        n,
        layout,
        op,
        ms(pct(&s, 0.5)),
        ms(pct(&s, 0.95)),
        ms(*s.last().unwrap()),
        size
    );
}

fn measure_storage(root: &Path, dir: &Path, runs: usize) -> rusqlite::Result<()> {
    let mut buf = vec![0u64; 1024 * 1024 / 8];
    let (inv, _) = enum_ex(dir, &mut buf);
    let n = inv.len();
    for layout in [Layout::Rows, Layout::Blob] {
        let path = root.join(format!("{}-{n}.db", layout.name()));
        let (mut w, mut r) = (Vec::new(), Vec::new());
        let mut size = 0;
        for _ in 0..runs {
            let (t, s) = write_db(layout, &path, &inv)?;
            w.push(t);
            size = s;
        }
        print_store_row(n, layout.name(), "write", &w, Some(size));
        // The last writer closed its connection, which checkpointed the WAL.
        let size_closed = db_size(&path);
        for _ in 0..runs {
            let (t, got) = read_db(layout, &path)?;
            assert_eq!(got, n, "reloaded inventory differs in size");
            r.push(t);
        }
        print_store_row(n, layout.name(), "read", &r, Some(size_closed));
        remove_db(&path);
    }
    let mut newer = inv.clone();
    let extra = n / 100;
    for i in 0..extra {
        newer.push(Entry {
            name: format!("added-{i:06}.dat"),
            id: (1u128 << 100) + i as u128,
            attrs: 0x20,
            created: 0,
        });
    }
    let mut d = Vec::new();
    let mut counts = (0, 0, 0);
    for _ in 0..runs {
        let t = Instant::now();
        counts = diff(&inv, &newer);
        d.push(t.elapsed());
    }
    print_store_row(n, "hash", "diff", &d, None);
    println!("{n}: diff added={} removed={} changed={} (expected added={extra})", counts.0, counts.1, counts.2);
    Ok(())
}

fn create_files(dir: &Path, total: usize) -> std::io::Result<()> {
    fs::create_dir(dir)?;
    const SPECIAL: usize = 25;
    for i in 0..total.saturating_sub(SPECIAL) {
        File::create(dir.join(format!("f{i:06}.dat")))?;
    }
    for i in 0..20 {
        File::create(dir.join(format!("\u{e9}t\u{e9}-\u{65e5}\u{672c}\u{8a9e}-\u{f1}-\u{1f600}-{i}.dat")))?;
    }
    for i in 0..5 {
        File::create(dir.join(format!("{}{i}.dat", "L".repeat(200))))?;
    }
    Ok(())
}

fn create_subdirs(dir: &Path, total: usize) -> std::io::Result<()> {
    fs::create_dir(dir)?;
    for i in 0..total {
        fs::create_dir(dir.join(format!("d{i:06}")))?;
    }
    Ok(())
}

/// Removes the children of `dir` one by one, then `dir`. A child that is not a
/// plain file or an empty folder (including any reparse point) is left and
/// reported.
fn clean_flat(dir: &Path, leftovers: &mut Vec<PathBuf>) {
    match fs::read_dir(dir) {
        Ok(rd) => {
            for e in rd.flatten() {
                let p = e.path();
                let r = match e.file_type() {
                    Ok(t) if t.is_dir() => fs::remove_dir(&p),
                    Ok(_) => fs::remove_file(&p),
                    Err(err) => Err(err),
                };
                if r.is_err() {
                    leftovers.push(p);
                }
            }
        }
        Err(_) => leftovers.push(dir.to_path_buf()),
    }
    if fs::remove_dir(dir).is_err() {
        leftovers.push(dir.to_path_buf());
    }
}

fn cleanup(root: &Path) -> Vec<PathBuf> {
    let mut leftovers = Vec::new();
    match fs::read_dir(root) {
        Ok(rd) => {
            for e in rd.flatten() {
                let p = e.path();
                match e.file_type() {
                    Ok(t) if t.is_dir() => clean_flat(&p, &mut leftovers),
                    Ok(_) => {
                        if fs::remove_file(&p).is_err() {
                            leftovers.push(p);
                        }
                    }
                    Err(_) => leftovers.push(p),
                }
            }
        }
        Err(_) => leftovers.push(root.to_path_buf()),
    }
    if fs::remove_dir(root).is_err() {
        leftovers.push(root.to_path_buf());
    }
    leftovers
}

fn zone_path(arg: &str) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(arg).map_err(|e| format!("unreadable ({e})"))?;
    if meta.file_attributes() & REPARSE_POINT != 0 {
        return Err("reparse point, not followed".into());
    }
    if !meta.is_dir() {
        return Err("not a folder".into());
    }
    fs::canonicalize(arg).map_err(|e| format!("cannot resolve ({e})"))
}

fn run_synthetic(root: &Path, runs: usize) -> rusqlite::Result<()> {
    let sets: [(&str, usize, bool); 4] =
        [("files-1k", 1_000, true), ("files-10k", 10_000, true), ("files-100k", 100_000, true), ("dirs-1k", 1_000, false)];
    for (label, n, files) in sets {
        let dir = root.join(label);
        let t = Instant::now();
        let r = if files { create_files(&dir, n) } else { create_subdirs(&dir, n) };
        if let Err(e) = r {
            eprintln!("{label}: creation failed: {e}");
            return Ok(());
        }
        eprintln!("{label}: created in {:.1} s", t.elapsed().as_secs_f64());
    }
    println!();
    println!("== enumeration, synthetic folders ==");
    print_enum_header();
    for (label, _, _) in sets {
        measure_folder(label, &root.join(label), runs);
    }
    println!();
    println!("== storage (journal_mode=WAL, synchronous=OFF; open included in write and read) ==");
    print_store_header();
    for label in ["files-10k", "files-100k"] {
        measure_storage(root, &root.join(label), runs)?;
    }
    Ok(())
}

fn main() {
    let mut runs = DEFAULT_RUNS;
    let mut synthetic = true;
    let mut zones = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--runs" => match args.next().and_then(|v| v.parse::<usize>().ok()).filter(|v| *v >= 1) {
                Some(v) => runs = v,
                None => {
                    eprintln!("--runs needs a number >= 1");
                    process::exit(2);
                }
            },
            "--no-synthetic" => synthetic = false,
            _ => zones.push(a),
        }
    }
    if zones.is_empty() && !synthetic {
        eprintln!("usage: inventory [--runs N] [--no-synthetic] <folder>...");
        process::exit(2);
    }
    println!("runs={runs}");

    println!("== enumeration, folders given as arguments ==");
    print_enum_header();
    for (i, z) in zones.iter().enumerate() {
        let label = format!("zone{}", i + 1);
        match zone_path(z) {
            Ok(p) => {
                eprintln!("{label} = {}", p.display());
                measure_folder(&label, &p, runs);
            }
            Err(why) => println!("{label}: skipped, {why}"),
        }
    }

    if !synthetic {
        return;
    }
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let root = std::env::temp_dir().join(format!("moira-inventory-{}-{nanos}", process::id()));
    if let Err(e) = fs::create_dir(&root) {
        eprintln!("cannot create the synthetic root: {e}");
        process::exit(1);
    }
    let root = fs::canonicalize(&root).unwrap_or(root);

    let outcome = catch_unwind(AssertUnwindSafe(|| run_synthetic(&root, runs)));
    let t = Instant::now();
    let leftovers = cleanup(&root);
    eprintln!("cleanup: {:.1} s", t.elapsed().as_secs_f64());
    let mut failed = false;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            eprintln!("sqlite error: {e}");
            failed = true;
        }
        Err(_) => {
            eprintln!("measurement panicked");
            failed = true;
        }
    }
    if !leftovers.is_empty() {
        for p in leftovers.iter().take(20) {
            eprintln!("LEFTOVER {}", p.display());
        }
        eprintln!("{} leftover path(s) under {}", leftovers.len(), root.display());
        failed = true;
    }
    if failed {
        process::exit(1);
    }
}
