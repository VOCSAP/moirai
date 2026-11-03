//! The tokenizer reads text an agent chooses, so what it allocates and how long
//! it runs must not depend on how that text is built. Each input below made an
//! earlier tokenizer grow without bound; the assertions are on peak heap and
//! time. A counting allocator is global to this test binary, so the tests run
//! one at a time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use moira::candidates::{candidates, Expansions, ShellKind, MAX_CANDIDATES};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let now = LIVE.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            if new >= l.size() {
                let now = LIVE.fetch_add(new - l.size(), Ordering::Relaxed) + (new - l.size());
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(l.size() - new, Ordering::Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const CWD: &str = r"C:\work";
const PEAK_LIMIT: usize = 16 * 1024 * 1024;

fn exp() -> Expansions {
    Expansions { home: Some(r"C:\Users\u".into()), temp: Some(r"C:\Temp".into()), ..Expansions::default() }
}

/// Runs the tokenizer and returns the result with the peak heap it added and the time it took.
fn measured(command: &str, shell: ShellKind) -> (Vec<String>, usize, Duration) {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let started = Instant::now();
    let r = candidates(command, shell, CWD, &exp());
    let took = started.elapsed();
    (r, PEAK.load(Ordering::Relaxed).saturating_sub(base), took)
}

fn bounded(command: &str, shell: ShellKind) {
    let (r, peak, took) = measured(command, shell);
    println!("command of {} bytes: peak heap {peak} bytes, {took:?}", command.len());
    assert!(r.len() <= MAX_CANDIDATES);
    assert!(peak < PEAK_LIMIT, "peak heap {peak} bytes for a command of {} bytes", command.len());
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// The input of the first audit: each variable is ten of the one before.
pub fn doubling(levels: usize) -> String {
    let mut c = String::from("a=xxxxxxxxxx");
    let mut prev = "a".to_string();
    for level in 0..levels {
        let name = format!("v{level}");
        c.push_str(&format!("; {name}=${prev}{}", format!("${prev}").repeat(9)));
        prev = name;
    }
    c.push_str(&format!("; mkdir ${prev} out"));
    c
}

#[test]
fn a_variable_ten_times_the_one_before_it_does_not_grow_the_heap() {
    bounded(&doubling(40), ShellKind::Bash);
    let ps = "$a = 'xxxxxxxxxx'; $b = \"$a$a$a$a$a$a$a$a$a$a\"; $c = \"$b$b$b$b$b$b$b$b$b$b\"; $d = \"$c$c$c$c$c$c$c$c$c$c\"; mkdir $d";
    bounded(ps, ShellKind::PowerShell);
}

#[test]
fn thousands_of_open_parentheses_with_a_large_variable_do_not_clone_it_without_bound() {
    bounded(&format!("v={}; {} mkdir deep", "x".repeat(100_000), "(".repeat(16_000)), ShellKind::Bash);
    bounded(&format!("v={}; {}", "x".repeat(60_000), "( ) ".repeat(100_000)), ShellKind::Bash);
}

#[test]
fn brace_groups_with_a_huge_number_of_alternatives_are_cut() {
    let alts = vec!["a"; 128_000].join(",");
    bounded(&format!("mkdir {{{alts}}}{{{alts}}}"), ShellKind::Bash);
    bounded(&format!("mkdir {}x{}", "{a,".repeat(5_000), "}".repeat(5_000)), ShellKind::Bash);
}

#[test]
fn a_megabyte_of_ordinary_words_and_a_megabyte_of_quotes_stay_bounded() {
    bounded(&format!("mkdir {}", "a ".repeat(500_000)), ShellKind::Bash);
    bounded(&format!("mkdir {}", "'a' ".repeat(250_000)), ShellKind::Bash);
    bounded(&format!("mkdir {}", "$(".repeat(300_000)), ShellKind::Bash);
    bounded(&format!("Write-Host {}", "(".repeat(900_000)), ShellKind::PowerShell);
}
