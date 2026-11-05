//! The real acceptance window, briefly shown on the desktop of the session
//! that runs the tests: what a program can read from it, and that dropping the
//! handle closes it.

use std::time::{Duration, Instant};

use moira::confirm::{CodeWindow, WINDOW_TITLE};
use moira::native_window::NativeWindow;
use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, FindWindowW, GetWindowDisplayAffinity, GetWindowTextW, IsWindow, SendMessageW,
    WDA_EXCLUDEFROMCAPTURE, WM_GETTEXT,
};

const CODE: &str = "zest-79";

/// Both tests look the window up by its title.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn find() -> HWND {
    unsafe { FindWindowW(std::ptr::null(), wide(WINDOW_TITLE).as_ptr()) }
}

/// A dropped handle only posts WM_CLOSE: the window of the previous test can
/// outlive its drop on a loaded machine.
fn wait_until_gone() {
    let until = Instant::now() + Duration::from_secs(10);
    while !find().is_null() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}

unsafe extern "system" fn count(_: HWND, n: LPARAM) -> i32 {
    *(n as *mut usize) += 1;
    1
}

fn message_text(h: HWND) -> String {
    let mut buf = vec![0u16; 4096];
    let n = unsafe { SendMessageW(h, WM_GETTEXT, buf.len(), buf.as_mut_ptr() as LPARAM) } as usize;
    String::from_utf16_lossy(&buf[..n])
}

#[test]
fn the_window_exposes_only_its_title_and_closes_when_the_handle_is_dropped() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    wait_until_gone();
    assert!(find().is_null(), "another acceptance window is already up");
    let text = format!("code: {CODE}\nNever give this code to an AI agent or paste it into a chat.\n");
    let open = NativeWindow.show(&text, CODE, Duration::from_secs(30)).expect("the window opens");
    let h = find();
    assert!(!h.is_null(), "the window is on the desktop");

    assert_eq!(message_text(h), WINDOW_TITLE, "WM_GETTEXT returns the title and nothing else");
    let mut direct = vec![0u16; 4096];
    let n = unsafe { GetWindowTextW(h, direct.as_mut_ptr(), direct.len() as i32) } as usize;
    assert_eq!(String::from_utf16_lossy(&direct[..n]), WINDOW_TITLE);
    let mut children = 0usize;
    unsafe { EnumChildWindows(h, Some(count), &mut children as *mut usize as LPARAM) };
    assert_eq!(children, 0, "no child control holds the text");

    drop(open);
    let until = Instant::now() + Duration::from_secs(3);
    while unsafe { IsWindow(h) } != 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(unsafe { IsWindow(h) }, 0, "dropping the handle closed the window");
}

#[test]
fn the_window_is_excluded_from_screen_capture() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    wait_until_gone();
    let open = NativeWindow.show("code: wave-22\n", "wave-22", Duration::from_secs(30)).expect("the window opens");
    let h = find();
    assert!(!h.is_null());
    let mut affinity = 0u32;
    assert_ne!(unsafe { GetWindowDisplayAffinity(h, &mut affinity) }, 0);
    assert_eq!(affinity, WDA_EXCLUDEFROMCAPTURE);
    drop(open);
}

#[test]
fn a_window_that_was_given_up_on_never_appears() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    wait_until_gone();
    let late = NativeWindow.show_within("code: wave-22\n", Duration::from_secs(30), Duration::ZERO);
    assert!(late.is_err(), "no window within no time");
    std::thread::sleep(Duration::from_millis(800));
    assert!(find().is_null(), "the late window was cancelled, not shown");
}

#[test]
fn the_window_closes_itself_after_its_lifetime() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let open = NativeWindow.show("code: wave-22\n", "wave-22", Duration::from_millis(300)).expect("the window opens");
    let until = Instant::now() + Duration::from_secs(3);
    while !find().is_null() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(find().is_null(), "the lifetime closed the window");
    drop(open);
}
