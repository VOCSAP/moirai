//! The window that shows a page acceptance code. Its own class, drawn in
//! `WM_PAINT`: no child control holds the text, no edit control exists, and the
//! window answers no clipboard message, so `WM_GETTEXT`, UI Automation and
//! Ctrl+C find only the title. It does not stop a program that reads the screen.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Once};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, DrawTextW, EndPaint, GetStockObject, SelectObject, SetBkMode, COLOR_WINDOW, DEFAULT_GUI_FONT,
    DT_NOPREFIX, DT_WORDBREAK, PAINTSTRUCT, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW, GetWindowLongPtrW,
    IsWindow, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetTimer,
    SetWindowDisplayAffinity, SetWindowLongPtrW, ShowWindow, CREATESTRUCTW, CW_USEDEFAULT, GWLP_USERDATA, IDC_ARROW,
    MSG, SW_SHOW, WDA_EXCLUDEFROMCAPTURE, WM_CLOSE, WM_DESTROY, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_TIMER,
    WNDCLASSW, WS_CAPTION, WS_EX_TOPMOST, WS_SYSMENU,
};

use crate::confirm::{CodeWindow, OpenWindow, WINDOW_TITLE};
use crate::error::{Code, MoiraError};

const CLASS: &str = "MoiraAcceptCode";
const CREATE_WAIT: Duration = Duration::from_secs(2);
const PADDING: i32 = 16;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn failure(why: &str) -> MoiraError {
    MoiraError::new(Code::NotConfirmed, format!("cannot open the acceptance window: {why}"))
}

/// A topmost window on a thread of its own, so that the server never waits
/// for the operator to close it.
pub struct NativeWindow;

impl CodeWindow for NativeWindow {
    fn show(&self, text: &str, _code: &str, lifetime: Duration) -> Result<OpenWindow, MoiraError> {
        self.show_within(text, lifetime, CREATE_WAIT)
    }
}

impl NativeWindow {
    /// [`CodeWindow::show`] with the time allowed for the window to appear.
    pub fn show_within(&self, text: &str, lifetime: Duration, wait: Duration) -> Result<OpenWindow, MoiraError> {
        let text = wide(text);
        let millis = u32::try_from(lifetime.as_millis()).unwrap_or(u32::MAX);
        let (tx, rx) = mpsc::channel::<Result<usize, String>>();
        let cancelled = Arc::new(AtomicBool::new(false));
        let seen_by_thread = cancelled.clone();
        std::thread::Builder::new()
            .name("accept-window".into())
            .spawn(move || unsafe { run(text, millis, tx, &seen_by_thread) })
            .map_err(|e| failure(&e.to_string()))?;
        match rx.recv_timeout(wait) {
            Ok(Ok(hwnd)) => Ok(OpenWindow::new(move || close(hwnd)).with_hwnd(hwnd as isize)),
            Ok(Err(why)) => Err(failure(&why)),
            Err(_) => {
                // Nobody will hold this window: it must not appear later with a code of no challenge.
                cancelled.store(true, Ordering::SeqCst);
                Err(failure("the window was not created in time"))
            }
        }
    }
}

fn close(hwnd: usize) {
    let hwnd = hwnd as HWND;
    unsafe {
        if IsWindow(hwnd) != 0 {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

static REGISTER: Once = Once::new();

unsafe fn run(text: Vec<u16>, lifetime_ms: u32, tx: mpsc::Sender<Result<usize, String>>, cancelled: &AtomicBool) {
    let instance = GetModuleHandleW(std::ptr::null());
    let class = wide(CLASS);
    REGISTER.call_once(|| {
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(proc_),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_WINDOW + 1) as usize as _,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
        };
        RegisterClassW(&wc);
    });
    let data = Box::into_raw(Box::new(text));
    let title = wide(WINDOW_TITLE);
    let hwnd = CreateWindowExW(
        WS_EX_TOPMOST,
        class.as_ptr(),
        title.as_ptr(),
        WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        680,
        320,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        instance,
        data as *const c_void,
    );
    if hwnd.is_null() {
        let _ = tx.send(Err(std::io::Error::last_os_error().to_string()));
        return;
    }
    // Screen-capture APIs get a black window; the operator still sees it. Older Windows refuse: carry on.
    SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
    if cancelled.load(Ordering::SeqCst) {
        DestroyWindow(hwnd);
        return;
    }
    SetTimer(hwnd, 1, lifetime_ms, None);
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
    if tx.send(Ok(hwnd as usize)).is_err() || cancelled.load(Ordering::SeqCst) {
        DestroyWindow(hwnd);
        return;
    }
    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        DispatchMessageW(&msg);
    }
}

unsafe fn paint(hwnd: HWND) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    let text = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Vec<u16>;
    if !text.is_null() {
        let mut area: RECT = std::mem::zeroed();
        GetClientRect(hwnd, &mut area);
        area.left += PADDING;
        area.top += PADDING;
        area.right -= PADDING;
        area.bottom -= PADDING;
        SetBkMode(hdc, TRANSPARENT as _);
        SelectObject(hdc, GetStockObject(DEFAULT_GUI_FONT));
        DrawTextW(hdc, (*text).as_ptr(), -1, &mut area, DT_WORDBREAK | DT_NOPREFIX);
    }
    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn proc_(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            let created = lparam as *const CREATESTRUCTW;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (*created).lpCreateParams as isize);
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_TIMER | WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        WM_NCDESTROY => {
            let text = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Vec<u16>;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !text.is_null() {
                drop(Box::from_raw(text));
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
