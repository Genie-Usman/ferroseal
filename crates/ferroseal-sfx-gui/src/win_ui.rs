//! Native Windows 11 dark-mode Win32 unlock dialog for `ferroseal-sfx-gui`.
//!
//! Zero external GUI frameworks — renders directly via `windows-sys` with DWM dark
//! titlebar, DPI-aware Segoe UI typography, embedded Doge Shield icon, masked passkey
//! input with Show/Hide toggle, live progress bar, and safe worker-thread shutdown.

use crate::MAX_ATTEMPTS;
use ferroseal_sfx::{EphemeralSandbox, SfxPayload};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, GetDeviceCaps, InvalidateRect, RoundRect, SelectObject, SetBkColor, SetBkMode,
    SetTextColor, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FF_SWISS,
    FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH, HFONT, LOGPIXELSY, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, EM_SETPASSWORDCHAR, ODS_DISABLED, ODS_SELECTED,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    DrawIconEx, GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW,
    GetWindowTextLengthW, GetWindowTextW, LoadCursorW, LoadImageW, MessageBoxW, PostMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetWindowLongPtrW, SetWindowTextW, ShowWindow,
    TranslateMessage, BS_OWNERDRAW, CS_HREDRAW, CS_VREDRAW, DI_NORMAL, ES_AUTOHSCROLL, ES_PASSWORD,
    GWLP_USERDATA, HICON, ICON_BIG, ICON_SMALL, IDC_ARROW, IMAGE_ICON, LR_DEFAULTCOLOR,
    MB_ICONERROR, MB_OK, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WM_APP, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_KEYDOWN, WM_PAINT, WM_SETFONT,
    WM_SETICON, WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE,
};
use zeroize::Zeroizing;

const ID_EDIT_PASS: isize = 101;
const ID_BTN_TOGGLE: isize = 102;
const ID_BTN_UNLOCK: isize = 103;
const ID_BTN_CANCEL: isize = 104;

const WM_APP_PROGRESS: u32 = WM_APP + 1;
const WM_APP_AUTH_FAIL: u32 = WM_APP + 2;
const WM_APP_DECRYPT_ERR: u32 = WM_APP + 3;
const WM_APP_SUCCESS: u32 = WM_APP + 4;

// Dark emerald palette (Win32 COLORREF is 0x00BBGGRR)
const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

const COL_BG: COLORREF = rgb(0x0b, 0x11, 0x1b);
const COL_SURFACE: COLORREF = rgb(0x11, 0x19, 0x27);
const COL_INPUT_BG: COLORREF = rgb(0x0d, 0x15, 0x22);
const COL_BORDER: COLORREF = rgb(0x1f, 0x2b, 0x3d);
const COL_BORDER_STRONG: COLORREF = rgb(0x2e, 0x3e, 0x57);
const COL_TEXT: COLORREF = rgb(0xf1, 0xf5, 0xf9);
const COL_TEXT_MUTED: COLORREF = rgb(0x94, 0xa3, 0xb8);
const COL_TEXT_SUBTLE: COLORREF = rgb(0x64, 0x74, 0x8b);
const COL_ACCENT: COLORREF = rgb(0x10, 0xb9, 0x81);
const COL_ACCENT_DARK: COLORREF = rgb(0x05, 0x96, 0x69);
const COL_ACCENT_BG: COLORREF = rgb(0x0e, 0x2c, 0x25);
const COL_ACCENT_TEXT: COLORREF = rgb(0x04, 0x13, 0x0d);
const COL_DANGER: COLORREF = rgb(0xf8, 0x71, 0x71);
const COL_DANGER_BG: COLORREF = rgb(0x2b, 0x14, 0x1b);
const COL_DANGER_BORDER: COLORREF = rgb(0x7f, 0x1d, 0x1d);
const COL_WARN: COLORREF = rgb(0xfb, 0xbf, 0x24);
const COL_WARN_BG: COLORREF = rgb(0x2a, 0x21, 0x11);

struct WindowState {
    dpi: i32,
    payload: Option<Arc<SfxPayload>>,
    is_preview: bool,
    is_busy: bool,
    is_locked_out: bool,
    show_pass: bool,
    progress_pct: u32,
    attempts: u32,
    subtitle: String,
    cipher_badge: String,
    size_badge: String,
    status_text: String,
    error_text: String,
    hwnd_edit: HWND,
    hwnd_toggle: HWND,
    hwnd_unlock: HWND,
    hwnd_cancel: HWND,
    font_title: HFONT,
    font_body: HFONT,
    font_small: HFONT,
    font_bold: HFONT,
    brush_bg: HBRUSH,
    brush_input: HBRUSH,
    icon_header: HICON,
    cancel_flag: Arc<AtomicBool>,
    worker_handle: Option<JoinHandle<()>>,
    worker_error: Arc<Mutex<Option<String>>>,
    sandbox_slot: Arc<Mutex<Option<(EphemeralSandbox, String)>>>,
}

impl WindowState {
    fn s(&self, px: i32) -> i32 {
        (px * self.dpi + 48) / 96
    }

    fn join_worker(&mut self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WindowState {
    fn drop(&mut self) {
        self.join_worker();
        // SAFETY: All GDI handles below were created by `CreateFontW` / `CreateSolidBrush`
        // owned exclusively by `WindowState`, and are deleted once on drop.
        unsafe {
            for font in [
                self.font_title,
                self.font_body,
                self.font_small,
                self.font_bold,
            ] {
                if !font.is_null() {
                    DeleteObject(font.cast());
                }
            }
            if !self.brush_bg.is_null() {
                DeleteObject(self.brush_bg.cast());
            }
            if !self.brush_input.is_null() {
                DeleteObject(self.brush_input.cast());
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub(crate) fn show_error_box(message: &str) {
    let title = to_wide("FerroSeal — Error");
    let text = to_wide(message);
    // SAFETY: `text` and `title` are valid NUL-terminated UTF-16 buffers outliving the call.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

pub(crate) fn run(payload_opt: Option<SfxPayload>) -> Option<(EphemeralSandbox, String)> {
    // SAFETY: `GetModuleHandleW(null)` returns the current executable's module handle.
    let hinstance: HINSTANCE = unsafe { GetModuleHandleW(std::ptr::null()) };

    // Determine primary monitor DPI cleanly
    let dpi = {
        // SAFETY: `GetDC(null)` / `GetDeviceCaps` / `ReleaseDC` query primary screen DPI.
        unsafe {
            let hdc = windows_sys::Win32::Graphics::Gdi::GetDC(std::ptr::null_mut());
            if hdc.is_null() {
                96
            } else {
                #[allow(clippy::cast_possible_wrap)]
                let val = GetDeviceCaps(hdc, LOGPIXELSY as i32);
                windows_sys::Win32::Graphics::Gdi::ReleaseDC(std::ptr::null_mut(), hdc);
                if val > 0 {
                    val
                } else {
                    96
                }
            }
        }
    };

    let scale = |px: i32| (px * dpi + 48) / 96;

    let class_name = to_wide("FerroSealNativeSfxUnlockWnd");
    const EMBEDDED_ICO: &[u8] = include_bytes!("../assets/icon.ico");

    /// Parse an `.ico` container in memory and construct an `HICON` at the desired pixel size.
    /// Works identically across MSVC and GNU toolchains even if external `windres` is absent.
    fn load_icon_from_embedded_ico(desired_px: i32) -> HICON {
        if EMBEDDED_ICO.len() < 6 {
            return std::ptr::null_mut();
        }
        let count = usize::from(u16::from_le_bytes([EMBEDDED_ICO[4], EMBEDDED_ICO[5]]));
        let mut best: Option<(usize, usize, i32)> = None;
        for idx in 0..count {
            let entry_off = 6 + idx * 16;
            if entry_off + 16 > EMBEDDED_ICO.len() {
                break;
            }
            let w_raw = EMBEDDED_ICO[entry_off];
            let w = if w_raw == 0 { 256 } else { i32::from(w_raw) };
            let size = u32::from_le_bytes([
                EMBEDDED_ICO[entry_off + 8],
                EMBEDDED_ICO[entry_off + 9],
                EMBEDDED_ICO[entry_off + 10],
                EMBEDDED_ICO[entry_off + 11],
            ]) as usize;
            let offset = u32::from_le_bytes([
                EMBEDDED_ICO[entry_off + 12],
                EMBEDDED_ICO[entry_off + 13],
                EMBEDDED_ICO[entry_off + 14],
                EMBEDDED_ICO[entry_off + 15],
            ]) as usize;
            if offset
                .checked_add(size)
                .is_some_and(|end| end <= EMBEDDED_ICO.len())
            {
                let diff = (w - desired_px).abs();
                if best.is_none_or(|(_, _, best_diff)| diff < best_diff) {
                    best = Some((offset, size, diff));
                }
            }
        }
        let Some((offset, size, _)) = best else {
            return std::ptr::null_mut();
        };
        let slice = &EMBEDDED_ICO[offset..offset + size];
        // SAFETY: `slice` is a bounds-checked ICO/PNG icon frame; `CreateIconFromResourceEx`
        // only reads from the buffer for the duration of the call.
        unsafe {
            CreateIconFromResourceEx(
                slice.as_ptr(),
                u32::try_from(slice.len()).unwrap_or(0),
                1,
                0x0003_0000,
                desired_px,
                desired_px,
                LR_DEFAULTCOLOR,
            )
        }
    }

    // Load Doge Shield icon from Win32 resource or embedded `.ico` bytes
    let load_embedded_icon = |sz: i32| -> HICON {
        // SAFETY: `hinstance` is our valid module handle.
        let from_res = unsafe {
            let mut h = LoadImageW(hinstance, 1usize as *const u16, IMAGE_ICON, sz, sz, 0) as HICON;
            if h.is_null() {
                let name = to_wide("1");
                h = LoadImageW(hinstance, name.as_ptr(), IMAGE_ICON, sz, sz, 0) as HICON;
            }
            h
        };
        if !from_res.is_null() {
            from_res
        } else {
            load_icon_from_embedded_ico(sz)
        }
    };
    let icon_big = load_embedded_icon(scale(32));
    let icon_small = load_embedded_icon(scale(16));
    let icon_header = load_embedded_icon(scale(44));
    // SAFETY: Standard Win32 arrow cursor lookup.
    let cursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) };

    // SAFETY: Standard Win32 GDI brush creation.
    let brush_bg = unsafe { CreateSolidBrush(COL_BG) };
    // SAFETY: Standard Win32 GDI brush creation.
    let brush_input = unsafe { CreateSolidBrush(COL_INPUT_BG) };

    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0),
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: icon_big,
        hCursor: cursor,
        hbrBackground: brush_bg,
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: icon_small,
    };

    // SAFETY: `wc` is fully initialized with valid pointers for the duration of `RegisterClassExW`.
    if unsafe { RegisterClassExW(&raw const wc) } == 0 {
        return None;
    }

    let is_preview = payload_opt.is_none();
    let (subtitle, cipher_badge, size_badge) = match payload_opt.as_ref() {
        Some(p) => {
            let cipher = format!(
                "{:?}{}",
                p.header.cipher_suite,
                if p.header.compression != ferroseal_core::compress::CompressionAlgorithm::None {
                    format!(" • {:?}", p.header.compression)
                } else {
                    String::new()
                }
            );
            let size = format!("{:.2} MB", p.file_len as f64 / (1024.0 * 1024.0));
            (
                "Authenticated .epkg Protected Application".to_string(),
                cipher,
                size,
            )
        }
        None => (
            "No embedded payload attached".to_string(),
            "Native SFX Stub".to_string(),
            "Ready".to_string(),
        ),
    };

    let make_font = |pt_px: i32, weight: i32| -> HFONT {
        let face = to_wide("Segoe UI");
        // SAFETY: `face` is NUL-terminated UTF-16 and all font parameters are valid Win32 constants.
        unsafe {
            CreateFontW(
                -scale(pt_px),
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                OUT_DEFAULT_PRECIS as u32,
                CLIP_DEFAULT_PRECIS as u32,
                CLEARTYPE_QUALITY as u32,
                (DEFAULT_PITCH | FF_SWISS) as u32,
                face.as_ptr(),
            )
        }
    };

    let sandbox_slot = Arc::new(Mutex::new(None));
    let state = Box::new(WindowState {
        dpi,
        payload: payload_opt.map(Arc::new),
        is_preview,
        is_busy: false,
        is_locked_out: false,
        show_pass: false,
        progress_pct: 0,
        attempts: 0,
        subtitle,
        cipher_badge,
        size_badge,
        status_text: String::new(),
        error_text: String::new(),
        hwnd_edit: std::ptr::null_mut(),
        hwnd_toggle: std::ptr::null_mut(),
        hwnd_unlock: std::ptr::null_mut(),
        hwnd_cancel: std::ptr::null_mut(),
        font_title: make_font(17, FW_BOLD as i32),
        font_body: make_font(14, FW_NORMAL as i32),
        font_small: make_font(12, FW_NORMAL as i32),
        font_bold: make_font(13, FW_SEMIBOLD as i32),
        brush_bg,
        brush_input,
        icon_header,
        cancel_flag: Arc::new(AtomicBool::new(false)),
        worker_handle: None,
        worker_error: Arc::new(Mutex::new(None)),
        sandbox_slot: Arc::clone(&sandbox_slot),
    });

    let win_w = scale(492);
    let win_h = scale(366);
    // SAFETY: `GetSystemMetrics` safely queries screen dimensions.
    let (scr_w, scr_h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let x = ((scr_w - win_w) / 2).max(0);
    let y = ((scr_h - win_h) / 2).max(0);

    let title = to_wide("FerroSeal — Unlock Protected Application");
    let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;

    // SAFETY: `class_name` and `title` are NUL-terminated UTF-16 strings; `hinstance` is valid.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            x,
            y,
            win_w,
            win_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            std::ptr::null(),
        )
    };

    if hwnd.is_null() {
        return None;
    }

    // Enable Windows 10/11 dark titlebar
    let dark_mode: i32 = 1;
    // SAFETY: `DwmSetWindowAttribute` reads 4 bytes from `dark_mode` for valid `hwnd`.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&raw const dark_mode).cast(),
            u32::try_from(std::mem::size_of::<i32>()).unwrap_or(4),
        );
        if !icon_big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, icon_big as LPARAM);
        }
        if !icon_small.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, icon_small as LPARAM);
        }
    }

    let state_ptr = Box::into_raw(state);
    // SAFETY: `hwnd` is valid; `state_ptr` remains alive until reclaimed after the message loop.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
    }

    create_child_controls(hwnd, hinstance, state_ptr);

    // SAFETY: `hwnd` is valid.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        let st = &*state_ptr;
        if !st.is_preview && !st.hwnd_edit.is_null() {
            SetFocus(st.hwnd_edit);
        }
    }

    // Main message loop with Enter / Escape keyboard shortcuts
    // SAFETY: `MSG` is a POD Win32 struct where all-zeroes is valid.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: Standard Win32 message pump.
        let ret = unsafe { GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) };
        if ret <= 0 {
            break;
        }
        if msg.message == WM_KEYDOWN {
            if msg.wParam == VK_RETURN as usize {
                // SAFETY: `hwnd` is our valid top-level dialog window.
                unsafe {
                    PostMessageW(hwnd, WM_COMMAND, ID_BTN_UNLOCK as WPARAM, 0);
                }
                continue;
            }
            if msg.wParam == VK_ESCAPE as usize {
                // SAFETY: `hwnd` is our valid top-level dialog window.
                unsafe {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                continue;
            }
        }
        // SAFETY: Standard Win32 message translation and dispatch.
        unsafe {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }

    // Reclaim Box<WindowState>, which joins any active worker thread and releases GDI handles
    // SAFETY: `state_ptr` was allocated via `Box::into_raw` and is reclaimed exactly once here
    // after the window has been destroyed and the message loop has exited.
    let state_box = unsafe { Box::from_raw(state_ptr) };
    drop(state_box);

    sandbox_slot.lock().ok().and_then(|mut g| g.take())
}

fn create_child_controls(hwnd: HWND, hinstance: HINSTANCE, state_ptr: *mut WindowState) {
    // SAFETY: `state_ptr` is uniquely owned on the UI thread during window initialization.
    let st = unsafe { &mut *state_ptr };
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `hwnd` is valid.
    unsafe {
        GetClientRect(hwnd, &raw mut rc);
    }
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;

    let pad = st.s(20);
    let card_x = pad;
    let card_w = cw - pad * 2;
    let input_y = st.s(134);
    let input_h = st.s(30);
    let toggle_w = st.s(64);
    let gap = st.s(8);
    let input_x = card_x + st.s(14);
    let input_w = card_w - st.s(28) - toggle_w - gap;

    let edit_cls = to_wide("EDIT");
    let btn_cls = to_wide("BUTTON");
    let empty = to_wide("");
    let show_lbl = to_wide("Show");
    let cancel_lbl = to_wide("Cancel");
    let unlock_lbl = to_wide("Unlock & Launch");

    // SAFETY: All strings are NUL-terminated UTF-16; `hwnd` and `hinstance` are valid.
    unsafe {
        st.hwnd_edit = CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            empty.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (ES_PASSWORD as u32) | (ES_AUTOHSCROLL as u32),
            input_x,
            input_y,
            input_w,
            input_h,
            hwnd,
            ID_EDIT_PASS as _,
            hinstance,
            std::ptr::null(),
        );
        SendMessageW(st.hwnd_edit, WM_SETFONT, st.font_body as WPARAM, 1);
        SendMessageW(st.hwnd_edit, EM_SETPASSWORDCHAR, '●' as WPARAM, 0);

        st.hwnd_toggle = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            show_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_OWNERDRAW as u32),
            input_x + input_w + gap,
            input_y - st.s(2),
            toggle_w,
            input_h + st.s(4),
            hwnd,
            ID_BTN_TOGGLE as _,
            hinstance,
            std::ptr::null(),
        );

        let btn_h = st.s(36);
        let btn_y = ch - st.s(68);
        let unlock_w = st.s(142);
        let cancel_w = st.s(84);

        st.hwnd_unlock = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            unlock_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_OWNERDRAW as u32),
            cw - pad - unlock_w,
            btn_y,
            unlock_w,
            btn_h,
            hwnd,
            ID_BTN_UNLOCK as _,
            hinstance,
            std::ptr::null(),
        );

        st.hwnd_cancel = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            cancel_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_OWNERDRAW as u32),
            cw - pad - unlock_w - st.s(10) - cancel_w,
            btn_y,
            cancel_w,
            btn_h,
            hwnd,
            ID_BTN_CANCEL as _,
            hinstance,
            std::ptr::null(),
        );

        if st.is_preview {
            EnableWindow(st.hwnd_edit, 0);
            EnableWindow(st.hwnd_unlock, 0);
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: `GWLP_USERDATA` holds our `WindowState` pointer set right after `CreateWindowExW`.
    let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState };

    if state_ptr.is_null() {
        // SAFETY: Fallback to default Win32 handler before state is attached.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    // SAFETY: UI thread has exclusive access to `WindowState` inside `wnd_proc`.
    let st = unsafe { &mut *state_ptr };

    match msg {
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let hdc = wparam as windows_sys::Win32::Graphics::Gdi::HDC;
            // SAFETY: `hdc` is a valid device context passed by `WM_CTLCOLOREDIT`/`WM_CTLCOLORSTATIC`.
            unsafe {
                SetTextColor(
                    hdc,
                    if st.is_preview {
                        COL_TEXT_SUBTLE
                    } else {
                        COL_TEXT
                    },
                );
                SetBkColor(hdc, COL_INPUT_BG);
            }
            st.brush_input as LRESULT
        }
        WM_DRAWITEM => {
            // SAFETY: `lparam` points to a valid `DRAWITEMSTRUCT` supplied by Windows.
            let dis = unsafe { &*(lparam as *const DRAWITEMSTRUCT) };
            paint_owner_draw_button(st, dis);
            1
        }
        WM_PAINT => {
            paint_window(hwnd, st);
            0
        }
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as isize;
            match id {
                ID_BTN_TOGGLE => {
                    if !st.is_busy {
                        st.show_pass = !st.show_pass;
                        let ch = if st.show_pass { 0 } else { '●' as WPARAM };
                        let lbl = to_wide(if st.show_pass { "Hide" } else { "Show" });
                        // SAFETY: Child control handles are valid.
                        unsafe {
                            SendMessageW(st.hwnd_edit, EM_SETPASSWORDCHAR, ch, 0);
                            SetWindowTextW(st.hwnd_toggle, lbl.as_ptr());
                            InvalidateRect(st.hwnd_edit, std::ptr::null(), 1);
                            InvalidateRect(st.hwnd_toggle, std::ptr::null(), 1);
                        }
                    }
                    0
                }
                ID_BTN_CANCEL => {
                    // SAFETY: Request clean close via `WM_CLOSE`.
                    unsafe {
                        PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                    0
                }
                ID_BTN_UNLOCK => {
                    if !st.is_busy && !st.is_preview && !st.is_locked_out {
                        start_unlock(hwnd, st);
                    }
                    0
                }
                _ => {
                    // SAFETY: Forward unhandled commands to default proc.
                    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
                }
            }
        }
        WM_APP_PROGRESS => {
            st.progress_pct = u32::try_from(wparam).unwrap_or(0).min(100);
            if st.progress_pct >= 25 {
                st.status_text = "Decrypting and verifying AEAD chunk tags...".to_string();
            }
            // SAFETY: Trigger repaint for updated progress bar.
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_APP_AUTH_FAIL => {
            st.join_worker();
            st.is_busy = false;
            st.progress_pct = 0;
            st.status_text.clear();
            st.attempts = st.attempts.saturating_add(1);
            let remaining = MAX_ATTEMPTS.saturating_sub(st.attempts);
            if remaining == 0 {
                st.is_locked_out = true;
                st.error_text =
                    "Access Denied: Maximum passkey attempts exceeded. Close window to exit."
                        .to_string();
            } else {
                st.error_text = format!(
                    "Authentication failed — incorrect passkey or key. ({remaining} {} remaining)",
                    if remaining == 1 {
                        "attempt"
                    } else {
                        "attempts"
                    }
                );
            }
            sync_controls_enabled(hwnd, st);
            0
        }
        WM_APP_DECRYPT_ERR => {
            st.join_worker();
            st.is_busy = false;
            st.progress_pct = 0;
            st.status_text.clear();
            let err_msg = st
                .worker_error
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .unwrap_or_else(|| "Decryption failed.".to_string());
            st.error_text = err_msg;
            sync_controls_enabled(hwnd, st);
            0
        }
        WM_APP_SUCCESS => {
            st.join_worker();
            // SAFETY: Destroy window now that sandbox is stored and worker has exited cleanly.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            // Cancel and join worker BEFORE destroying window so EphemeralSandbox::drop shreds temp files
            st.join_worker();
            // SAFETY: Destroy window cleanly.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: Clear user pointer before exiting message loop.
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
            }
            0
        }
        _ => {
            // SAFETY: Default Win32 message handling.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn sync_controls_enabled(hwnd: HWND, st: &WindowState) {
    let can_input = i32::from(!st.is_busy && !st.is_preview && !st.is_locked_out);
    let can_toggle = i32::from(!st.is_busy && !st.is_locked_out);
    let unlock_lbl = to_wide(if st.is_busy {
        "Unlocking..."
    } else {
        "Unlock & Launch"
    });
    // SAFETY: All child handles and `hwnd` are valid.
    unsafe {
        EnableWindow(st.hwnd_edit, can_input);
        EnableWindow(st.hwnd_unlock, can_input);
        EnableWindow(st.hwnd_toggle, can_toggle);
        SetWindowTextW(st.hwnd_unlock, unlock_lbl.as_ptr());
        if can_input != 0 {
            SetFocus(st.hwnd_edit);
        }
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

fn start_unlock(hwnd: HWND, st: &mut WindowState) {
    // Read passkey from Win32 Edit control into zeroizing buffer and immediately clear control text
    let passkey = {
        // SAFETY: `st.hwnd_edit` is a valid Win32 EDIT handle.
        let len = unsafe { GetWindowTextLengthW(st.hwnd_edit) };
        if len <= 0 {
            st.error_text = "Please enter a passkey or private identity key.".to_string();
            // SAFETY: Trigger repaint to show validation message.
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            return;
        }
        let buf_len = usize::try_from(len).unwrap_or(0) + 1;
        let mut wide = Zeroizing::new(vec![0u16; buf_len]);
        // SAFETY: `wide` has space for `len + 1` UTF-16 code units.
        let copied = unsafe {
            GetWindowTextW(
                st.hwnd_edit,
                wide.as_mut_ptr(),
                i32::try_from(buf_len).unwrap_or(1),
            )
        };
        let empty = to_wide("");
        // SAFETY: Immediately wipe password text out of the Win32 EDIT buffer.
        unsafe {
            SetWindowTextW(st.hwnd_edit, empty.as_ptr());
        }
        let actual = usize::try_from(copied.max(0)).unwrap_or(0);
        Zeroizing::new(String::from_utf16_lossy(&wide[..actual]))
    };

    let Some(payload_arc) = st.payload.as_ref().map(Arc::clone) else {
        return;
    };

    st.join_worker();
    st.cancel_flag.store(false, Ordering::SeqCst);
    st.is_busy = true;
    st.progress_pct = 15;
    st.error_text.clear();
    st.status_text = "Deriving key (Argon2id / PQC) and authenticating header...".to_string();
    sync_controls_enabled(hwnd, st);

    let hwnd_raw = hwnd as usize;
    let cancel_flag = Arc::clone(&st.cancel_flag);
    let sandbox_slot = Arc::clone(&st.sandbox_slot);
    let worker_error = Arc::clone(&st.worker_error);

    st.worker_handle = Some(std::thread::spawn(move || {
        let post = |msg: u32, wp: WPARAM| {
            // SAFETY: `PostMessageW` is thread-safe and safely fails if window was closed.
            unsafe {
                PostMessageW(hwnd_raw as HWND, msg, wp, 0);
            }
        };

        let dek = match payload_arc.unlock_dek(&passkey) {
            Ok(k) => k,
            Err(_) => {
                if !cancel_flag.load(Ordering::Relaxed) {
                    post(WM_APP_AUTH_FAIL, 0);
                }
                return;
            }
        };

        if cancel_flag.load(Ordering::Relaxed) {
            return;
        }

        let target_filename = payload_arc.target_filename();
        post(WM_APP_PROGRESS, 25);

        let mut last_pct: u32 = 25;
        let res = EphemeralSandbox::decrypt_from_payload_into_sandbox(
            &payload_arc,
            &dek,
            &target_filename,
            Some(&cancel_flag),
            |done, total| {
                if total == 0 {
                    return;
                }
                let pct = 25 + u32::try_from((done.saturating_mul(75)) / total).unwrap_or(75);
                if pct > last_pct {
                    last_pct = pct;
                    post(WM_APP_PROGRESS, pct as WPARAM);
                }
            },
        );

        if cancel_flag.load(Ordering::Relaxed) {
            return;
        }

        match res {
            Ok(sb) => {
                if let Ok(mut g) = sandbox_slot.lock() {
                    *g = Some((sb, target_filename));
                }
                post(WM_APP_PROGRESS, 100);
                post(WM_APP_SUCCESS, 0);
            }
            Err(err) => {
                if let Ok(mut g) = worker_error.lock() {
                    *g = Some(err);
                }
                post(WM_APP_DECRYPT_ERR, 0);
            }
        }
    }));
}

fn draw_rounded_box(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    rc: RECT,
    radius: i32,
    fill: COLORREF,
    border: COLORREF,
) {
    // SAFETY: Standard Win32 GDI pen/brush selection, drawing, and cleanup.
    unsafe {
        let brush = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, 1, border);
        let old_b = SelectObject(hdc, brush.cast());
        let old_p = SelectObject(hdc, pen.cast());
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        DeleteObject(brush.cast());
        DeleteObject(pen.cast());
    }
}

fn draw_text_line(
    hdc: windows_sys::Win32::Graphics::Gdi::HDC,
    text: &str,
    mut rc: RECT,
    font: HFONT,
    color: COLORREF,
    flags: u32,
) {
    let wide = to_wide(text);
    // SAFETY: `wide` is NUL-terminated UTF-16 and `hdc` is active during paint.
    unsafe {
        let old_f = SelectObject(hdc, font.cast());
        SetTextColor(hdc, color);
        SetBkMode(hdc, TRANSPARENT as i32);
        DrawTextW(hdc, wide.as_ptr(), -1, &raw mut rc, flags | DT_NOPREFIX);
        SelectObject(hdc, old_f);
    }
}

fn paint_owner_draw_button(st: &WindowState, dis: &DRAWITEMSTRUCT) {
    let is_primary = dis.CtlID == u32::try_from(ID_BTN_UNLOCK).unwrap_or(0);
    let is_disabled = (dis.itemState & ODS_DISABLED) != 0;
    let is_pressed = (dis.itemState & ODS_SELECTED) != 0;

    let (fill, border, text_col) = if is_primary {
        if is_disabled {
            (COL_ACCENT_BG, COL_ACCENT_BG, COL_TEXT_SUBTLE)
        } else if is_pressed {
            (COL_ACCENT_DARK, COL_ACCENT_DARK, COL_ACCENT_TEXT)
        } else {
            (COL_ACCENT, COL_ACCENT, COL_ACCENT_TEXT)
        }
    } else if is_disabled {
        (COL_SURFACE, COL_BORDER, COL_TEXT_SUBTLE)
    } else if is_pressed {
        (COL_BORDER, COL_BORDER_STRONG, COL_TEXT)
    } else {
        (COL_SURFACE, COL_BORDER_STRONG, COL_TEXT)
    };

    // SAFETY: `dis.hDC` is valid for the duration of `WM_DRAWITEM`.
    unsafe {
        FillRect(dis.hDC, &raw const dis.rcItem, st.brush_bg);
    }
    draw_rounded_box(dis.hDC, dis.rcItem, st.s(8), fill, border);

    let mut label_buf = [0u16; 64];
    // SAFETY: `dis.hwndItem` is the button handle; `label_buf` has 64 UTF-16 code units.
    let len = unsafe { GetWindowTextW(dis.hwndItem, label_buf.as_mut_ptr(), 64) };
    let label = String::from_utf16_lossy(&label_buf[..usize::try_from(len.max(0)).unwrap_or(0)]);

    draw_text_line(
        dis.hDC,
        &label,
        dis.rcItem,
        st.font_bold,
        text_col,
        DT_SINGLELINE | DT_VCENTER | windows_sys::Win32::Graphics::Gdi::DT_CENTER,
    );
}

fn paint_window(hwnd: HWND, st: &WindowState) {
    // SAFETY: `PAINTSTRUCT` is POD; `BeginPaint` / `EndPaint` pair around GDI drawing.
    unsafe {
        let mut ps: PAINTSTRUCT = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &raw mut ps);
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        GetClientRect(hwnd, &raw mut rc);
        let cw = rc.right - rc.left;
        let ch = rc.bottom - rc.top;

        FillRect(hdc, &raw const rc, st.brush_bg);

        let pad = st.s(20);

        // 1. Header Icon Tile (52x52)
        let icon_box = RECT {
            left: pad,
            top: pad,
            right: pad + st.s(54),
            bottom: pad + st.s(54),
        };
        draw_rounded_box(hdc, icon_box, st.s(12), COL_SURFACE, COL_BORDER_STRONG);
        if !st.icon_header.is_null() {
            DrawIconEx(
                hdc,
                icon_box.left + st.s(5),
                icon_box.top + st.s(5),
                st.icon_header,
                st.s(44),
                st.s(44),
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
        }

        // Header Title & Subtitle
        let text_x = icon_box.right + st.s(14);
        draw_text_line(
            hdc,
            "Unlock Protected Application",
            RECT {
                left: text_x,
                top: pad,
                right: cw - pad,
                bottom: pad + st.s(22),
            },
            st.font_title,
            COL_TEXT,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text_line(
            hdc,
            &st.subtitle,
            RECT {
                left: text_x,
                top: pad + st.s(22),
                right: cw - pad,
                bottom: pad + st.s(38),
            },
            st.font_small,
            COL_TEXT_MUTED,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Crypto & Size Pills
        let pill_y = pad + st.s(40);
        let pill1_w = st.s(128);
        let pill1 = RECT {
            left: text_x,
            top: pill_y,
            right: text_x + pill1_w,
            bottom: pill_y + st.s(20),
        };
        draw_rounded_box(hdc, pill1, st.s(6), COL_ACCENT_BG, COL_ACCENT_BG);
        draw_text_line(
            hdc,
            &st.cipher_badge,
            pill1,
            st.font_small,
            COL_ACCENT,
            DT_SINGLELINE | DT_VCENTER | windows_sys::Win32::Graphics::Gdi::DT_CENTER,
        );

        let pill2 = RECT {
            left: pill1.right + st.s(8),
            top: pill_y,
            right: pill1.right + st.s(82),
            bottom: pill_y + st.s(20),
        };
        draw_rounded_box(hdc, pill2, st.s(6), COL_SURFACE, COL_BORDER);
        draw_text_line(
            hdc,
            &st.size_badge,
            pill2,
            st.font_small,
            COL_TEXT_MUTED,
            DT_SINGLELINE | DT_VCENTER | windows_sys::Win32::Graphics::Gdi::DT_CENTER,
        );

        // 2. Passkey Input Card
        let card = RECT {
            left: pad,
            top: st.s(96),
            right: cw - pad,
            bottom: st.s(202),
        };
        draw_rounded_box(hdc, card, st.s(10), COL_SURFACE, COL_BORDER);

        draw_text_line(
            hdc,
            "Passkey or Private Identity Key (epkg-pq-sec:... / epkg-sec:...)",
            RECT {
                left: card.left + st.s(14),
                top: card.top + st.s(12),
                right: card.right - st.s(14),
                bottom: card.top + st.s(30),
            },
            st.font_bold,
            COL_TEXT_MUTED,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Border frame around native EDIT box
        let edit_frame = RECT {
            left: card.left + st.s(12),
            top: st.s(131),
            right: card.right - st.s(14) - st.s(64) - st.s(8) + st.s(2),
            bottom: st.s(167),
        };
        draw_rounded_box(hdc, edit_frame, st.s(6), COL_INPUT_BG, COL_BORDER_STRONG);

        draw_text_line(
            hdc,
            "Decrypts in O(1) memory into an ephemeral sandbox and shreds on exit.",
            RECT {
                left: card.left + st.s(14),
                top: st.s(174),
                right: card.right - st.s(14),
                bottom: card.bottom - st.s(8),
            },
            st.font_small,
            COL_TEXT_SUBTLE,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // 3. Feedback / Progress Area
        let fb_top = st.s(212);
        let fb_bottom = ch - st.s(78);
        if st.is_preview {
            let banner = RECT {
                left: pad,
                top: fb_top,
                right: cw - pad,
                bottom: fb_top + st.s(38),
            };
            draw_rounded_box(hdc, banner, st.s(8), COL_WARN_BG, COL_WARN);
            draw_text_line(
                hdc,
                "Launcher stub preview — pack an app with: ferroseal pack --gui <app>",
                RECT {
                    left: banner.left + st.s(10),
                    top: banner.top + st.s(6),
                    right: banner.right - st.s(10),
                    bottom: banner.bottom - st.s(6),
                },
                st.font_small,
                COL_WARN,
                DT_LEFT | DT_WORDBREAK,
            );
        } else if !st.error_text.is_empty() {
            let banner = RECT {
                left: pad,
                top: fb_top,
                right: cw - pad,
                bottom: fb_bottom.min(fb_top + st.s(42)),
            };
            draw_rounded_box(hdc, banner, st.s(8), COL_DANGER_BG, COL_DANGER_BORDER);
            draw_text_line(
                hdc,
                &st.error_text,
                RECT {
                    left: banner.left + st.s(10),
                    top: banner.top + st.s(6),
                    right: banner.right - st.s(10),
                    bottom: banner.bottom - st.s(6),
                },
                st.font_small,
                COL_DANGER,
                DT_LEFT | DT_WORDBREAK,
            );
        } else if st.is_busy {
            draw_text_line(
                hdc,
                &st.status_text,
                RECT {
                    left: pad,
                    top: fb_top,
                    right: cw - pad,
                    bottom: fb_top + st.s(18),
                },
                st.font_small,
                COL_ACCENT,
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let bar_track = RECT {
                left: pad,
                top: fb_top + st.s(22),
                right: cw - pad,
                bottom: fb_top + st.s(30),
            };
            draw_rounded_box(hdc, bar_track, st.s(4), COL_SURFACE, COL_BORDER);
            let fill_w = ((bar_track.right - bar_track.left) * st.progress_pct as i32) / 100;
            if fill_w > 0 {
                let bar_fill = RECT {
                    left: bar_track.left,
                    top: bar_track.top,
                    right: (bar_track.left + fill_w).min(bar_track.right),
                    bottom: bar_track.bottom,
                };
                draw_rounded_box(hdc, bar_fill, st.s(4), COL_ACCENT, COL_ACCENT);
            }
        }

        // 4. Footer
        draw_text_line(
            hdc,
            "FerroSeal • Authenticated .epkg Container",
            RECT {
                left: pad,
                top: ch - st.s(24),
                right: cw - pad,
                bottom: ch - st.s(6),
            },
            st.font_small,
            COL_TEXT_SUBTLE,
            DT_LEFT | DT_SINGLELINE,
        );

        EndPaint(hwnd, &raw const ps);
    }
}
