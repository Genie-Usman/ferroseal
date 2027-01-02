//! Native Windows 11 dark-mode Win32 unlock dialog for `ferroseal-sfx-gui`.
//!
//! Zero external GUI frameworks — renders directly via `windows-sys` with DWM dark
//! titlebar, DPI-aware Segoe UI typography, embedded Doge Shield icon, masked passkey
//! input with Show/Hide toggle, live progress bar, non-aliasing `RefCell` state
//! management across Win32 message re-entrancy, and safe worker-thread shutdown.

use crate::MAX_ATTEMPTS;
use ferroseal_sfx::{EphemeralSandbox, SfxPayload};
use std::cell::{Cell, RefCell};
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
    DT_CALCRECT, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER,
    DT_WORDBREAK, FF_SWISS, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH, HFONT, LOGPIXELSY,
    OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, EM_EMPTYUNDOBUFFER, EM_SETPASSWORDCHAR, ODS_DISABLED, ODS_SELECTED,
};
use windows_sys::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, SetFocus, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CreateIconFromResourceEx, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyWindow, DispatchMessageW, DrawIconEx, GetClientRect, GetMessageW, GetSystemMetrics,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW, IsWindow,
    LoadCursorW, LoadImageW, MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage,
    RegisterClassExW, SendMessageW, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    TranslateMessage, UnregisterClassW, BN_CLICKED, BS_OWNERDRAW, CS_HREDRAW, CS_VREDRAW,
    DI_NORMAL, ES_AUTOHSCROLL, ES_PASSWORD, GWLP_USERDATA, HICON, ICON_BIG, ICON_SMALL, IDC_ARROW,
    IMAGE_ICON, LR_DEFAULTCOLOR, MB_ICONERROR, MB_OK, MSG, SM_CXSCREEN, SM_CYSCREEN,
    SWP_NOACTIVATE, SWP_NOZORDER, SW_SHOW, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM, WM_KEYDOWN, WM_PAINT, WM_SETFONT,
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

const EMBEDDED_ICO: &[u8] = include_bytes!("../assets/icon.ico");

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

const fn scale_px(px: i32, dpi: i32) -> i32 {
    (px * dpi + 48) / 96
}

/// DPI-scaled GDI font set recreated dynamically on `WM_DPICHANGED`.
struct FontSet {
    font_title: HFONT,
    font_body: HFONT,
    font_small: HFONT,
    font_bold: HFONT,
}

impl FontSet {
    fn create(dpi: i32) -> Self {
        let make_font = |pt_px: i32, weight: i32| -> HFONT {
            let face = to_wide("Segoe UI");
            // SAFETY: `face` is NUL-terminated UTF-16 and all font parameters are valid Win32 constants.
            unsafe {
                CreateFontW(
                    -scale_px(pt_px, dpi),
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
        Self {
            font_title: make_font(17, FW_BOLD as i32),
            font_body: make_font(14, FW_NORMAL as i32),
            font_small: make_font(12, FW_NORMAL as i32),
            font_bold: make_font(13, FW_SEMIBOLD as i32),
        }
    }
}

impl Drop for FontSet {
    fn drop(&mut self) {
        // SAFETY: Every HFONT handle below is owned exclusively by `FontSet` and released once.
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
        }
    }
}

/// Owned Win32 GDI/USER resources automatically freed on drop even on early error returns.
struct GdiResources {
    brush_bg: HBRUSH,
    brush_input: HBRUSH,
    icon_big: HICON,
    icon_small: HICON,
    icon_header: HICON,
}

impl Drop for GdiResources {
    fn drop(&mut self) {
        // SAFETY: Every handle below is owned exclusively by `GdiResources` and released once on drop.
        unsafe {
            for brush in [self.brush_bg, self.brush_input] {
                if !brush.is_null() {
                    DeleteObject(brush.cast());
                }
            }
            for icon in [self.icon_big, self.icon_small, self.icon_header] {
                if !icon.is_null() {
                    DestroyIcon(icon);
                }
            }
        }
    }
}

/// Mutable UI state isolated inside `RefCell` so borrows are ALWAYS dropped before
/// invoking any message-sending Win32 API (preventing re-entrant `&mut` aliasing UB).
struct UiState {
    is_busy: bool,
    is_locked_out: bool,
    show_pass: bool,
    succeeded: bool,
    progress_pct: u32,
    attempts: u32,
    status_text: String,
    error_text: String,
    worker_handle: Option<JoinHandle<()>>,
}

/// Snapshot of mutable UI state copied out before painting so `RefCell` is never borrowed
/// across Win32 GDI/paint calls.
struct PaintSnapshot {
    is_busy: bool,
    progress_pct: u32,
    status_text: String,
    error_text: String,
}

/// Immutable window context stored in `GWLP_USERDATA` after all child controls are created.
/// Only shared `&WindowCtx` references are ever formed inside `wnd_proc`.
struct WindowCtx {
    dpi: Cell<i32>,
    is_preview: bool,
    subtitle: String,
    cipher_badge: String,
    size_badge: String,
    hwnd_edit: HWND,
    hwnd_toggle: HWND,
    hwnd_unlock: HWND,
    hwnd_cancel: HWND,
    fonts: RefCell<FontSet>,
    res: GdiResources,
    payload: Option<Arc<SfxPayload>>,
    cancel_flag: Arc<AtomicBool>,
    worker_error: Arc<Mutex<Option<String>>>,
    sandbox_slot: Arc<Mutex<Option<(EphemeralSandbox, String)>>>,
    ui: RefCell<UiState>,
}

impl WindowCtx {
    fn s(&self, px: i32) -> i32 {
        scale_px(px, self.dpi.get())
    }

    /// Signal worker cancellation and join the background thread outside any `RefCell` borrow.
    fn cancel_and_join_worker(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        let handle = self.ui.borrow_mut().worker_handle.take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    /// Wait for an already-completing worker thread without setting `cancel_flag`.
    fn join_worker_without_cancel(&self) {
        let handle = self.ui.borrow_mut().worker_handle.take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

impl Drop for WindowCtx {
    fn drop(&mut self) {
        self.cancel_and_join_worker();
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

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

    let load_embedded_icon = |sz: i32| -> HICON {
        // SAFETY: `hinstance` is our valid module handle.
        let from_res = unsafe {
            // Win32 MAKEINTRESOURCEW(1): integer resource ID 1 encoded in the low 16 bits
            let mut h = LoadImageW(
                hinstance,
                std::ptr::without_provenance::<u16>(1),
                IMAGE_ICON,
                sz,
                sz,
                0,
            ) as HICON;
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

    let fonts = FontSet::create(dpi);
    let res = GdiResources {
        // SAFETY: Standard Win32 GDI solid brush creation; owned by `GdiResources` for RAII cleanup.
        brush_bg: unsafe { CreateSolidBrush(COL_BG) },
        // SAFETY: Standard Win32 GDI solid brush creation; owned by `GdiResources` for RAII cleanup.
        brush_input: unsafe { CreateSolidBrush(COL_INPUT_BG) },
        icon_big: load_embedded_icon(scale(32)),
        icon_small: load_embedded_icon(scale(16)),
        icon_header: load_embedded_icon(scale(44)),
    };

    // SAFETY: Standard Win32 shared arrow cursor (must not be destroyed).
    let cursor = unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) };

    let class_name = to_wide("FerroSealNativeSfxUnlockWnd");
    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0),
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: res.icon_big,
        hCursor: cursor,
        // WM_PAINT fills the entire client rect; keeping class brush null avoids dangling HBRUSH.
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: res.icon_small,
    };

    // SAFETY: `wc` is fully initialized with valid pointers for `RegisterClassExW`.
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

    let title = to_wide("FerroSeal — Unlock Protected Application");
    let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;

    // Compute exact outer window bounds for a 492x376 DPI-scaled client area so the
    // titlebar/borders never eat into the error banner or footer space.
    let mut desired = RECT {
        left: 0,
        top: 0,
        right: scale(492),
        bottom: scale(376),
    };
    // SAFETY: `desired` is a valid stack `RECT` adjusted for `style` at current `dpi`.
    let adjusted = unsafe {
        AdjustWindowRectExForDpi(
            &raw mut desired,
            style,
            0,
            0,
            u32::try_from(dpi).unwrap_or(96),
        )
    };
    if adjusted == 0 {
        // SAFETY: Fallback to standard non-DPI `AdjustWindowRectEx` if unavailable.
        unsafe {
            AdjustWindowRectEx(&raw mut desired, style, 0, 0);
        }
    }
    let win_w = desired.right - desired.left;
    let win_h = desired.bottom - desired.top;
    // SAFETY: `GetSystemMetrics` safely queries screen dimensions.
    let (scr_w, scr_h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let x = ((scr_w - win_w) / 2).max(0);
    let y = ((scr_h - win_h) / 2).max(0);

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
        // SAFETY: Clean up registered class before returning.
        unsafe {
            UnregisterClassW(class_name.as_ptr(), hinstance);
        }
        return None;
    }

    // Enable Windows 10/11 dark titlebar and set window icons
    let dark_mode: i32 = 1;
    // SAFETY: `DwmSetWindowAttribute` reads 4 bytes from `dark_mode` for valid `hwnd`.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&raw const dark_mode).cast(),
            u32::try_from(std::mem::size_of::<i32>()).unwrap_or(4),
        );
        if !res.icon_big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, res.icon_big as LPARAM);
        }
        if !res.icon_small.is_null() {
            SendMessageW(
                hwnd,
                WM_SETICON,
                ICON_SMALL as WPARAM,
                res.icon_small as LPARAM,
            );
        }
    }

    // Create child controls BEFORE attaching `GWLP_USERDATA` so `WM_PARENTNOTIFY` /
    // `WM_CTLCOLOR*` during child creation never touch `WindowCtx` prematurely.
    let (hwnd_edit, hwnd_toggle, hwnd_unlock, hwnd_cancel) =
        create_child_controls(hwnd, hinstance, dpi, fonts.font_body, is_preview);

    let sandbox_slot = Arc::new(Mutex::new(None));
    let ctx = Box::new(WindowCtx {
        dpi: Cell::new(dpi),
        is_preview,
        subtitle,
        cipher_badge,
        size_badge,
        hwnd_edit,
        hwnd_toggle,
        hwnd_unlock,
        hwnd_cancel,
        fonts: RefCell::new(fonts),
        res,
        payload: payload_opt.map(Arc::new),
        cancel_flag: Arc::new(AtomicBool::new(false)),
        worker_error: Arc::new(Mutex::new(None)),
        sandbox_slot: Arc::clone(&sandbox_slot),
        ui: RefCell::new(UiState {
            is_busy: false,
            is_locked_out: false,
            show_pass: false,
            succeeded: false,
            progress_pct: 0,
            attempts: 0,
            status_text: String::new(),
            error_text: String::new(),
            worker_handle: None,
        }),
    });

    let ctx_ptr = Box::into_raw(ctx);
    // SAFETY: `hwnd` is valid; `ctx_ptr` remains alive until reclaimed strictly after
    // `hwnd` is destroyed and `GWLP_USERDATA` is cleared.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr as isize);
        ShowWindow(hwnd, SW_SHOW);
        if !is_preview && !hwnd_edit.is_null() {
            SetFocus(hwnd_edit);
        }
    }

    // Main message loop with Enter (in EDIT), Escape (global), and Tab dialog navigation
    // SAFETY: `MSG` is a POD Win32 struct where all-zeroes is valid.
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: Standard Win32 message pump.
        let ret = unsafe { GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) };
        if ret <= 0 {
            break;
        }
        if msg.message == WM_KEYDOWN {
            if msg.wParam == VK_ESCAPE as usize {
                // SAFETY: `hwnd` is our valid top-level window.
                unsafe {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                continue;
            }
            if msg.wParam == VK_RETURN as usize {
                // SAFETY: Query focused control to submit only from the passkey box
                // (or let focused buttons activate naturally).
                let focused = unsafe { GetFocus() };
                if focused == hwnd_edit {
                    // SAFETY: Request Unlock via standard `BN_CLICKED` command.
                    unsafe {
                        PostMessageW(
                            hwnd,
                            WM_COMMAND,
                            ((BN_CLICKED as usize) << 16) | (ID_BTN_UNLOCK as usize),
                            0,
                        );
                    }
                    continue;
                }
            }
        }
        // SAFETY: `IsDialogMessageW` enables standard Tab/Shift+Tab navigation between WS_TABSTOP controls.
        if unsafe { IsDialogMessageW(hwnd, &raw mut msg) } != 0 {
            continue;
        }
        // SAFETY: Standard Win32 message translation and dispatch.
        unsafe {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }

    // Guard against `GetMessageW == -1` leaving a live HWND or worker running:
    // 1. Always join the worker BEFORE destroying `hwnd` (so PostMessageW never targets a destroyed HWND).
    // 2. Clear `GWLP_USERDATA` and destroy the window.
    // 3. Unregister window class BEFORE dropping `ctx_box` (so class HICONs outlive registration).
    // SAFETY: `ctx_ptr` is still valid until reclaimed below; `hwnd` is checked via `IsWindow`.
    unsafe {
        (*ctx_ptr).cancel_and_join_worker();
        if IsWindow(hwnd) != 0 {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
        }
        UnregisterClassW(class_name.as_ptr(), hinstance);
    }

    // SAFETY: `ctx_ptr` was allocated via `Box::into_raw`, is no longer referenced by any
    // `HWND` or window class, and is reclaimed exactly once here.
    let ctx_box = unsafe { Box::from_raw(ctx_ptr) };
    let succeeded = ctx_box.ui.borrow().succeeded;
    drop(ctx_box);

    if succeeded {
        sandbox_slot.lock().ok().and_then(|mut g| g.take())
    } else {
        // Ensure any sandbox produced right as the user cancelled is immediately shredded.
        if let Ok(mut g) = sandbox_slot.lock() {
            *g = None;
        }
        None
    }
}

fn create_child_controls(
    hwnd: HWND,
    hinstance: HINSTANCE,
    dpi: i32,
    font_body: HFONT,
    is_preview: bool,
) -> (HWND, HWND, HWND, HWND) {
    let s = |px: i32| (px * dpi + 48) / 96;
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

    let pad = s(20);
    let card_x = pad;
    let card_w = cw - pad * 2;
    let input_y = s(134);
    let input_h = s(30);
    let toggle_w = s(64);
    let gap = s(8);
    let input_x = card_x + s(14);
    let input_w = card_w - s(28) - toggle_w - gap;

    let edit_cls = to_wide("EDIT");
    let btn_cls = to_wide("BUTTON");
    let empty = to_wide("");
    let show_lbl = to_wide("Show");
    let cancel_lbl = to_wide("Cancel");
    let unlock_lbl = to_wide("Unlock & Launch");

    // SAFETY: All strings are NUL-terminated UTF-16; `hwnd` and `hinstance` are valid.
    unsafe {
        let hwnd_edit = CreateWindowExW(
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
        SendMessageW(hwnd_edit, WM_SETFONT, font_body as WPARAM, 1);
        SendMessageW(hwnd_edit, EM_SETPASSWORDCHAR, '●' as WPARAM, 0);

        let hwnd_toggle = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            show_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_OWNERDRAW as u32),
            input_x + input_w + gap,
            input_y - s(2),
            toggle_w,
            input_h + s(4),
            hwnd,
            ID_BTN_TOGGLE as _,
            hinstance,
            std::ptr::null(),
        );

        let btn_h = s(36);
        let btn_y = ch - s(68);
        let unlock_w = s(142);
        let cancel_w = s(84);

        let hwnd_unlock = CreateWindowExW(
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

        let hwnd_cancel = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            cancel_lbl.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_OWNERDRAW as u32),
            cw - pad - unlock_w - s(10) - cancel_w,
            btn_y,
            cancel_w,
            btn_h,
            hwnd,
            ID_BTN_CANCEL as _,
            hinstance,
            std::ptr::null(),
        );

        if is_preview {
            EnableWindow(hwnd_edit, 0);
            EnableWindow(hwnd_unlock, 0);
        }

        (hwnd_edit, hwnd_toggle, hwnd_unlock, hwnd_cancel)
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: `GWLP_USERDATA` holds our immutable `*const WindowCtx` set after child creation
    // and cleared in `WM_DESTROY` before `Box::from_raw`.
    let ctx_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowCtx };

    if ctx_ptr.is_null() {
        // SAFETY: Fallback to default Win32 handler before context is attached or after detach.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    // SAFETY: Only shared `&WindowCtx` references are created across re-entrant Win32 callbacks;
    // all mutable state lives in `ctx.ui: RefCell<UiState>` and every borrow is dropped before
    // any Win32 call that may re-enter `wnd_proc`.
    let ctx = unsafe { &*ctx_ptr };

    match msg {
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let hdc = wparam as windows_sys::Win32::Graphics::Gdi::HDC;
            let text_col = if ctx.is_preview {
                COL_TEXT_SUBTLE
            } else {
                COL_TEXT
            };
            // SAFETY: `hdc` is a valid device context passed by `WM_CTLCOLOR*`.
            unsafe {
                SetTextColor(hdc, text_col);
                SetBkColor(hdc, COL_INPUT_BG);
            }
            ctx.res.brush_input as LRESULT
        }
        WM_DRAWITEM => {
            if lparam == 0 {
                return 0;
            }
            // SAFETY: `lparam` was checked non-null and points to a valid `DRAWITEMSTRUCT` supplied by Windows.
            let dis = unsafe { &*(lparam as *const DRAWITEMSTRUCT) };
            paint_owner_draw_button(ctx, dis);
            1
        }
        WM_DPICHANGED => {
            let new_dpi = i32::from((wparam & 0xFFFF) as u16);
            if new_dpi > 0 {
                ctx.dpi.set(new_dpi);
                let new_body_font = {
                    let mut fonts = ctx.fonts.borrow_mut();
                    *fonts = FontSet::create(new_dpi);
                    fonts.font_body
                };
                if lparam != 0 {
                    // SAFETY: Windows supplies a valid suggested `RECT` pointer in `lparam` for `WM_DPICHANGED`.
                    let suggested = unsafe { &*(lparam as *const RECT) };
                    // SAFETY: Resizing our top-level window cleanly; no `RefCell` borrow held.
                    unsafe {
                        SetWindowPos(
                            hwnd,
                            std::ptr::null_mut(),
                            suggested.left,
                            suggested.top,
                            suggested.right - suggested.left,
                            suggested.bottom - suggested.top,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                }
                relayout_child_controls(hwnd, ctx, new_body_font);
            }
            0
        }
        WM_PAINT => {
            let snap = {
                let ui = ctx.ui.borrow();
                PaintSnapshot {
                    is_busy: ui.is_busy,
                    progress_pct: ui.progress_pct,
                    status_text: ui.status_text.clone(),
                    error_text: ui.error_text.clone(),
                }
            };
            paint_window(hwnd, ctx, &snap);
            0
        }
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as isize;
            let notify_code = u32::try_from((wparam >> 16) & 0xFFFF).unwrap_or(u32::MAX);
            if notify_code != BN_CLICKED {
                // SAFETY: Forward non-click notifications (e.g. EN_CHANGE, BN_DOUBLECLICKED).
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            match id {
                ID_BTN_TOGGLE => {
                    let toggled = {
                        let mut ui = ctx.ui.borrow_mut();
                        if ui.is_busy {
                            None
                        } else {
                            ui.show_pass = !ui.show_pass;
                            Some(ui.show_pass)
                        }
                    };
                    if let Some(show_pass) = toggled {
                        let ch = if show_pass { 0 } else { '●' as WPARAM };
                        let lbl = to_wide(if show_pass { "Hide" } else { "Show" });
                        // SAFETY: Child control handles are valid; no `RefCell` borrow is held.
                        unsafe {
                            SendMessageW(ctx.hwnd_edit, EM_SETPASSWORDCHAR, ch, 0);
                            SetWindowTextW(ctx.hwnd_toggle, lbl.as_ptr());
                            InvalidateRect(ctx.hwnd_edit, std::ptr::null(), 1);
                            InvalidateRect(ctx.hwnd_toggle, std::ptr::null(), 1);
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
                    let can_start = {
                        let ui = ctx.ui.borrow();
                        !ui.is_busy && !ctx.is_preview && !ui.is_locked_out
                    };
                    if can_start {
                        start_unlock(hwnd, ctx);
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
            {
                let mut ui = ctx.ui.borrow_mut();
                ui.progress_pct = u32::try_from(wparam).unwrap_or(0).min(100);
                if ui.progress_pct >= 25 {
                    ui.status_text = "Decrypting and verifying AEAD chunk tags...".to_string();
                }
            }
            // SAFETY: Trigger repaint for updated progress bar; no `RefCell` borrow held.
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_APP_AUTH_FAIL => {
            ctx.join_worker_without_cancel();
            {
                let mut ui = ctx.ui.borrow_mut();
                ui.is_busy = false;
                ui.progress_pct = 0;
                ui.status_text.clear();
                ui.attempts = ui.attempts.saturating_add(1);
                let remaining = MAX_ATTEMPTS.saturating_sub(ui.attempts);
                if remaining == 0 {
                    ui.is_locked_out = true;
                    ui.error_text =
                        "Access Denied: Maximum passkey attempts exceeded. Close window to exit."
                            .to_string();
                } else {
                    ui.error_text = format!(
                        "Authentication failed — incorrect passkey or key. ({remaining} {} remaining)",
                        if remaining == 1 {
                            "attempt"
                        } else {
                            "attempts"
                        }
                    );
                }
            }
            sync_controls_enabled(hwnd, ctx);
            0
        }
        WM_APP_DECRYPT_ERR => {
            ctx.join_worker_without_cancel();
            let err_msg = ctx
                .worker_error
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .unwrap_or_else(|| "Decryption failed.".to_string());
            {
                let mut ui = ctx.ui.borrow_mut();
                ui.is_busy = false;
                ui.progress_pct = 0;
                ui.status_text.clear();
                ui.error_text = err_msg;
            }
            sync_controls_enabled(hwnd, ctx);
            0
        }
        WM_APP_SUCCESS => {
            ctx.join_worker_without_cancel();
            ctx.ui.borrow_mut().succeeded = true;
            // SAFETY: Destroy window now that sandbox is stored and worker has exited; no borrow held.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            // Cancel and join worker BEFORE destroying window, and shred any completed sandbox
            // so closing/cancelling never launches the payload (fixes cancel/success race).
            ctx.cancel_and_join_worker();
            ctx.ui.borrow_mut().succeeded = false;
            if let Ok(mut g) = ctx.sandbox_slot.lock() {
                *g = None;
            }
            // SAFETY: Destroy window cleanly; no `RefCell` borrow held.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            // Guarantee worker is joined even on external window destruction without WM_CLOSE.
            ctx.cancel_and_join_worker();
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

fn sync_controls_enabled(hwnd: HWND, ctx: &WindowCtx) {
    let (is_busy, can_input, can_toggle) = {
        let ui = ctx.ui.borrow();
        (
            ui.is_busy,
            i32::from(!ui.is_busy && !ctx.is_preview && !ui.is_locked_out),
            i32::from(!ui.is_busy && !ui.is_locked_out),
        )
    };
    let unlock_lbl = to_wide(if is_busy {
        "Unlocking..."
    } else {
        "Unlock & Launch"
    });
    // SAFETY: All child handles and `hwnd` are valid; `RefCell` borrow was already dropped.
    unsafe {
        EnableWindow(ctx.hwnd_edit, can_input);
        EnableWindow(ctx.hwnd_unlock, can_input);
        EnableWindow(ctx.hwnd_toggle, can_toggle);
        SetWindowTextW(ctx.hwnd_unlock, unlock_lbl.as_ptr());
        if can_input != 0 {
            SetFocus(ctx.hwnd_edit);
        }
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

fn start_unlock(hwnd: HWND, ctx: &WindowCtx) {
    // Read passkey from Win32 Edit control into pre-allocated zeroizing buffer and scrub control memory.
    let passkey = {
        // SAFETY: `ctx.hwnd_edit` is a valid Win32 EDIT handle.
        let len = unsafe { GetWindowTextLengthW(ctx.hwnd_edit) };
        if len <= 0 {
            ctx.ui.borrow_mut().error_text =
                "Please enter a passkey or private identity key.".to_string();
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
                ctx.hwnd_edit,
                wide.as_mut_ptr(),
                i32::try_from(buf_len).unwrap_or(1),
            )
        };
        let actual = usize::try_from(copied.max(0)).unwrap_or(0);

        // Overwrite the EDIT control buffer with dummy characters before clearing + emptying undo history.
        let overwrite_buf: Vec<u16> = std::iter::repeat_n(' ' as u16, actual)
            .chain(Some(0))
            .collect();
        let empty = to_wide("");
        // SAFETY: Scrubbing Win32 EDIT text buffer and undo buffer; no `RefCell` borrow held.
        unsafe {
            SetWindowTextW(ctx.hwnd_edit, overwrite_buf.as_ptr());
            SetWindowTextW(ctx.hwnd_edit, empty.as_ptr());
            SendMessageW(ctx.hwnd_edit, EM_EMPTYUNDOBUFFER, 0, 0);
        }

        // Decode UTF-16 into pre-allocated Zeroizing<String> to avoid growth reallocations.
        let mut decoded = Zeroizing::new(String::with_capacity(actual.saturating_mul(3)));
        for ch_res in char::decode_utf16(wide[..actual].iter().copied()) {
            decoded.push(ch_res.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
        decoded
    };

    let Some(payload_arc) = ctx.payload.as_ref().map(Arc::clone) else {
        return;
    };

    ctx.cancel_and_join_worker();
    ctx.cancel_flag.store(false, Ordering::SeqCst);
    {
        let mut ui = ctx.ui.borrow_mut();
        ui.is_busy = true;
        ui.progress_pct = 15;
        ui.error_text.clear();
        ui.status_text = "Deriving key (Argon2id / PQC) and authenticating header...".to_string();
    }
    sync_controls_enabled(hwnd, ctx);

    let hwnd_raw = hwnd as usize;
    let cancel_flag = Arc::clone(&ctx.cancel_flag);
    let sandbox_slot = Arc::clone(&ctx.sandbox_slot);
    let worker_error = Arc::clone(&ctx.worker_error);

    let handle = std::thread::spawn(move || {
        let post = |msg: u32, wp: WPARAM| {
            // SAFETY: `PostMessageW` is thread-safe and safely fails if window was closed.
            unsafe {
                PostMessageW(hwnd_raw as HWND, msg, wp, 0);
            }
        };

        let dek_res = payload_arc.unlock_dek(&passkey);
        // Zeroize passkey immediately after KDF/KEM unwrapping (before decryption begins).
        drop(passkey);

        let dek = match dek_res {
            Ok(k) => k,
            Err(_) => {
                if !cancel_flag.load(Ordering::Relaxed) {
                    post(WM_APP_AUTH_FAIL, 0);
                }
                return;
            }
        };

        if cancel_flag.load(Ordering::Relaxed) {
            drop(dek);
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
        // Zeroize DEK immediately after streaming decryption finishes.
        drop(dek);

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
    });

    ctx.ui.borrow_mut().worker_handle = Some(handle);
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

fn relayout_child_controls(hwnd: HWND, ctx: &WindowCtx, body_font: HFONT) {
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

    let pad = ctx.s(20);
    let card_x = pad;
    let card_w = cw - pad * 2;
    let input_y = ctx.s(134);
    let input_h = ctx.s(30);
    let toggle_w = ctx.s(64);
    let gap = ctx.s(8);
    let input_x = card_x + ctx.s(14);
    let input_w = card_w - ctx.s(28) - toggle_w - gap;

    let btn_h = ctx.s(36);
    let btn_y = ch - ctx.s(68);
    let unlock_w = ctx.s(142);
    let cancel_w = ctx.s(84);

    // SAFETY: All child handles are valid and no `RefCell` borrow is held across Win32 layout messages.
    unsafe {
        SendMessageW(ctx.hwnd_edit, WM_SETFONT, body_font as WPARAM, 1);
        MoveWindow(ctx.hwnd_edit, input_x, input_y, input_w, input_h, 1);
        MoveWindow(
            ctx.hwnd_toggle,
            input_x + input_w + gap,
            input_y - ctx.s(2),
            toggle_w,
            input_h + ctx.s(4),
            1,
        );
        MoveWindow(
            ctx.hwnd_unlock,
            cw - pad - unlock_w,
            btn_y,
            unlock_w,
            btn_h,
            1,
        );
        MoveWindow(
            ctx.hwnd_cancel,
            cw - pad - unlock_w - ctx.s(10) - cancel_w,
            btn_y,
            cancel_w,
            btn_h,
            1,
        );
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

fn measure_text_width(hdc: windows_sys::Win32::Graphics::Gdi::HDC, text: &str, font: HFONT) -> i32 {
    let wide = to_wide(text);
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `wide` is NUL-terminated UTF-16 and `hdc` is active during paint.
    unsafe {
        let old_f = SelectObject(hdc, font.cast());
        DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &raw mut rc,
            DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
        );
        SelectObject(hdc, old_f);
    }
    rc.right - rc.left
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

fn paint_owner_draw_button(ctx: &WindowCtx, dis: &DRAWITEMSTRUCT) {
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
        FillRect(dis.hDC, &raw const dis.rcItem, ctx.res.brush_bg);
    }
    draw_rounded_box(dis.hDC, dis.rcItem, ctx.s(8), fill, border);

    let mut label_buf = [0u16; 64];
    // SAFETY: `dis.hwndItem` is the button handle; `label_buf` has 64 UTF-16 code units.
    let len = unsafe { GetWindowTextW(dis.hwndItem, label_buf.as_mut_ptr(), 64) };
    let label = String::from_utf16_lossy(&label_buf[..usize::try_from(len.max(0)).unwrap_or(0)]);

    let font_bold = ctx.fonts.borrow().font_bold;
    draw_text_line(
        dis.hDC,
        &label,
        dis.rcItem,
        font_bold,
        text_col,
        DT_SINGLELINE | DT_VCENTER | DT_CENTER,
    );
}

fn paint_window(hwnd: HWND, ctx: &WindowCtx, snap: &PaintSnapshot) {
    let (font_title, font_small, font_bold) = {
        let f = ctx.fonts.borrow();
        (f.font_title, f.font_small, f.font_bold)
    };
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

        FillRect(hdc, &raw const rc, ctx.res.brush_bg);

        let pad = ctx.s(20);

        // 1. Header Icon Tile (54x54)
        let icon_box = RECT {
            left: pad,
            top: pad,
            right: pad + ctx.s(54),
            bottom: pad + ctx.s(54),
        };
        draw_rounded_box(hdc, icon_box, ctx.s(12), COL_SURFACE, COL_BORDER_STRONG);
        if !ctx.res.icon_header.is_null() {
            DrawIconEx(
                hdc,
                icon_box.left + ctx.s(5),
                icon_box.top + ctx.s(5),
                ctx.res.icon_header,
                ctx.s(44),
                ctx.s(44),
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
        }

        // Header Title & Subtitle
        let text_x = icon_box.right + ctx.s(14);
        draw_text_line(
            hdc,
            "Unlock Protected Application",
            RECT {
                left: text_x,
                top: pad,
                right: cw - pad,
                bottom: pad + ctx.s(22),
            },
            font_title,
            COL_TEXT,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        draw_text_line(
            hdc,
            &ctx.subtitle,
            RECT {
                left: text_x,
                top: pad + ctx.s(22),
                right: cw - pad,
                bottom: pad + ctx.s(38),
            },
            font_small,
            COL_TEXT_MUTED,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Crypto & Size Pills (dynamically measured with DT_CALCRECT so long cipher+compression labels never clip)
        let pill_y = pad + ctx.s(40);
        let pill_pad_x = ctx.s(16);
        let pill_gap = ctx.s(8);
        let max_pill_row_w = (cw - pad - text_x).max(ctx.s(120));
        let pill2_natural = measure_text_width(hdc, &ctx.size_badge, font_small) + pill_pad_x;
        let pill2_w = pill2_natural.max(ctx.s(64)).min(ctx.s(120));
        let pill1_natural = measure_text_width(hdc, &ctx.cipher_badge, font_small) + pill_pad_x;
        let pill1_max = (max_pill_row_w - pill2_w - pill_gap).max(ctx.s(96));
        let pill1_w = pill1_natural.max(ctx.s(96)).min(pill1_max);

        let pill1 = RECT {
            left: text_x,
            top: pill_y,
            right: text_x + pill1_w,
            bottom: pill_y + ctx.s(20),
        };
        draw_rounded_box(hdc, pill1, ctx.s(6), COL_ACCENT_BG, COL_ACCENT_BG);
        draw_text_line(
            hdc,
            &ctx.cipher_badge,
            pill1,
            font_small,
            COL_ACCENT,
            DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS,
        );

        let pill2 = RECT {
            left: pill1.right + pill_gap,
            top: pill_y,
            right: (pill1.right + pill_gap + pill2_w).min(cw - pad),
            bottom: pill_y + ctx.s(20),
        };
        draw_rounded_box(hdc, pill2, ctx.s(6), COL_SURFACE, COL_BORDER);
        draw_text_line(
            hdc,
            &ctx.size_badge,
            pill2,
            font_small,
            COL_TEXT_MUTED,
            DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS,
        );

        // 2. Passkey Input Card
        let card = RECT {
            left: pad,
            top: ctx.s(96),
            right: cw - pad,
            bottom: ctx.s(202),
        };
        draw_rounded_box(hdc, card, ctx.s(10), COL_SURFACE, COL_BORDER);

        draw_text_line(
            hdc,
            "Passkey or Private Identity Key (epkg-pq-sec:... / epkg-sec:...)",
            RECT {
                left: card.left + ctx.s(14),
                top: card.top + ctx.s(12),
                right: card.right - ctx.s(14),
                bottom: card.top + ctx.s(30),
            },
            font_bold,
            COL_TEXT_MUTED,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Border frame around native EDIT box
        let edit_frame = RECT {
            left: card.left + ctx.s(12),
            top: ctx.s(131),
            right: card.right - ctx.s(14) - ctx.s(64) - ctx.s(8) + ctx.s(2),
            bottom: ctx.s(167),
        };
        draw_rounded_box(hdc, edit_frame, ctx.s(6), COL_INPUT_BG, COL_BORDER_STRONG);

        draw_text_line(
            hdc,
            "Decrypts in O(1) memory into an ephemeral sandbox and shreds on exit.",
            RECT {
                left: card.left + ctx.s(14),
                top: ctx.s(174),
                right: card.right - ctx.s(14),
                bottom: card.bottom - ctx.s(8),
            },
            font_small,
            COL_TEXT_SUBTLE,
            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // 3. Feedback / Progress Area
        let fb_top = ctx.s(212);
        let fb_bottom = ch - ctx.s(78);
        if ctx.is_preview {
            let banner = RECT {
                left: pad,
                top: fb_top,
                right: cw - pad,
                bottom: fb_bottom.min(fb_top + ctx.s(44)),
            };
            draw_rounded_box(hdc, banner, ctx.s(8), COL_WARN_BG, COL_WARN);
            draw_text_line(
                hdc,
                "Launcher stub preview — pack an app with: ferroseal pack --gui <app>",
                RECT {
                    left: banner.left + ctx.s(10),
                    top: banner.top + ctx.s(6),
                    right: banner.right - ctx.s(10),
                    bottom: banner.bottom - ctx.s(6),
                },
                font_small,
                COL_WARN,
                DT_LEFT | DT_WORDBREAK,
            );
        } else if !snap.error_text.is_empty() {
            let banner = RECT {
                left: pad,
                top: fb_top,
                right: cw - pad,
                bottom: fb_bottom.min(fb_top + ctx.s(54)),
            };
            draw_rounded_box(hdc, banner, ctx.s(8), COL_DANGER_BG, COL_DANGER_BORDER);
            draw_text_line(
                hdc,
                &snap.error_text,
                RECT {
                    left: banner.left + ctx.s(10),
                    top: banner.top + ctx.s(6),
                    right: banner.right - ctx.s(10),
                    bottom: banner.bottom - ctx.s(6),
                },
                font_small,
                COL_DANGER,
                DT_LEFT | DT_WORDBREAK,
            );
        } else if snap.is_busy {
            draw_text_line(
                hdc,
                &snap.status_text,
                RECT {
                    left: pad,
                    top: fb_top,
                    right: cw - pad,
                    bottom: fb_top + ctx.s(18),
                },
                font_small,
                COL_ACCENT,
                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            let bar_track = RECT {
                left: pad,
                top: fb_top + ctx.s(22),
                right: cw - pad,
                bottom: fb_top + ctx.s(30),
            };
            draw_rounded_box(hdc, bar_track, ctx.s(4), COL_SURFACE, COL_BORDER);
            let fill_w = ((bar_track.right - bar_track.left) * snap.progress_pct as i32) / 100;
            if fill_w > 0 {
                let bar_fill = RECT {
                    left: bar_track.left,
                    top: bar_track.top,
                    right: (bar_track.left + fill_w).min(bar_track.right),
                    bottom: bar_track.bottom,
                };
                draw_rounded_box(hdc, bar_fill, ctx.s(4), COL_ACCENT, COL_ACCENT);
            }
        }

        // 4. Footer
        draw_text_line(
            hdc,
            "FerroSeal • Authenticated .epkg Container",
            RECT {
                left: pad,
                top: ch - ctx.s(24),
                right: cw - pad,
                bottom: ch - ctx.s(6),
            },
            font_small,
            COL_TEXT_SUBTLE,
            DT_LEFT | DT_SINGLELINE,
        );

        EndPaint(hwnd, &raw const ps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_win_ui_dpi_scaling_and_embedded_ico_parser() {
        assert_eq!(scale_px(100, 96), 100);
        assert_eq!(scale_px(100, 144), 150);
        assert_eq!(scale_px(100, 192), 200);

        // Verify the embedded Doge Shield `.ico` decodes to a valid non-null Win32 HICON
        let hicon = load_icon_from_embedded_ico(32);
        assert!(!hicon.is_null(), "embedded icon.ico failed to load");
        // SAFETY: `hicon` was created by `CreateIconFromResourceEx` above.
        unsafe {
            DestroyIcon(hicon);
        }
    }
}
