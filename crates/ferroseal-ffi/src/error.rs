//! Thread-local error string storage and panic guards for C-ABI diagnostics.

use crate::types::EpkgErrorCode;
use std::cell::RefCell;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Set the last error message for the current calling thread.
pub fn set_last_error(msg: impl Into<String>) {
    LAST_ERROR.with(|err| {
        *err.borrow_mut() = Some(msg.into());
    });
}

/// Clear the last error message for the current calling thread.
pub fn clear_last_error() {
    LAST_ERROR.with(|err| {
        *err.borrow_mut() = None;
    });
}

/// Execute an FFI function body inside `std::panic::catch_unwind` so Rust panics never
/// unwind across the `extern "C"` boundary or abruptly terminate a foreign host process.
pub(crate) fn catch_ffi_error<F>(f: F) -> EpkgErrorCode
where
    F: FnOnce() -> EpkgErrorCode,
{
    if let Ok(code) = catch_unwind(AssertUnwindSafe(f)) {
        code
    } else {
        set_last_error("Internal panic caught at FFI boundary");
        EpkgErrorCode::ErrCrypto
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Copy the last error message for the current thread into the user-supplied C string buffer.
///
/// Returns the length in bytes written (excluding null terminator), or 0 if no error was set.
///
/// # Safety
/// `buf` must be a valid, writable pointer of at least `max_len` bytes.
#[no_mangle]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub unsafe extern "C" fn epkg_last_error_message(buf: *mut c_char, max_len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if buf.is_null() || max_len == 0 {
            return 0;
        }

        LAST_ERROR.with(|err| {
            let borrowed = err.borrow();
            let Some(ref msg) = *borrowed else {
                *buf = 0;
                return 0;
            };

            // Sanitize any interior NUL bytes and truncate strictly on a UTF-8 char boundary
            // so callers always receive a valid, NUL-terminated UTF-8 C string.
            let sanitized: String = msg
                .chars()
                .map(|c| if c == '\0' { ' ' } else { c })
                .collect();
            let max_content = max_len.saturating_sub(1).min(i32::MAX as usize);
            let copy_len = floor_char_boundary(&sanitized, max_content);

            if copy_len > 0 {
                std::ptr::copy_nonoverlapping(
                    sanitized.as_bytes().as_ptr().cast::<c_char>(),
                    buf,
                    copy_len,
                );
            }
            *buf.add(copy_len) = 0;

            copy_len as i32
        })
    }))
    .unwrap_or(0)
}
