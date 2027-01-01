//! Thread-local error string storage for detailed C-ABI diagnostics.

use std::cell::RefCell;
use std::ffi::CString;
use std::os::raw::c_char;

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

/// Copy the last error message for the current thread into the user-supplied C string buffer.
///
/// Returns the length in bytes written (excluding null terminator), or 0 if no error was set.
///
/// # Safety
/// `buf` must be a valid, writable pointer of at least `max_len` bytes.
#[no_mangle]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub unsafe extern "C" fn epkg_last_error_message(buf: *mut c_char, max_len: usize) -> i32 {
    if buf.is_null() || max_len == 0 {
        return 0;
    }

    LAST_ERROR.with(|err| {
        let borrowed = err.borrow();
        let Some(ref msg) = *borrowed else {
            *buf = 0;
            return 0;
        };

        let Ok(c_str) = CString::new(msg.as_str()) else {
            return 0;
        };

        let bytes = c_str.as_bytes_with_nul();
        let copy_len = bytes.len().min(max_len);
        std::ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), buf, copy_len);

        // Ensure null-termination even if truncated
        *buf.add(copy_len - 1) = 0;

        (copy_len - 1) as i32
    })
}
