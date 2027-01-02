//! Memory management, buffer allocation, and zeroization primitives for foreign callers.

use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

/// Convert a `Vec<u8>` into a heap-allocated `Box<[u8]>` whose `(ptr, len)` pair can be
/// soundly reclaimed by [`epkg_free_buffer`] regardless of the allocator's excess capacity.
///
/// Uses `Box::into_raw` directly so pointer provenance remains valid under Stacked Borrows.
pub(crate) fn into_ffi_buffer(vec: Vec<u8>) -> (*mut u8, usize) {
    let boxed: Box<[u8]> = vec.into_boxed_slice();
    let len = boxed.len();
    if len == 0 {
        return (std::ptr::null_mut(), 0);
    }
    let raw: *mut [u8] = Box::into_raw(boxed);
    (raw.cast::<u8>(), len)
}

/// Free a buffer previously allocated and returned by the `ferroseal-ffi` library.
///
/// # Safety
/// `ptr` must be a valid pointer returned by a `ferroseal-ffi` allocation function of exact length `len`.
#[no_mangle]
pub unsafe extern "C" fn epkg_free_buffer(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return;
        }
        // SAFETY: `into_ffi_buffer` transferred ownership via `Box::into_raw` of exact length `len`.
        let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
        drop(Box::from_raw(slice_ptr));
    }));
}

/// Securely zeroize a memory buffer across the FFI boundary using volatile writes.
///
/// # Safety
/// `ptr` must be a valid, writable pointer to `len` bytes of accessible memory.
#[no_mangle]
pub unsafe extern "C" fn epkg_zeroize_buffer(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return;
        }
        // SAFETY: Caller guarantees `[ptr, ptr + len)` is valid, writable memory and `len <= isize::MAX`.
        let slice = std::slice::from_raw_parts_mut(ptr, len);
        slice.zeroize();
    }));
}
