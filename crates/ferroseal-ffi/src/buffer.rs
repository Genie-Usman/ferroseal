//! Memory management, buffer allocation, and zeroization primitives for foreign callers.

use zeroize::Zeroize;

/// Convert a `Vec<u8>` into a heap-allocated `Box<[u8]>` whose `(ptr, len)` pair can be
/// soundly reclaimed by [`epkg_free_buffer`] regardless of the allocator's excess capacity.
pub(crate) fn into_ffi_buffer(vec: Vec<u8>) -> (*mut u8, usize) {
    let mut boxed: Box<[u8]> = vec.into_boxed_slice();
    let len = boxed.len();
    if len == 0 {
        return (std::ptr::null_mut(), 0);
    }
    let ptr = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    (ptr, len)
}

/// Free a buffer previously allocated and returned by the `ferroseal-ffi` library.
///
/// # Safety
/// `ptr` must be a valid pointer returned by a `ferroseal-ffi` allocation function of exact length `len`.
#[no_mangle]
pub unsafe extern "C" fn epkg_free_buffer(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // SAFETY: `into_ffi_buffer` transferred ownership of a `Box<[u8]>` of exact length `len`.
    let slice_ptr = std::ptr::slice_from_raw_parts_mut(ptr, len);
    drop(Box::from_raw(slice_ptr));
}

/// Securely zeroize a memory buffer across the FFI boundary using volatile writes.
///
/// # Safety
/// `ptr` must be a valid, writable pointer to `len` bytes of accessible memory.
#[no_mangle]
pub unsafe extern "C" fn epkg_zeroize_buffer(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(ptr, len);
    slice.zeroize();
}
