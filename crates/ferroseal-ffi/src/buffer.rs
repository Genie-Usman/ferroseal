//! Memory management, buffer allocation, and zeroization primitives for foreign callers.

use zeroize::Zeroize;

/// Free a buffer previously allocated and returned by the `ferroseal-ffi` library.
///
/// # Safety
/// `ptr` must be a valid pointer returned by an `ferroseal-ffi` allocation function of length `len`.
#[no_mangle]
#[allow(clippy::same_length_and_capacity)]
pub unsafe extern "C" fn epkg_free_buffer(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // Reconstruct the Vec and drop it to deallocate
    let _ = Vec::from_raw_parts(ptr, len, len);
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
