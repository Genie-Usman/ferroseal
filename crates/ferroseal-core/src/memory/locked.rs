//! Cross-platform physical page memory locking (`mlock` on Unix / `VirtualLock` on Windows).
//!
//! Page locking prevents sensitive cryptographic material (plaintext buffers, ephemeral DEKs)
//! from being paged to disk/swap files or captured in standard memory dumps.

use std::fmt;

/// A memory region that attempts to lock its pages into physical RAM.
pub struct PageLockedBuffer {
    ptr: *mut u8,
    len: usize,
    is_locked: bool,
}

// SAFETY: `PageLockedBuffer` owns an OS page-lock guard without exposing mutable aliasing across threads.
unsafe impl Send for PageLockedBuffer {}
// SAFETY: Shared references only read immutable metadata (`len`, `is_locked`); unlocking occurs exclusively in `Drop`.
unsafe impl Sync for PageLockedBuffer {}

impl PageLockedBuffer {
    /// Lock the provided memory range into physical memory.
    ///
    /// If the OS returns an error (e.g., resource limits or unprivileged execution),
    /// this gracefully logs a diagnostic and continues without crashing.
    ///
    /// # Safety
    /// If `ptr` is non-null and `len > 0`, the caller must guarantee that the memory range
    /// `[ptr, ptr + len)` refers to a valid, live allocation and remains valid until this
    /// `PageLockedBuffer` is dropped (so `munlock`/`VirtualUnlock` never operates on freed memory).
    #[must_use]
    pub unsafe fn new(ptr: *mut u8, len: usize) -> Self {
        if ptr.is_null() || len == 0 {
            return Self {
                ptr,
                len,
                is_locked: false,
            };
        }

        let is_locked = Self::lock_pages(ptr, len);
        Self {
            ptr,
            len,
            is_locked,
        }
    }

    /// Whether the underlying memory pages were successfully locked by the kernel.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.is_locked
    }

    #[cfg(windows)]
    fn lock_pages(ptr: *mut u8, len: usize) -> bool {
        use windows_sys::Win32::System::Memory::VirtualLock;
        // SAFETY: `ptr` was validated non-null and `len > 0` by `PageLockedBuffer::new`.
        // `VirtualLock` only pins virtual pages into the process working set and does not alias or mutate memory.
        let res = unsafe { VirtualLock(ptr.cast(), len) };
        if res == 0 {
            tracing::debug!("VirtualLock returned 0 (page locking not available or quota reached)");
            false
        } else {
            true
        }
    }

    #[cfg(unix)]
    fn lock_pages(ptr: *mut u8, len: usize) -> bool {
        // SAFETY: `ptr` was validated non-null and `len > 0` by `PageLockedBuffer::new`.
        // `libc::mlock` pins memory pages in RAM without reading or writing Rust references.
        let res = unsafe { libc::mlock(ptr.cast(), len) };
        if res != 0 {
            tracing::debug!("libc::mlock failed with error code: {}", res);
            false
        } else {
            true
        }
    }

    #[cfg(not(any(windows, unix)))]
    fn lock_pages(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    #[cfg(windows)]
    fn unlock_pages(ptr: *mut u8, len: usize) {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        // SAFETY: Called only when `is_locked` is true for the same non-null `(ptr, len)` range passed to `VirtualLock`.
        let _ = unsafe { VirtualUnlock(ptr.cast(), len) };
    }

    #[cfg(unix)]
    fn unlock_pages(ptr: *mut u8, len: usize) {
        // SAFETY: Called only when `is_locked` is true for the same non-null `(ptr, len)` range passed to `libc::mlock`.
        let _ = unsafe { libc::munlock(ptr.cast(), len) };
    }

    #[cfg(not(any(windows, unix)))]
    fn unlock_pages(_ptr: *mut u8, _len: usize) {}
}

impl Drop for PageLockedBuffer {
    fn drop(&mut self) {
        if self.is_locked && !self.ptr.is_null() && self.len > 0 {
            Self::unlock_pages(self.ptr, self.len);
            self.is_locked = false;
        }
    }
}

impl fmt::Debug for PageLockedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageLockedBuffer")
            .field("len", &self.len)
            .field("is_locked", &self.is_locked)
            .finish_non_exhaustive()
    }
}
