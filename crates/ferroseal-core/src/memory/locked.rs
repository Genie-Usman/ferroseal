//! Cross-platform physical page memory locking (`mlock` on Unix / `VirtualLock` on Windows).
//!
//! Page locking prevents sensitive cryptographic material (plaintext buffers, ephemeral DEKs)
//! from being paged to disk/swap files or captured in standard memory dumps.
//!
//! Because POSIX `mlock`/`munlock` and Win32 `VirtualLock`/`VirtualUnlock` operate at whole OS
//! page granularity and do NOT nest/reference-count locks, this module maintains a process-global
//! reference count per page-aligned address. Multiple live [`PageLockedBuffer`] instances sharing
//! an OS page (or overlapping during `ZeroizingBuffer::resize`) keep the page continuously locked
//! until the final guard referencing that page is dropped.

use std::fmt;

#[cfg(any(windows, unix))]
mod registry {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock, PoisonError};

    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    static PAGE_LOCKS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();

    pub(super) fn os_page_size() -> usize {
        *PAGE_SIZE.get_or_init(|| {
            #[cfg(windows)]
            {
                use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
                // SAFETY: `SYSTEM_INFO` is a plain C struct valid for zero-initialization.
                let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
                // SAFETY: `&raw mut info` points to our exclusively owned stack `SYSTEM_INFO`.
                unsafe { GetSystemInfo(&raw mut info) };
                let ps = info.dwPageSize as usize;
                if ps >= 512 && ps.is_power_of_two() {
                    ps
                } else {
                    4096
                }
            }
            #[cfg(unix)]
            {
                // SAFETY: `sysconf(_SC_PAGESIZE)` is a thread-safe POSIX query with no pointer args.
                let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                let ps = usize::try_from(raw).unwrap_or(0);
                if ps >= 512 && ps.is_power_of_two() {
                    ps
                } else {
                    4096
                }
            }
        })
    }

    fn lock_table() -> &'static Mutex<HashMap<usize, usize>> {
        PAGE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[cfg(windows)]
    fn os_lock_page(page_addr: usize, page_size: usize) -> bool {
        use windows_sys::Win32::System::Memory::VirtualLock;
        // SAFETY: Caller verified `page_addr` is page-aligned and overlaps a live caller allocation.
        let res = unsafe { VirtualLock(page_addr as *const core::ffi::c_void, page_size) };
        if res == 0 {
            tracing::debug!("VirtualLock returned 0 (page locking not available or quota reached)");
            false
        } else {
            true
        }
    }

    #[cfg(unix)]
    fn os_lock_page(page_addr: usize, page_size: usize) -> bool {
        // SAFETY: Caller verified `page_addr` is page-aligned and overlaps a live caller allocation.
        let res = unsafe { libc::mlock(page_addr as *const core::ffi::c_void, page_size) };
        if res != 0 {
            tracing::debug!("libc::mlock failed with error code: {}", res);
            false
        } else {
            true
        }
    }

    #[cfg(windows)]
    fn os_unlock_page(page_addr: usize, page_size: usize) {
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        // SAFETY: Only invoked when our refcount transitions `1 -> 0` for a page locked via `os_lock_page`.
        let _ = unsafe { VirtualUnlock(page_addr as *const core::ffi::c_void, page_size) };
    }

    #[cfg(unix)]
    fn os_unlock_page(page_addr: usize, page_size: usize) {
        // SAFETY: Only invoked when our refcount transitions `1 -> 0` for a page locked via `os_lock_page`.
        let _ = unsafe { libc::munlock(page_addr as *const core::ffi::c_void, page_size) };
    }

    /// Compute `(start_page, page_count, page_size)` covering `[ptr, ptr + len)`.
    pub(super) fn page_span(ptr: *mut u8, len: usize) -> (usize, usize, usize) {
        let page_size = os_page_size();
        let mask = !(page_size - 1);
        let start_addr = ptr as usize;
        let end_addr = start_addr.saturating_add(len.saturating_sub(1));
        let start_page = start_addr & mask;
        let end_page = end_addr & mask;
        let page_count = (end_page - start_page) / page_size + 1;
        (start_page, page_count, page_size)
    }

    /// Acquire reference-counted OS locks across `page_count` pages starting at `start_page`.
    pub(super) fn lock_span(start_page: usize, page_count: usize, page_size: usize) -> bool {
        let mut table = lock_table()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        for i in 0..page_count {
            let page_addr = start_page + i * page_size;
            if let Some(count) = table.get_mut(&page_addr) {
                *count += 1;
            } else if os_lock_page(page_addr, page_size) {
                table.insert(page_addr, 1);
            } else {
                // Roll back any pages already acquired in this call.
                for j in 0..i {
                    let prev_page = start_page + j * page_size;
                    if let Some(count) = table.get_mut(&prev_page) {
                        *count -= 1;
                        if *count == 0 {
                            table.remove(&prev_page);
                            os_unlock_page(prev_page, page_size);
                        }
                    }
                }
                return false;
            }
        }
        true
    }

    /// Release reference-counted OS locks across `page_count` pages starting at `start_page`.
    pub(super) fn unlock_span(start_page: usize, page_count: usize, page_size: usize) {
        let mut table = lock_table()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        for i in 0..page_count {
            let page_addr = start_page + i * page_size;
            if let Some(count) = table.get_mut(&page_addr) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    table.remove(&page_addr);
                    os_unlock_page(page_addr, page_size);
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn refcount_for_ptr(ptr: *const u8) -> usize {
        let page_size = os_page_size();
        let page = (ptr as usize) & !(page_size - 1);
        let table = lock_table()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        table.get(&page).copied().unwrap_or(0)
    }
}

/// A memory region that locks its backing OS pages into physical RAM with reference-counted guards.
pub struct PageLockedBuffer {
    len: usize,
    #[cfg(any(windows, unix))]
    start_page: usize,
    #[cfg(any(windows, unix))]
    page_count: usize,
    #[cfg(any(windows, unix))]
    page_size: usize,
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
        #[cfg(any(windows, unix))]
        {
            if ptr.is_null() || len == 0 {
                return Self {
                    len,
                    start_page: 0,
                    page_count: 0,
                    page_size: 0,
                    is_locked: false,
                };
            }

            let (start_page, page_count, page_size) = registry::page_span(ptr, len);
            let is_locked = registry::lock_span(start_page, page_count, page_size);
            Self {
                len,
                start_page,
                page_count,
                page_size,
                is_locked,
            }
        }

        #[cfg(not(any(windows, unix)))]
        {
            let _ = ptr;
            Self {
                len,
                is_locked: false,
            }
        }
    }

    /// Whether the underlying memory pages were successfully locked by the kernel.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.is_locked
    }
}

impl Drop for PageLockedBuffer {
    fn drop(&mut self) {
        #[cfg(any(windows, unix))]
        if self.is_locked && self.page_count > 0 {
            registry::unlock_span(self.start_page, self.page_count, self.page_size);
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

#[cfg(all(test, any(windows, unix)))]
mod tests {
    use super::*;

    #[test]
    fn test_overlapping_page_locks_preserve_lock_until_last_drop() {
        // Two sub-slices on the exact same OS page simulate sibling `ZeroizingBuffer`s
        // or overlapping old/new allocations during `resize()`.
        let mut backing = vec![0u8; 256];
        let ptr_a = backing.as_mut_ptr();
        // SAFETY: `backing` is 256 bytes long and outlives both guards.
        let ptr_b = unsafe { backing.as_mut_ptr().add(64) };

        let before = registry::refcount_for_ptr(ptr_a);
        // SAFETY: `backing` lives until the end of this test.
        let guard_a = unsafe { PageLockedBuffer::new(ptr_a, 64) };
        if !guard_a.is_locked() {
            // Host environment disallows mlock/VirtualLock; skip refcount check cleanly.
            return;
        }
        assert_eq!(registry::refcount_for_ptr(ptr_a), before + 1);

        // SAFETY: `backing` lives until the end of this test.
        let guard_b = unsafe { PageLockedBuffer::new(ptr_b, 64) };
        assert!(guard_b.is_locked());
        assert_eq!(registry::refcount_for_ptr(ptr_a), before + 2);

        // Dropping `guard_a` MUST NOT drop refcount to 0 while `guard_b` is still alive.
        drop(guard_a);
        assert_eq!(registry::refcount_for_ptr(ptr_b), before + 1);

        // Dropping the final guard returns refcount to its original state.
        drop(guard_b);
        assert_eq!(registry::refcount_for_ptr(ptr_a), before);
    }
}
