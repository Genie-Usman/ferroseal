//! Zeroizing secret key wrappers and memory buffers.

use super::locked::PageLockedBuffer;
use std::fmt;
use std::ops::{Deref, DerefMut};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A securely managed 256-bit symmetric key (Data Encryption Key or Key Encryption Key).
///
/// Automatically wiped from memory on drop using `ZeroizeOnDrop`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    bytes: [u8; 32],
}

impl SecretKey {
    /// Create a new `SecretKey` from raw 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Generate a cryptographically secure random 256-bit key directly from the OS CSPRNG (`OsRng`).
    #[must_use]
    pub fn generate() -> Self {
        use rand::rngs::OsRng;
        use rand::RngCore;
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self::new(key)
    }

    /// Borrow the underlying raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl ConstantTimeEq for SecretKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// A securely allocated, dynamically sized zeroizing buffer.
///
/// Plaintext contents are automatically zeroized while still page-locked,
/// then unlocked before the underlying allocation is freed.
pub struct ZeroizingBuffer {
    // Field order matters: `locked` is declared BEFORE `data` so that even if
    // `Drop::drop` did not clear `locked`, Rust would drop `locked` (calling
    // `munlock`/`VirtualUnlock`) strictly before `data` is deallocated.
    locked: Option<PageLockedBuffer>,
    data: Vec<u8>,
}

impl ZeroizingBuffer {
    /// Allocate a new zeroizing buffer with specified capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let mut data = Vec::with_capacity(capacity);
        let locked = if data.capacity() > 0 {
            // SAFETY: `data` owns the allocation for `data.capacity()` bytes and outlives `locked`.
            Some(unsafe { PageLockedBuffer::new(data.as_mut_ptr(), data.capacity()) })
        } else {
            None
        };
        Self { locked, data }
    }

    /// Allocate a new zero-initialized zeroizing buffer of specified size.
    #[must_use]
    pub fn zeros(len: usize) -> Self {
        let mut data = vec![0u8; len];
        let locked = if data.capacity() > 0 {
            // SAFETY: `data` owns the allocation for `data.capacity()` bytes and outlives `locked`.
            Some(unsafe { PageLockedBuffer::new(data.as_mut_ptr(), data.capacity()) })
        } else {
            None
        };
        Self { locked, data }
    }

    /// Create from existing vector, taking ownership.
    #[must_use]
    pub fn from_vec(mut vec: Vec<u8>) -> Self {
        let locked = if vec.capacity() > 0 {
            // SAFETY: `vec` owns the allocation for `vec.capacity()` bytes and outlives `locked`.
            Some(unsafe { PageLockedBuffer::new(vec.as_mut_ptr(), vec.capacity()) })
        } else {
            None
        };
        Self { locked, data: vec }
    }

    /// Resize the buffer without leaking unzeroized copies or dangling page locks on reallocation.
    pub fn resize(&mut self, new_len: usize, value: u8) {
        if new_len <= self.data.capacity() {
            if new_len < self.data.len() {
                self.data[new_len..].zeroize();
            }
            self.data.resize(new_len, value);
            return;
        }

        // Reallocation required: allocate new locked backing buffer, copy data,
        // zeroize & unlock old buffer before dropping it.
        let mut new_data = vec![value; new_len];
        let copy_len = self.data.len().min(new_len);
        new_data[..copy_len].copy_from_slice(&self.data[..copy_len]);

        let new_locked = if new_data.capacity() > 0 {
            // SAFETY: `new_data` owns the allocation and will replace `self.data` below.
            Some(unsafe { PageLockedBuffer::new(new_data.as_mut_ptr(), new_data.capacity()) })
        } else {
            None
        };

        self.data.zeroize();
        self.locked = None; // Unlock old pages before freeing old `self.data`.
        self.data = new_data;
        self.locked = new_locked;
    }
}

impl Deref for ZeroizingBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for ZeroizingBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl AsRef<[u8]> for ZeroizingBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        // 1. Wipe plaintext bytes while pages are still locked.
        self.data.zeroize();
        // 2. Release OS page lock strictly before `self.data` is freed.
        self.locked = None;
    }
}

impl fmt::Debug for ZeroizingBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingBuffer")
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}
