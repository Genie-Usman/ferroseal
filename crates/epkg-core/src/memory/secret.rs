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

    /// Generate a cryptographically secure random 256-bit key using `rand::thread_rng()`.
    #[must_use]
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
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
/// Plaintext contents are automatically zeroized on drop.
pub struct ZeroizingBuffer {
    data: Vec<u8>,
    _locked: Option<PageLockedBuffer>,
}

impl ZeroizingBuffer {
    /// Allocate a new zeroizing buffer with specified capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let mut data = Vec::with_capacity(capacity);
        let locked = if capacity > 0 {
            Some(PageLockedBuffer::new(data.as_mut_ptr(), capacity))
        } else {
            None
        };
        Self {
            data,
            _locked: locked,
        }
    }

    /// Allocate a new zero-initialized zeroizing buffer of specified size.
    #[must_use]
    pub fn zeros(len: usize) -> Self {
        let mut data = vec![0u8; len];
        let locked = if len > 0 {
            Some(PageLockedBuffer::new(data.as_mut_ptr(), len))
        } else {
            None
        };
        Self {
            data,
            _locked: locked,
        }
    }

    /// Create from existing vector, taking ownership.
    #[must_use]
    pub fn from_vec(mut vec: Vec<u8>) -> Self {
        let len = vec.len();
        let locked = if len > 0 {
            Some(PageLockedBuffer::new(vec.as_mut_ptr(), len))
        } else {
            None
        };
        Self {
            data: vec,
            _locked: locked,
        }
    }

    /// Clear and resize the buffer.
    pub fn resize(&mut self, new_len: usize, value: u8) {
        self.data.resize(new_len, value);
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
        self.data.zeroize();
    }
}

impl fmt::Debug for ZeroizingBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingBuffer")
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}
