//! Unified Authenticated Encryption with Associated Data (AEAD) primitives.

use crate::error::{CoreError, Result};
use crate::memory::SecretKey;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit, Nonce as AesNonce, Tag as AesTag};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag};

use serde::{Deserialize, Serialize};

/// Supported authenticated symmetric cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherSuite {
    /// AES-256 in Galois/Counter Mode (FIPS-approved, hardware SIMD/AES-NI accelerated).
    Aes256Gcm = 1,
    /// `ChaCha20` stream cipher with Poly1305 MAC (high-performance software fallback).
    ChaCha20Poly1305 = 2,
}

impl CipherSuite {
    /// Convert raw integer code to `CipherSuite`.
    #[must_use]
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Return the numerical identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Common trait for chunk-level AEAD operations.
pub trait AeadCipher: Send + Sync {
    /// Associated cipher suite.
    fn suite(&self) -> CipherSuite;

    /// Encrypt plaintext in-place and append the 16-byte authentication tag.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if encryption fails.
    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()>;

    /// Decrypt ciphertext in-place and verify the 16-byte authentication tag at the end.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if the authentication tag is invalid or tampered.
    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()>;
}

/// AES-256-GCM AEAD implementation.
pub struct Aes256GcmCipher {
    cipher: Aes256Gcm,
}

impl Aes256GcmCipher {
    /// Create a new AES-256-GCM cipher instance from a 256-bit key.
    #[must_use]
    pub fn new(key: &SecretKey) -> Self {
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .unwrap_or_else(|_| unreachable!("SecretKey is guaranteed to be 32 bytes"));
        Self { cipher }
    }
}

impl AeadCipher for Aes256GcmCipher {
    fn suite(&self) -> CipherSuite {
        CipherSuite::Aes256Gcm
    }

    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        let nonce = AesNonce::from_slice(nonce);
        let tag = self
            .cipher
            .encrypt_in_place_detached(nonce, aad, buffer)
            .map_err(|e| CoreError::CryptoError(e.to_string()))?;
        buffer.extend_from_slice(tag.as_slice());
        Ok(())
    }

    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        if buffer.len() < 16 {
            return Err(CoreError::AuthFailure);
        }
        let tag_offset = buffer.len() - 16;
        let (data, tag_bytes) = buffer.split_at_mut(tag_offset);
        let tag = AesTag::from_slice(tag_bytes);
        let nonce = AesNonce::from_slice(nonce);

        self.cipher
            .decrypt_in_place_detached(nonce, aad, data, tag)
            .map_err(|_| CoreError::AuthFailure)?;

        buffer.truncate(tag_offset);
        Ok(())
    }
}

/// ChaCha20-Poly1305 AEAD implementation.
pub struct ChaCha20Poly1305Cipher {
    cipher: ChaCha20Poly1305,
}

impl ChaCha20Poly1305Cipher {
    /// Create a new ChaCha20-Poly1305 cipher instance from a 256-bit key.
    #[must_use]
    pub fn new(key: &SecretKey) -> Self {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes())
            .unwrap_or_else(|_| unreachable!("SecretKey is guaranteed to be 32 bytes"));
        Self { cipher }
    }
}

impl AeadCipher for ChaCha20Poly1305Cipher {
    fn suite(&self) -> CipherSuite {
        CipherSuite::ChaCha20Poly1305
    }

    fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        let nonce = ChaChaNonce::from_slice(nonce);
        let tag = self
            .cipher
            .encrypt_in_place_detached(nonce, aad, buffer)
            .map_err(|e| CoreError::CryptoError(e.to_string()))?;
        buffer.extend_from_slice(tag.as_slice());
        Ok(())
    }

    fn decrypt(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        if buffer.len() < 16 {
            return Err(CoreError::AuthFailure);
        }
        let tag_offset = buffer.len() - 16;
        let (data, tag_bytes) = buffer.split_at_mut(tag_offset);
        let tag = ChaChaTag::from_slice(tag_bytes);
        let nonce = ChaChaNonce::from_slice(nonce);

        self.cipher
            .decrypt_in_place_detached(nonce, aad, data, tag)
            .map_err(|_| CoreError::AuthFailure)?;

        buffer.truncate(tag_offset);
        Ok(())
    }
}

/// Construct a boxed `AeadCipher` for the given cipher suite and key.
#[must_use]
pub fn create_cipher(suite: CipherSuite, key: &SecretKey) -> Box<dyn AeadCipher> {
    match suite {
        CipherSuite::Aes256Gcm => Box::new(Aes256GcmCipher::new(key)),
        CipherSuite::ChaCha20Poly1305 => Box::new(ChaCha20Poly1305Cipher::new(key)),
    }
}
