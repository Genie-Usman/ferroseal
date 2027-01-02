//! C-compatible types, error codes, and opaque struct declarations for the C-ABI.

use ferroseal_core::CipherSuite;
use ferroseal_local_kms::KmsProvider;
use zeroize::Zeroizing;

/// Return codes for all C-ABI export functions.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpkgErrorCode {
    /// Operation completed successfully.
    Ok = 0,
    /// A required pointer argument was NULL.
    ErrNullPointer = -1,
    /// Cryptographic authentication or decryption failure (wrong key, tampered data).
    ErrAuthFailure = -2,
    /// Invalid parameter supplied (e.g. invalid chunk size, unparseable salt).
    ErrInvalidParam = -3,
    /// File I/O or system error.
    ErrIo = -4,
    /// Cryptographic derivation or cipher failure.
    ErrCrypto = -5,
    /// Destination buffer is too small to receive the output.
    ErrBufferTooSmall = -6,
}

/// Supported symmetric cipher suites for C-ABI callers.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpkgCipherSuite {
    /// AES-256 in Galois/Counter Mode (FIPS-approved, hardware accelerated).
    Aes256Gcm = 1,
    /// ChaCha20-Poly1305 stream cipher.
    ChaCha20Poly1305 = 2,
}

impl TryFrom<i32> for EpkgCipherSuite {
    type Error = ();

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            _ => Err(()),
        }
    }
}

impl EpkgCipherSuite {
    /// Convert to internal `CipherSuite`.
    #[must_use]
    pub const fn to_internal(self) -> CipherSuite {
        match self {
            Self::Aes256Gcm => CipherSuite::Aes256Gcm,
            Self::ChaCha20Poly1305 => CipherSuite::ChaCha20Poly1305,
        }
    }

    /// Convert from internal `CipherSuite`.
    #[must_use]
    pub const fn from_internal(suite: CipherSuite) -> Self {
        match suite {
            CipherSuite::Aes256Gcm => Self::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305 => Self::ChaCha20Poly1305,
        }
    }
}

/// Opaque handle representing a Key Management Provider (Passphrase, Keyfile, or Keystore).
pub struct EpkgKeyProvider {
    pub(crate) inner: Box<dyn KmsProvider>,
    pub(crate) passphrase: Option<Zeroizing<String>>,
}

impl EpkgKeyProvider {
    /// Wrap an existing provider inside an opaque handle.
    #[must_use]
    pub fn new(provider: Box<dyn KmsProvider>) -> Self {
        Self {
            inner: provider,
            passphrase: None,
        }
    }

    /// Wrap an existing provider with raw passphrase for multi-recipient/salt header unwrapping.
    #[must_use]
    pub fn with_passphrase(provider: Box<dyn KmsProvider>, passphrase: impl Into<String>) -> Self {
        Self {
            inner: provider,
            passphrase: Some(Zeroizing::new(passphrase.into())),
        }
    }

    /// Unwrap DEK from a container header across all recipient slots or legacy fields.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if decryption or unwrapping fails.
    pub fn unwrap_header_dek(
        &self,
        header: &ferroseal_core::format::ContainerHeader,
    ) -> ferroseal_core::error::Result<ferroseal_core::memory::SecretKey> {
        if let Some(ref pass) = self.passphrase {
            if let Ok(dek) = ferroseal_local_kms::MultiRecipientEnvelope::unwrap_from_header(
                header,
                Some(pass.as_str()),
                None,
                None,
            ) {
                return Ok(dek);
            }
        }
        self.inner.unwrap_key(&header.wrapped_dek)
    }
}

/// Opaque handle representing an in-memory decrypted package archive.
pub struct EpkgPackageArchive {
    pub(crate) inner: ferroseal_core::PackageArchive,
}

impl EpkgPackageArchive {
    /// Wrap an existing `PackageArchive` inside an opaque handle.
    #[must_use]
    pub fn new(archive: ferroseal_core::PackageArchive) -> Self {
        Self { inner: archive }
    }
}
