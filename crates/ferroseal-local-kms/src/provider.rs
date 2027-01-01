//! Pluggable Key Management Service (KMS) provider trait.

use ferroseal_core::error::Result;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;

/// Pluggable interface for local offline key wrapping and unwrapping.
pub trait KmsProvider: Send + Sync {
    /// Human-readable identifier for the key provider type (e.g. "passphrase-argon2id", "local-keyfile", "os-keystore").
    fn provider_id(&self) -> &'static str;

    /// Optional key identifier or fingerprint stored in the container header for lookups.
    fn key_identifier(&self) -> Option<String> {
        None
    }

    /// Wrap an ephemeral 256-bit Data Encryption Key (DEK) under the provider's Key Encryption Key (KEK).
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on encryption failure.
    fn wrap_key(&self, dek: &SecretKey) -> Result<Vec<u8>>;

    /// Unwrap an encrypted DEK using the provider's Key Encryption Key (KEK).
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if authentication tag verification fails (e.g. wrong key).
    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey>;

    /// Compute a secure SHA-256 fingerprint representing the current KEK or provider state.
    ///
    /// # Errors
    /// Returns `CoreError` on failure.
    fn fingerprint(&self) -> Result<String>;

    /// Update container header metadata (such as KDF parameters and salt) upon key wrapping/rotation.
    fn update_header_kdf(&self, _header: &mut ContainerHeader) {}
}
