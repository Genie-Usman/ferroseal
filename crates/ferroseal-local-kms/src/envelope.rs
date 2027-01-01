//! Envelope Encryption orchestration for local offline key management.

use super::provider::KmsProvider;
use ferroseal_core::error::Result;
use ferroseal_core::memory::SecretKey;

/// Orchestrates local envelope encryption operations.
pub struct EnvelopeManager;

impl EnvelopeManager {
    /// Generate a fresh random ephemeral 256-bit DEK and wrap it under the provided KEK provider.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on failure.
    pub fn generate_and_wrap_dek<P: KmsProvider>(provider: &P) -> Result<(SecretKey, Vec<u8>)> {
        let dek = SecretKey::generate();
        let wrapped = provider.wrap_key(&dek)?;
        Ok((dek, wrapped))
    }

    /// Unwrap an encrypted DEK using the provided KEK provider.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if the KEK is incorrect or ciphertext has been modified.
    pub fn unwrap_dek<P: KmsProvider>(provider: &P, wrapped_dek: &[u8]) -> Result<SecretKey> {
        provider.unwrap_key(wrapped_dek)
    }

    /// Re-wrap an existing active DEK under a new KEK provider (e.g. for key rotation).
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on failure.
    pub fn wrap_existing_dek<P: KmsProvider>(provider: &P, dek: &SecretKey) -> Result<Vec<u8>> {
        provider.wrap_key(dek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon::PassphraseProvider;

    #[test]
    fn test_envelope_manager_lifecycle() {
        let provider =
            PassphraseProvider::new_with_fresh_salt("test-envelope-pass", 1024, 1, 1).unwrap();

        let (dek, wrapped) = EnvelopeManager::generate_and_wrap_dek(&provider).unwrap();
        let recovered_dek = EnvelopeManager::unwrap_dek(&provider, &wrapped).unwrap();

        assert_eq!(dek, recovered_dek);
    }
}
