//! Argon2id passphrase-to-KEK derivation and local key wrapping.

use super::provider::KmsProvider;
use argon2::{Algorithm, Argon2, Params, Version};
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

const DEK_WRAP_AAD: &[u8] = b"epkg-dek-wrap-v3";
const DEK_WRAP_NONCE: [u8; 12] = [0xEE; 12];

/// Minimum recommended memory cost in KiB (16 MiB) for offline brute-force resistance (§6.1).
pub const MIN_SECURITY_MEMORY_KIB: u32 = 16 * 1024;
/// Minimum recommended iteration count.
pub const MIN_SECURITY_ITERATIONS: u32 = 3;
/// Minimum recommended parallelism factor.
pub const MIN_SECURITY_PARALLELISM: u32 = 4;

/// Default production memory cost: 64 MiB (65,536 KiB).
pub const DEFAULT_MEMORY_KIB: u32 = 64 * 1024;
/// Default production iteration count.
pub const DEFAULT_ITERATIONS: u32 = 3;
/// Default production parallelism factor.
pub const DEFAULT_PARALLELISM: u32 = 4;

/// Provider that derives a Key Encryption Key (KEK) locally from a passphrase using Argon2id.
pub struct PassphraseProvider {
    kek: SecretKey,
    /// 16-byte cryptographic salt.
    pub salt: [u8; 16],
    /// Memory hardness parameter in KiB.
    pub memory_kib: u32,
    /// Iteration count (time cost).
    pub iterations: u32,
    /// Parallelism factor (number of lanes).
    pub parallelism: u32,
}

impl PassphraseProvider {
    /// Create a new provider for encryption with a freshly generated random salt and default cost parameters.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if derivation fails.
    pub fn new_with_fresh_salt(
        passphrase: &str,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self::new(passphrase, salt, memory_kib, iterations, parallelism)
    }

    /// Create a provider from existing KDF parameters (for decryption).
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if parameters are invalid.
    pub fn new(
        passphrase: &str,
        salt: [u8; 16],
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self> {
        let kek = Self::derive_kek(passphrase, &salt, memory_kib, iterations, parallelism)?;
        Ok(Self {
            kek,
            salt,
            memory_kib,
            iterations,
            parallelism,
        })
    }

    /// Derive a 256-bit Key Encryption Key (KEK) using Argon2id.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if KDF derivation fails.
    pub fn derive_kek(
        passphrase: &str,
        salt: &[u8; 16],
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<SecretKey> {
        let params = Params::new(memory_kib, iterations, parallelism, Some(32))
            .map_err(|e| CoreError::CryptoError(format!("Invalid Argon2id parameters: {e}")))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut kek_bytes = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut kek_bytes)
            .map_err(|e| CoreError::CryptoError(format!("Argon2id derivation failed: {e}")))?;

        Ok(SecretKey::new(kek_bytes))
    }

    /// Return a reference to the derived KEK.
    #[must_use]
    pub const fn kek(&self) -> &SecretKey {
        &self.kek
    }
}

impl KmsProvider for PassphraseProvider {
    fn provider_id(&self) -> &'static str {
        "passphrase-argon2id"
    }

    fn key_identifier(&self) -> Option<String> {
        self.fingerprint().ok()
    }

    fn wrap_key(&self, dek: &SecretKey) -> Result<Vec<u8>> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &self.kek);
        let mut buffer = dek.as_bytes().to_vec();
        cipher.encrypt(
            &crate::recipient::PASSPHRASE_SLOT_NONCE,
            crate::recipient::PASSPHRASE_SLOT_AAD,
            &mut buffer,
        )?;
        Ok(buffer)
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &self.kek);
        let mut buffer = wrapped.to_vec();
        if cipher
            .decrypt(
                &crate::recipient::PASSPHRASE_SLOT_NONCE,
                crate::recipient::PASSPHRASE_SLOT_AAD,
                &mut buffer,
            )
            .is_ok()
            && buffer.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&buffer);
            return Ok(SecretKey::new(key));
        }

        let mut buffer2 = wrapped.to_vec();
        if cipher
            .decrypt(&DEK_WRAP_NONCE, DEK_WRAP_AAD, &mut buffer2)
            .is_ok()
            && buffer2.len() == 32
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&buffer2);
            return Ok(SecretKey::new(key));
        }

        Err(CoreError::AuthFailure)
    }

    fn fingerprint(&self) -> Result<String> {
        let mut hasher = Sha256::new();
        hasher.update(b"argon2id-kek-fingerprint:");
        hasher.update(self.kek.as_bytes());
        hasher.update(self.salt);
        Ok(hex::encode(hasher.finalize()))
    }

    fn update_header_kdf(&self, header: &mut ContainerHeader) {
        header.kdf_salt = self.salt;
        header.kdf_memory_kib = self.memory_kib;
        header.kdf_iterations = self.iterations;
        header.kdf_parallelism = self.parallelism;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_passphrase_provider_roundtrip_and_fingerprint() {
        let dek = SecretKey::generate();
        let provider =
            PassphraseProvider::new_with_fresh_salt("correct-passphrase", 1024, 1, 1).unwrap();

        let wrapped = provider.wrap_key(&dek).unwrap();
        let unwrapped = provider.unwrap_key(&wrapped).unwrap();
        assert_eq!(dek, unwrapped);

        let fp = provider.fingerprint().unwrap();
        assert_eq!(fp.len(), 64);

        let wrong_provider = PassphraseProvider::new(
            "wrong-passphrase",
            provider.salt,
            provider.memory_kib,
            provider.iterations,
            provider.parallelism,
        )
        .unwrap();

        assert!(wrong_provider.unwrap_key(&wrapped).is_err());
    }
}
