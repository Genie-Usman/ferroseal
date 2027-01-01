//! Argon2id passphrase-to-KEK derivation and local key wrapping.

use super::provider::KmsProvider;
use argon2::{Algorithm, Argon2, Params, Version};
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::format::{ContainerHeader, SlotType};
use ferroseal_core::memory::SecretKey;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const DEK_WRAP_AAD: &[u8] = b"epkg-dek-wrap-v3";
/// Legacy v0.1/v0.2 static nonce retained exclusively for backward-compatible unwrapping of 48-byte slots.
const LEGACY_DEK_WRAP_NONCE: [u8; 12] = [0xEE; 12];
const WRAP_NONCE_LEN: usize = 12;
const WRAPPED_DEK_WITH_NONCE_LEN: usize = WRAP_NONCE_LEN + 32 + 16;

/// Minimum recommended memory cost in KiB (16 MiB) for offline brute-force resistance (§6.1).
pub const MIN_SECURITY_MEMORY_KIB: u32 = 16 * 1024;
/// Minimum recommended iteration count.
pub const MIN_SECURITY_ITERATIONS: u32 = 3;
/// Minimum recommended parallelism factor.
pub const MIN_SECURITY_PARALLELISM: u32 = 4;

/// Maximum permitted Argon2id memory cost (1 GiB) when parsing untrusted headers to prevent OOM denial-of-service.
pub const MAX_SECURITY_MEMORY_KIB: u32 = 1024 * 1024;
/// Maximum permitted Argon2id iteration count when parsing untrusted headers to prevent CPU denial-of-service.
pub const MAX_SECURITY_ITERATIONS: u32 = 64;
/// Maximum permitted Argon2id parallelism factor when parsing untrusted headers.
pub const MAX_SECURITY_PARALLELISM: u32 = 16;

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

    /// Validate Argon2id parameters against denial-of-service upper bounds before allocating memory or spinning CPU.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if parameters fall outside safe operational limits.
    pub fn validate_kdf_params(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<()> {
        if !(8..=MAX_SECURITY_MEMORY_KIB).contains(&memory_kib) {
            return Err(CoreError::CryptoError(format!(
                "Argon2id memory_kib ({memory_kib}) out of safe bounds (8..={MAX_SECURITY_MEMORY_KIB})"
            )));
        }
        if iterations == 0 || iterations > MAX_SECURITY_ITERATIONS {
            return Err(CoreError::CryptoError(format!(
                "Argon2id iterations ({iterations}) out of safe bounds (1..={MAX_SECURITY_ITERATIONS})"
            )));
        }
        if parallelism == 0 || parallelism > MAX_SECURITY_PARALLELISM {
            return Err(CoreError::CryptoError(format!(
                "Argon2id parallelism ({parallelism}) out of safe bounds (1..={MAX_SECURITY_PARALLELISM})"
            )));
        }
        Ok(())
    }

    /// Derive a 256-bit Key Encryption Key (KEK) using Argon2id.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if KDF parameters exceed safety bounds or derivation fails.
    pub fn derive_kek(
        passphrase: &str,
        salt: &[u8; 16],
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<SecretKey> {
        Self::validate_kdf_params(memory_kib, iterations, parallelism)?;

        let params = Params::new(memory_kib, iterations, parallelism, Some(32))
            .map_err(|e| CoreError::CryptoError(format!("Invalid Argon2id parameters: {e}")))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut kek_bytes = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut *kek_bytes)
            .map_err(|e| CoreError::CryptoError(format!("Argon2id derivation failed: {e}")))?;

        Ok(SecretKey::new(*kek_bytes))
    }

    /// Unwrap a DEK using an already-derived KEK (avoids duplicate Argon2id derivations).
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if decryption or tag verification fails.
    pub(crate) fn unwrap_with_kek(kek: &SecretKey, wrapped: &[u8]) -> Result<SecretKey> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, kek);

        // 1. Current format: 12-byte random nonce || 32-byte ciphertext || 16-byte GCM tag (60 bytes)
        if wrapped.len() == WRAPPED_DEK_WITH_NONCE_LEN {
            let mut nonce = [0u8; WRAP_NONCE_LEN];
            nonce.copy_from_slice(&wrapped[..WRAP_NONCE_LEN]);
            let mut buffer = Zeroizing::new(wrapped[WRAP_NONCE_LEN..].to_vec());
            if cipher
                .decrypt(&nonce, crate::recipient::PASSPHRASE_SLOT_AAD, &mut buffer)
                .is_ok()
                && buffer.len() == 32
            {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&buffer);
                return Ok(SecretKey::new(*key));
            }
            return Err(CoreError::AuthFailure);
        }

        // 2. Legacy v0.1/v0.2 48-byte format (passphrase slot AAD, then legacy DEK wrap AAD)
        if wrapped.len() == 32 + 16 {
            let mut buffer = Zeroizing::new(wrapped.to_vec());
            if cipher
                .decrypt(
                    &crate::recipient::LEGACY_PASSPHRASE_SLOT_NONCE,
                    crate::recipient::PASSPHRASE_SLOT_AAD,
                    &mut buffer,
                )
                .is_ok()
                && buffer.len() == 32
            {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&buffer);
                return Ok(SecretKey::new(*key));
            }

            let mut buffer2 = Zeroizing::new(wrapped.to_vec());
            if cipher
                .decrypt(&LEGACY_DEK_WRAP_NONCE, DEK_WRAP_AAD, &mut buffer2)
                .is_ok()
                && buffer2.len() == 32
            {
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&buffer2);
                return Ok(SecretKey::new(*key));
            }
        }

        Err(CoreError::AuthFailure)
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
        let mut nonce = [0u8; WRAP_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let mut buffer = Zeroizing::new(dek.as_bytes().to_vec());
        cipher.encrypt(&nonce, crate::recipient::PASSPHRASE_SLOT_AAD, &mut buffer)?;

        let mut out = Vec::with_capacity(WRAP_NONCE_LEN + buffer.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buffer);
        Ok(out)
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey> {
        Self::unwrap_with_kek(&self.kek, wrapped)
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

        // Keep synthesized primary Passphrase slot synchronized with header KDF parameters
        if header.recipients.len() == 1 && header.recipients[0].slot_type == SlotType::Passphrase {
            header.recipients[0].kdf_salt = self.salt;
            let mut extra = Vec::with_capacity(12);
            extra.extend_from_slice(&self.memory_kib.to_le_bytes());
            extra.extend_from_slice(&self.iterations.to_le_bytes());
            extra.extend_from_slice(&self.parallelism.to_le_bytes());
            header.recipients[0].extra_params = extra;
        }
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

        let wrapped1 = provider.wrap_key(&dek).unwrap();
        let wrapped2 = provider.wrap_key(&dek).unwrap();
        assert_eq!(wrapped1.len(), 60);
        assert_ne!(&wrapped1[..12], &wrapped2[..12]);

        let unwrapped = provider.unwrap_key(&wrapped1).unwrap();
        assert_eq!(dek, unwrapped);
        assert_eq!(dek, provider.unwrap_key(&wrapped2).unwrap());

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

        assert!(wrong_provider.unwrap_key(&wrapped1).is_err());

        // Reject excessive untrusted Argon2id parameters (OOM/CPU DoS guard)
        assert!(PassphraseProvider::derive_kek("pw", &[0u8; 16], u32::MAX, 3, 4).is_err());
        assert!(PassphraseProvider::derive_kek("pw", &[0u8; 16], 64 * 1024, 1000, 4).is_err());
        assert!(PassphraseProvider::derive_kek("pw", &[0u8; 16], 64 * 1024, 3, 100).is_err());
    }
}
