//! OS-native Credential Store Provider (macOS Keychain, Windows Credential Manager, Linux Secret Service).

use super::provider::KmsProvider;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const KEYSTORE_WRAP_AAD: &[u8] = b"epkg-keystore-wrap-v3";
/// Legacy v0.1/v0.2 static nonce retained exclusively for backward-compatible unwrapping of 48-byte slots.
const LEGACY_KEYSTORE_WRAP_NONCE: [u8; 12] = [0xCC; 12];
const WRAP_NONCE_LEN: usize = 12;
const WRAPPED_DEK_WITH_NONCE_LEN: usize = WRAP_NONCE_LEN + 32 + 16;

/// Provider that stores and retrieves 256-bit KEKs via OS-native credential storage.
pub struct KeystoreProvider {
    /// Service namespace identifier (default: "epkg-encryption-engine").
    pub service_name: String,
    /// Credential user/key identifier.
    pub key_id: String,
    kek: SecretKey,
}

impl KeystoreProvider {
    /// Open or create a 256-bit KEK in the OS keystore.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on keystore access failure.
    pub fn open_or_create(service: &str, key_id: &str) -> Result<Self> {
        #[cfg(feature = "os-keyring")]
        {
            let entry = keyring::Entry::new(service, key_id).map_err(|e| {
                CoreError::CryptoError(format!("Failed to open keyring entry: {e}"))
            })?;

            let kek = match entry.get_password() {
                Ok(hex_secret) => {
                    let bytes = hex::decode(&hex_secret).map_err(|_| {
                        CoreError::CryptoError("Corrupted hex secret in OS keystore".into())
                    })?;
                    if bytes.len() != 32 {
                        return Err(CoreError::CryptoError(
                            "Invalid key length in OS keystore".into(),
                        ));
                    }
                    let mut key_arr = [0u8; 32];
                    key_arr.copy_from_slice(&bytes);
                    SecretKey::new(key_arr)
                }
                Err(keyring::Error::NoEntry) => {
                    let new_key = SecretKey::generate();
                    let hex_secret = hex::encode(new_key.as_bytes());
                    entry.set_password(&hex_secret).map_err(|e| {
                        CoreError::CryptoError(format!("Failed to save key in OS keystore: {e}"))
                    })?;
                    new_key
                }
                Err(e) => {
                    return Err(CoreError::CryptoError(format!(
                        "OS keystore query failed: {e}"
                    )))
                }
            };

            Ok(Self {
                service_name: service.to_string(),
                key_id: key_id.to_string(),
                kek,
            })
        }

        #[cfg(not(feature = "os-keyring"))]
        {
            let _ = (service, key_id);
            Err(CoreError::CryptoError(
                "OS keystore is not enabled in this build (missing 'os-keyring' feature)".into(),
            ))
        }
    }

    /// Create from a pre-loaded `SecretKey` (in-memory or testing).
    #[must_use]
    pub fn from_secret_key(service: &str, key_id: &str, kek: SecretKey) -> Self {
        Self {
            service_name: service.to_string(),
            key_id: key_id.to_string(),
            kek,
        }
    }
}

impl KmsProvider for KeystoreProvider {
    fn provider_id(&self) -> &'static str {
        "os-keystore"
    }

    fn key_identifier(&self) -> Option<String> {
        Some(format!("{}:{}", self.service_name, self.key_id))
    }

    fn wrap_key(&self, dek: &SecretKey) -> Result<Vec<u8>> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &self.kek);
        let mut nonce = [0u8; WRAP_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let mut buffer = Zeroizing::new(dek.as_bytes().to_vec());
        cipher.encrypt(&nonce, KEYSTORE_WRAP_AAD, &mut buffer)?;

        let mut out = Vec::with_capacity(WRAP_NONCE_LEN + buffer.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buffer);
        Ok(out)
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &self.kek);

        let (nonce, ct) = if wrapped.len() == WRAPPED_DEK_WITH_NONCE_LEN {
            let mut n = [0u8; WRAP_NONCE_LEN];
            n.copy_from_slice(&wrapped[..WRAP_NONCE_LEN]);
            (n, &wrapped[WRAP_NONCE_LEN..])
        } else if wrapped.len() == 32 + 16 {
            (LEGACY_KEYSTORE_WRAP_NONCE, wrapped)
        } else {
            return Err(CoreError::AuthFailure);
        };

        let mut buffer = Zeroizing::new(ct.to_vec());
        cipher.decrypt(&nonce, KEYSTORE_WRAP_AAD, &mut buffer)?;

        if buffer.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&buffer);
        Ok(SecretKey::new(*key))
    }

    fn fingerprint(&self) -> Result<String> {
        let mut hasher = Sha256::new();
        hasher.update(b"os-keystore-kek-fingerprint:");
        hasher.update(self.service_name.as_bytes());
        hasher.update(self.key_id.as_bytes());
        hasher.update(self.kek.as_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

/// In-memory mock keystore provider for headless test environments.
#[derive(Clone, Default)]
pub struct MockKeystoreProvider {
    store: Arc<Mutex<HashMap<String, SecretKey>>>,
}

impl MockKeystoreProvider {
    /// Create a new empty in-memory mock keystore.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Get or create a key under `key_id`.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn get_or_create(&self, key_id: &str) -> KeystoreProvider {
        let mut map = self
            .store
            .lock()
            .expect("MockKeystoreProvider mutex poisoned");
        let key = map
            .entry(key_id.to_string())
            .or_insert_with(SecretKey::generate)
            .clone();

        KeystoreProvider::from_secret_key("mock-keystore", key_id, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_keystore_provider_wrap_unwrap() {
        let mock_kms = MockKeystoreProvider::new();
        let provider = mock_kms.get_or_create("user-session-key");

        let dek = SecretKey::generate();
        let wrapped1 = provider.wrap_key(&dek).unwrap();
        let wrapped2 = provider.wrap_key(&dek).unwrap();
        // Verify fresh random 96-bit nonce per wrap (prevents AES-GCM nonce reuse)
        assert_eq!(wrapped1.len(), 60);
        assert_ne!(&wrapped1[..12], &wrapped2[..12]);
        assert_ne!(wrapped1, wrapped2);

        let unwrapped = provider.unwrap_key(&wrapped1).unwrap();
        assert_eq!(dek, unwrapped);
        assert_eq!(dek, provider.unwrap_key(&wrapped2).unwrap());

        let fp = provider.fingerprint().unwrap();
        assert_eq!(fp.len(), 64);
    }
}
