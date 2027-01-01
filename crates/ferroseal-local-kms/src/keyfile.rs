//! Local Keyfile Provider with strict OS-level permission validation.

use super::provider::KmsProvider;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const KEYFILE_WRAP_AAD: &[u8] = b"epkg-keyfile-wrap-v3";
const KEYFILE_WRAP_NONCE: [u8; 12] = [0xFA; 12];

/// Provider that loads a 256-bit KEK from a dedicated local keyfile.
pub struct KeyfileProvider {
    /// File path to the keyfile.
    pub path: PathBuf,
    kek: SecretKey,
}

impl KeyfileProvider {
    /// Generate a new 256-bit random keyfile on disk with secure OS permissions.
    ///
    /// # Errors
    /// Returns `CoreError::Io` on filesystem failure.
    pub fn generate(path: impl AsRef<Path>) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let key = SecretKey::generate();

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600) // Read/Write for owner only
                .open(&path_buf)?;
            file.write_all(key.as_bytes())?;
        }

        #[cfg(not(unix))]
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path_buf)?;
            file.write_all(key.as_bytes())?;
        }

        Ok(Self {
            path: path_buf,
            kek: key,
        })
    }

    /// Load an existing 256-bit keyfile with strict permission checks (§6.2).
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if permissions are insecure or file length is invalid.
    pub fn load(path: impl AsRef<Path>, enforce_permissions: bool) -> Result<Self> {
        let path_ref = path.as_ref();

        if enforce_permissions {
            Self::validate_permissions(path_ref)?;
        }

        let mut file = File::open(path_ref)?;
        let mut key_bytes = [0u8; 32];
        file.read_exact(&mut key_bytes).map_err(|_| {
            CoreError::CryptoError("Keyfile must contain exactly 32 bytes (256-bit key)".into())
        })?;

        Ok(Self {
            path: path_ref.to_path_buf(),
            kek: SecretKey::new(key_bytes),
        })
    }

    /// Validate that the keyfile has restrictive owner-only permissions.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if keyfile permissions allow group or others access.
    pub fn validate_permissions(path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(path)?;
            let mode = metadata.mode();
            // Check that group (0o070) and others (0o007) have no permissions
            if (mode & 0o077) != 0 {
                return Err(CoreError::CryptoError(format!(
                    "Insecure keyfile permissions ({:#o}): keyfile must have mode 0600 (owner-only)",
                    mode & 0o777
                )));
            }
        }

        #[cfg(not(unix))]
        {
            let metadata = std::fs::metadata(path)?;
            if metadata.is_dir() {
                return Err(CoreError::CryptoError("Keyfile path is a directory".into()));
            }
        }

        Ok(())
    }

    /// Return a reference to the loaded KEK.
    #[must_use]
    pub const fn kek(&self) -> &SecretKey {
        &self.kek
    }
}

impl KmsProvider for KeyfileProvider {
    fn provider_id(&self) -> &'static str {
        "local-keyfile"
    }

    fn key_identifier(&self) -> Option<String> {
        self.fingerprint().ok()
    }

    fn wrap_key(&self, dek: &SecretKey) -> Result<Vec<u8>> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &self.kek);
        let mut buffer = dek.as_bytes().to_vec();
        cipher.encrypt(&KEYFILE_WRAP_NONCE, KEYFILE_WRAP_AAD, &mut buffer)?;
        Ok(buffer)
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey> {
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &self.kek);
        let mut buffer = wrapped.to_vec();
        cipher.decrypt(&KEYFILE_WRAP_NONCE, KEYFILE_WRAP_AAD, &mut buffer)?;

        if buffer.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&buffer);
        Ok(SecretKey::new(key))
    }

    fn fingerprint(&self) -> Result<String> {
        let mut hasher = Sha256::new();
        hasher.update(b"keyfile-kek-fingerprint:");
        hasher.update(self.kek.as_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_keyfile_provider_generate_load_and_wrap() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("master.key");

        let provider = KeyfileProvider::generate(&key_path).unwrap();
        assert!(key_path.exists());

        let loaded = KeyfileProvider::load(&key_path, false).unwrap();
        assert_eq!(provider.kek, loaded.kek);

        let dek = SecretKey::generate();
        let wrapped = provider.wrap_key(&dek).unwrap();
        let unwrapped = loaded.unwrap_key(&wrapped).unwrap();
        assert_eq!(dek, unwrapped);
    }
}
