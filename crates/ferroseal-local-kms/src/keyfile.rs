//! Local Keyfile Provider with strict OS-level permission validation.

use super::provider::KmsProvider;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const KEYFILE_WRAP_AAD: &[u8] = b"epkg-keyfile-wrap-v3";
/// Legacy v0.1/v0.2 static nonce retained exclusively for backward-compatible unwrapping of 48-byte slots.
const LEGACY_KEYFILE_WRAP_NONCE: [u8; 12] = [0xFA; 12];
const WRAP_NONCE_LEN: usize = 12;
const WRAPPED_DEK_WITH_NONCE_LEN: usize = WRAP_NONCE_LEN + 32 + 16;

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

    /// Load an existing 256-bit keyfile with strict permission and exact-length checks (§6.2).
    ///
    /// Inspects metadata directly on the opened file handle (`fstat`) to eliminate TOCTOU races,
    /// and strictly rejects files whose size is not exactly 32 bytes.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if permissions are insecure or file length is not 32 bytes.
    pub fn load(path: impl AsRef<Path>, enforce_permissions: bool) -> Result<Self> {
        let path_ref = path.as_ref();
        let mut file = File::open(path_ref)?;
        let metadata = file.metadata()?;

        if !metadata.is_file() {
            return Err(CoreError::CryptoError(
                "Keyfile path must refer to a regular file".into(),
            ));
        }

        if enforce_permissions {
            Self::validate_metadata_permissions(&metadata)?;
        }

        if metadata.len() != 32 {
            return Err(CoreError::CryptoError(format!(
                "Keyfile must contain exactly 32 bytes (256-bit key), found {} bytes",
                metadata.len()
            )));
        }

        let mut key_bytes = Zeroizing::new([0u8; 32]);
        file.read_exact(&mut *key_bytes).map_err(|_| {
            CoreError::CryptoError("Keyfile must contain exactly 32 bytes (256-bit key)".into())
        })?;
        // Verify EOF so a growing file cannot silently truncate past 32 bytes
        let mut extra = [0u8; 1];
        if file.read(&mut extra)? != 0 {
            return Err(CoreError::CryptoError(
                "Keyfile must contain exactly 32 bytes (256-bit key)".into(),
            ));
        }

        Ok(Self {
            path: path_ref.to_path_buf(),
            kek: SecretKey::new(*key_bytes),
        })
    }

    fn validate_metadata_permissions(metadata: &std::fs::Metadata) -> Result<()> {
        if !metadata.is_file() {
            return Err(CoreError::CryptoError(
                "Keyfile path must refer to a regular file".into(),
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = metadata.mode();
            // Check that group (0o070) and others (0o007) have no permissions
            if (mode & 0o077) != 0 {
                return Err(CoreError::CryptoError(format!(
                    "Insecure keyfile permissions ({:#o}): keyfile must have mode 0600 (owner-only)",
                    mode & 0o777
                )));
            }
        }

        Ok(())
    }

    /// Validate that the keyfile has restrictive owner-only permissions.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if keyfile permissions allow group or others access.
    pub fn validate_permissions(path: &Path) -> Result<()> {
        let metadata = std::fs::metadata(path)?;
        Self::validate_metadata_permissions(&metadata)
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
        let mut nonce = [0u8; WRAP_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let mut buffer = Zeroizing::new(dek.as_bytes().to_vec());
        cipher.encrypt(&nonce, KEYFILE_WRAP_AAD, &mut buffer)?;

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
            (LEGACY_KEYFILE_WRAP_NONCE, wrapped)
        } else {
            return Err(CoreError::AuthFailure);
        };

        let mut buffer = Zeroizing::new(ct.to_vec());
        cipher.decrypt(&nonce, KEYFILE_WRAP_AAD, &mut buffer)?;

        if buffer.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&buffer);
        Ok(SecretKey::new(*key))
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
        let wrapped1 = provider.wrap_key(&dek).unwrap();
        let wrapped2 = provider.wrap_key(&dek).unwrap();
        // Verify fresh random 96-bit nonce per wrap (prevents AES-GCM nonce reuse)
        assert_eq!(wrapped1.len(), 60);
        assert_ne!(&wrapped1[..12], &wrapped2[..12]);
        assert_ne!(wrapped1, wrapped2);

        let unwrapped = loaded.unwrap_key(&wrapped1).unwrap();
        assert_eq!(dek, unwrapped);
        assert_eq!(dek, loaded.unwrap_key(&wrapped2).unwrap());

        // Keyfiles larger or smaller than 32 bytes must be rejected (no silent truncation)
        let oversize = dir.path().join("oversize.key");
        std::fs::write(&oversize, [0x11u8; 64]).unwrap();
        assert!(KeyfileProvider::load(&oversize, false).is_err());

        let undersize = dir.path().join("undersize.key");
        std::fs::write(&undersize, [0x11u8; 16]).unwrap();
        assert!(KeyfileProvider::load(&undersize, false).is_err());
    }
}
