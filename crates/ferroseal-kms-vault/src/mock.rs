//! In-memory `HashiCorp` Vault Transit engine simulation with failure injection capabilities.

#![allow(clippy::doc_markdown)]

use base64::prelude::*;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// In-memory mock Vault Transit secrets engine for testing and deterministic failure injection.
#[derive(Clone)]
pub struct MockVaultTransit {
    state: Arc<Mutex<MockVaultState>>,
}

struct MockVaultState {
    keys: HashMap<String, SecretKey>,
    is_unreachable: bool,
    is_token_revoked: bool,
}

impl Default for MockVaultState {
    fn default() -> Self {
        let mut keys = HashMap::new();
        keys.insert("epkg-master-key".into(), SecretKey::generate());
        Self {
            keys,
            is_unreachable: false,
            is_token_revoked: false,
        }
    }
}

impl Default for MockVaultTransit {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(MockVaultState::default())),
        }
    }
}

impl MockVaultTransit {
    /// Create a new mock Vault Transit instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate network connectivity loss or service outage (Fail-Closed).
    pub fn simulate_network_failure(&self, unreachable: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.is_unreachable = unreachable;
    }

    /// Simulate a revoked or expired Vault token.
    pub fn simulate_token_revocation(&self, revoked: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.is_token_revoked = revoked;
    }

    /// Encrypt plaintext using the named transit key with a fresh random 96-bit nonce.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if token is revoked or `CoreError::CryptoError` on failure.
    pub fn encrypt(&self, key_name: &str, plaintext: &[u8]) -> Result<String> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.is_unreachable {
            return Err(CoreError::CryptoError(
                "Vault service unreachable: connection refused / timeout".into(),
            ));
        }
        if state.is_token_revoked {
            return Err(CoreError::AuthFailure);
        }

        let kek = state.keys.get(key_name).ok_or_else(|| {
            CoreError::CryptoError(format!("Transit key '{key_name}' not found in Vault"))
        })?;

        let cipher = create_cipher(CipherSuite::Aes256Gcm, kek);
        let nonce_src = SecretKey::generate();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_src.as_bytes()[..12]);

        let mut ct = plaintext.to_vec();
        cipher.encrypt(&nonce, b"vault-transit-wrap-v1", &mut ct)?;

        let mut combined = Vec::with_capacity(12 + ct.len());
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&ct);

        let b64 = BASE64_STANDARD.encode(&combined);
        Ok(format!("vault:v1:{b64}"))
    }

    /// Decrypt a Vault Transit ciphertext blob (format: `vault:v1:<base64>`).
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` on authentication failure or wrong key.
    pub fn decrypt(&self, key_name: &str, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.is_unreachable {
            return Err(CoreError::CryptoError(
                "Vault service unreachable: connection refused / timeout".into(),
            ));
        }
        if state.is_token_revoked {
            return Err(CoreError::AuthFailure);
        }

        let kek = state.keys.get(key_name).ok_or_else(|| {
            CoreError::CryptoError(format!("Transit key '{key_name}' not found in Vault"))
        })?;

        let stripped = ciphertext.strip_prefix("vault:v1:").ok_or_else(|| {
            CoreError::CryptoError("Invalid Vault Transit ciphertext prefix".into())
        })?;

        let raw_bytes = BASE64_STANDARD.decode(stripped).map_err(|e| {
            CoreError::CryptoError(format!("Invalid base64 in Vault response: {e}"))
        })?;
        if raw_bytes.len() < 12 + 16 {
            return Err(CoreError::AuthFailure);
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw_bytes[..12]);

        let cipher = create_cipher(CipherSuite::Aes256Gcm, kek);
        let mut buffer = Zeroizing::new(raw_bytes[12..].to_vec());
        cipher.decrypt(&nonce, b"vault-transit-wrap-v1", &mut buffer)?;

        Ok(buffer)
    }
}
