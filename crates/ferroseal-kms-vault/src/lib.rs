//! `ferroseal-kms-vault`: HashiCorp Vault Transit Secrets Engine KMS Provider.
//!
//! Provides enterprise envelope encryption targeting self-hosted HashiCorp Vault OSS
//! with deterministic fail-closed timeouts and token/AppRole authentication.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::doc_markdown)]

pub mod auth;
pub mod mock;

pub use auth::VaultAuth;
pub use mock::MockVaultTransit;

use base64::prelude::*;
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;
use ferroseal_local_kms::KmsProvider;
use secrecy::ExposeSecret;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::Zeroizing;

/// Vault Transit KMS Provider implementing `ferroseal_local_kms::KmsProvider`.
pub struct VaultKmsProvider {
    vault_url: String,
    transit_key_name: String,
    auth: VaultAuth,
    timeout: Duration,
    mock_backend: Option<MockVaultTransit>,
}

impl VaultKmsProvider {
    /// Create a live Vault KMS provider connected to a remote HashiCorp Vault server.
    #[must_use]
    pub fn new(
        vault_url: impl Into<String>,
        transit_key_name: impl Into<String>,
        auth: VaultAuth,
    ) -> Self {
        Self {
            vault_url: vault_url.into(),
            transit_key_name: transit_key_name.into(),
            auth,
            timeout: Duration::from_millis(3000),
            mock_backend: None,
        }
    }

    /// Create an in-memory mock Vault KMS provider for offline testing and failure injection.
    #[must_use]
    pub fn mock(transit_key_name: impl Into<String>, mock_backend: MockVaultTransit) -> Self {
        Self {
            vault_url: "http://127.0.0.1:8200".into(),
            transit_key_name: transit_key_name.into(),
            auth: VaultAuth::token("mock-token"),
            timeout: Duration::from_millis(3000),
            mock_backend: Some(mock_backend),
        }
    }

    /// Set the HTTP request timeout (defaults to 3 seconds for strict fail-closed guarantees).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn validate_transit_key_name(&self) -> Result<()> {
        let name = self.transit_key_name.as_str();
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || name.contains('?')
            || name.contains('#')
            || name.contains('%')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(CoreError::CryptoError(format!(
                "Invalid Vault transit key name: '{name}'"
            )));
        }
        Ok(())
    }

    /// Resolve a live Vault client token (direct token or AppRole login via `/v1/auth/approle/login`).
    fn resolve_client_token(
        &self,
        client: &reqwest::blocking::Client,
    ) -> Result<Zeroizing<String>> {
        match &self.auth {
            VaultAuth::Token(tok) => Ok(Zeroizing::new(tok.expose_secret().to_string())),
            VaultAuth::AppRole { role_id, secret_id } => {
                let login_url = format!(
                    "{}/v1/auth/approle/login",
                    self.vault_url.trim_end_matches('/')
                );
                let login_payload = json!({
                    "role_id": role_id,
                    "secret_id": secret_id.expose_secret(),
                });
                let resp = client
                    .post(&login_url)
                    .json(&login_payload)
                    .send()
                    .map_err(|e| {
                        CoreError::CryptoError(format!("Vault AppRole login failed / timeout: {e}"))
                    })?;
                if !resp.status().is_success() {
                    return Err(CoreError::AuthFailure);
                }
                let resp_json: serde_json::Value = resp.json().map_err(|e| {
                    CoreError::CryptoError(format!("Invalid Vault AppRole JSON response: {e}"))
                })?;
                let token = resp_json["auth"]["client_token"]
                    .as_str()
                    .ok_or(CoreError::AuthFailure)?;
                Ok(Zeroizing::new(token.to_string()))
            }
        }
    }
}

impl KmsProvider for VaultKmsProvider {
    fn provider_id(&self) -> &'static str {
        "hashicorp-vault-transit"
    }

    fn key_identifier(&self) -> Option<String> {
        Some(format!(
            "vault:{}/{}",
            self.vault_url, self.transit_key_name
        ))
    }

    fn wrap_key(&self, dek: &SecretKey) -> Result<Vec<u8>> {
        self.validate_transit_key_name()?;

        if let Some(ref mock) = self.mock_backend {
            let ct_str = mock.encrypt(&self.transit_key_name, dek.as_bytes())?;
            return Ok(ct_str.into_bytes());
        }

        // Live HTTP call to Vault Transit
        let client = reqwest::blocking::Client::builder()
            .timeout(self.timeout)
            .build()
            .map_err(|e| CoreError::CryptoError(format!("HTTP client build error: {e}")))?;

        let url = format!(
            "{}/v1/transit/encrypt/{}",
            self.vault_url.trim_end_matches('/'),
            self.transit_key_name
        );

        let token = self.resolve_client_token(&client)?;
        let plaintext_b64 = Zeroizing::new(BASE64_STANDARD.encode(dek.as_bytes()));
        let payload = json!({
            "plaintext": plaintext_b64.as_str()
        });

        let resp = client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&payload)
            .send()
            .map_err(|e| {
                CoreError::CryptoError(format!("Vault Transit connection failed / timeout: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(CoreError::AuthFailure);
        }

        let resp_json: serde_json::Value = resp
            .json()
            .map_err(|e| CoreError::CryptoError(format!("Invalid Vault JSON response: {e}")))?;

        let ciphertext = resp_json["data"]["ciphertext"]
            .as_str()
            .ok_or_else(|| CoreError::CryptoError("Missing ciphertext in Vault response".into()))?;

        Ok(ciphertext.as_bytes().to_vec())
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey> {
        self.validate_transit_key_name()?;
        let ct_str = std::str::from_utf8(wrapped).map_err(|_| CoreError::AuthFailure)?;

        if let Some(ref mock) = self.mock_backend {
            let plaintext_bytes = mock.decrypt(&self.transit_key_name, ct_str)?;
            if plaintext_bytes.len() != 32 {
                return Err(CoreError::AuthFailure);
            }
            let mut key_arr = Zeroizing::new([0u8; 32]);
            key_arr.copy_from_slice(&plaintext_bytes);
            return Ok(SecretKey::new(*key_arr));
        }

        let client = reqwest::blocking::Client::builder()
            .timeout(self.timeout)
            .build()
            .map_err(|e| CoreError::CryptoError(format!("HTTP client build error: {e}")))?;

        let url = format!(
            "{}/v1/transit/decrypt/{}",
            self.vault_url.trim_end_matches('/'),
            self.transit_key_name
        );

        let token = self.resolve_client_token(&client)?;
        let payload = json!({
            "ciphertext": ct_str
        });

        let resp = client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&payload)
            .send()
            .map_err(|e| {
                CoreError::CryptoError(format!("Vault Transit connection failed / timeout: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(CoreError::AuthFailure);
        }

        let resp_json: serde_json::Value = resp
            .json()
            .map_err(|e| CoreError::CryptoError(format!("Invalid Vault JSON response: {e}")))?;

        let plaintext_b64 = Zeroizing::new(
            resp_json["data"]["plaintext"]
                .as_str()
                .ok_or_else(|| {
                    CoreError::CryptoError("Missing plaintext in Vault response".into())
                })?
                .to_string(),
        );

        let raw_bytes = Zeroizing::new(
            BASE64_STANDARD
                .decode(plaintext_b64.as_str())
                .map_err(|_| CoreError::AuthFailure)?,
        );

        if raw_bytes.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut key_arr = Zeroizing::new([0u8; 32]);
        key_arr.copy_from_slice(&raw_bytes);
        Ok(SecretKey::new(*key_arr))
    }

    fn fingerprint(&self) -> Result<String> {
        let mut hasher = Sha256::new();
        hasher.update(b"vault-kms-fingerprint:");
        hasher.update(self.vault_url.as_bytes());
        hasher.update(self.transit_key_name.as_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_kms_provider_lifecycle() {
        let mock_server = MockVaultTransit::new();
        let provider = VaultKmsProvider::mock("epkg-master-key", mock_server);

        let dek = SecretKey::generate();
        let wrapped = provider.wrap_key(&dek).unwrap();
        assert!(wrapped.starts_with(b"vault:v1:"));

        let unwrapped = provider.unwrap_key(&wrapped).unwrap();
        assert_eq!(dek, unwrapped);
    }
}
