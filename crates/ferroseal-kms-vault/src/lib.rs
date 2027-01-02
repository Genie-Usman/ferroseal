//! `ferroseal-kms-vault`: HashiCorp Vault Transit Secrets Engine KMS Provider.
//!
//! Provides enterprise envelope encryption targeting self-hosted HashiCorp Vault OSS
//! with deterministic fail-closed timeouts, redirect blocking, HTTPS enforcement,
//! zeroized secret deserialization, and token/AppRole authentication.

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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Serialize)]
struct AppRoleLoginRequest<'a> {
    role_id: &'a str,
    secret_id: &'a str,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct AppRoleAuthPayload {
    client_token: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct AppRoleLoginResponse {
    auth: AppRoleAuthPayload,
}

#[derive(Serialize)]
struct TransitEncryptRequest<'a> {
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct TransitEncryptData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct TransitEncryptResponse {
    data: TransitEncryptData,
}

#[derive(Serialize)]
struct TransitDecryptRequest<'a> {
    ciphertext: &'a str,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TransitDecryptData {
    plaintext: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TransitDecryptResponse {
    data: TransitDecryptData,
}

/// Vault Transit KMS Provider implementing `ferroseal_local_kms::KmsProvider`.
pub struct VaultKmsProvider {
    vault_url: String,
    transit_key_name: String,
    auth: VaultAuth,
    timeout: Duration,
    allow_insecure_http: bool,
    mock_backend: Option<MockVaultTransit>,
}

impl VaultKmsProvider {
    /// Create a live Vault KMS provider connected to a remote HashiCorp Vault server.
    ///
    /// Enforces `https://` by default and disables HTTP redirects so `X-Vault-Token` and
    /// Transit payloads can never be forwarded to a third-party origin.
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
            allow_insecure_http: false,
            mock_backend: None,
        }
    }

    /// Create an in-memory mock Vault KMS provider for offline testing and failure injection.
    #[must_use]
    pub fn mock(transit_key_name: impl Into<String>, mock_backend: MockVaultTransit) -> Self {
        Self {
            vault_url: "https://127.0.0.1:8200".into(),
            transit_key_name: transit_key_name.into(),
            auth: VaultAuth::token("mock-token"),
            timeout: Duration::from_millis(3000),
            allow_insecure_http: false,
            mock_backend: Some(mock_backend),
        }
    }

    /// Set the HTTP request timeout (defaults to 3 seconds for strict fail-closed guarantees).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Explicitly opt in to cleartext `http://` Vault URLs (for isolated local dev/testing only).
    #[must_use]
    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    fn validate_vault_url(&self) -> Result<()> {
        let url = self.vault_url.trim();
        if url.starts_with("https://") {
            return Ok(());
        }
        if self.allow_insecure_http && url.starts_with("http://") {
            return Ok(());
        }
        Err(CoreError::CryptoError(
            "Vault URL must use https:// (cleartext http:// requires explicit with_allow_insecure_http(true))"
                .into(),
        ))
    }

    fn build_http_client(&self) -> Result<reqwest::blocking::Client> {
        self.validate_vault_url()?;
        // Disable redirects completely: reqwest does not strip `X-Vault-Token` on cross-origin
        // redirects, and 307/308 redirects would replay POST bodies (DEKs / AppRole `secret_id`).
        reqwest::blocking::Client::builder()
            .timeout(self.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CoreError::CryptoError(format!("HTTP client build error: {e}")))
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
                let login_payload = AppRoleLoginRequest {
                    role_id,
                    secret_id: secret_id.expose_secret(),
                };
                let body = Zeroizing::new(serde_json::to_vec(&login_payload).map_err(|e| {
                    CoreError::CryptoError(format!("Failed to serialize AppRole payload: {e}"))
                })?);
                let resp = client
                    .post(&login_url)
                    .header("Content-Type", "application/json")
                    .body(body.as_slice().to_vec())
                    .send()
                    .map_err(|e| {
                        CoreError::CryptoError(format!("Vault AppRole login failed / timeout: {e}"))
                    })?;
                if !resp.status().is_success() {
                    return Err(CoreError::AuthFailure);
                }
                let resp_bytes = Zeroizing::new(
                    resp.bytes()
                        .map_err(|e| {
                            CoreError::CryptoError(format!(
                                "Invalid Vault AppRole response body: {e}"
                            ))
                        })?
                        .to_vec(),
                );
                let parsed: AppRoleLoginResponse =
                    serde_json::from_slice(&resp_bytes).map_err(|e| {
                        CoreError::CryptoError(format!("Invalid Vault AppRole JSON response: {e}"))
                    })?;
                if parsed.auth.client_token.is_empty() {
                    return Err(CoreError::AuthFailure);
                }
                Ok(Zeroizing::new(parsed.auth.client_token.clone()))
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

        let client = self.build_http_client()?;
        let url = format!(
            "{}/v1/transit/encrypt/{}",
            self.vault_url.trim_end_matches('/'),
            self.transit_key_name
        );

        let token = self.resolve_client_token(&client)?;
        let plaintext_b64 = Zeroizing::new(BASE64_STANDARD.encode(dek.as_bytes()));
        let req_body = TransitEncryptRequest {
            plaintext: plaintext_b64.as_str(),
        };
        let body = Zeroizing::new(serde_json::to_vec(&req_body).map_err(|e| {
            CoreError::CryptoError(format!("Failed to serialize Vault encrypt request: {e}"))
        })?);

        let resp = client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .header("Content-Type", "application/json")
            .body(body.as_slice().to_vec())
            .send()
            .map_err(|e| {
                CoreError::CryptoError(format!("Vault Transit connection failed / timeout: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(CoreError::AuthFailure);
        }

        let parsed: TransitEncryptResponse = resp
            .json()
            .map_err(|e| CoreError::CryptoError(format!("Invalid Vault JSON response: {e}")))?;

        if parsed.data.ciphertext.is_empty() {
            return Err(CoreError::CryptoError(
                "Missing ciphertext in Vault response".into(),
            ));
        }

        Ok(parsed.data.ciphertext.into_bytes())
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

        let client = self.build_http_client()?;
        let url = format!(
            "{}/v1/transit/decrypt/{}",
            self.vault_url.trim_end_matches('/'),
            self.transit_key_name
        );

        let token = self.resolve_client_token(&client)?;
        let req_body = TransitDecryptRequest { ciphertext: ct_str };

        let resp = client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&req_body)
            .send()
            .map_err(|e| {
                CoreError::CryptoError(format!("Vault Transit connection failed / timeout: {e}"))
            })?;

        if !resp.status().is_success() {
            return Err(CoreError::AuthFailure);
        }

        let resp_bytes = Zeroizing::new(
            resp.bytes()
                .map_err(|e| CoreError::CryptoError(format!("Invalid Vault response body: {e}")))?
                .to_vec(),
        );
        let parsed: TransitDecryptResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| CoreError::CryptoError(format!("Invalid Vault JSON response: {e}")))?;

        let raw_bytes = Zeroizing::new(
            BASE64_STANDARD
                .decode(parsed.data.plaintext.as_str())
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

    #[test]
    fn test_vault_rejects_cleartext_http_by_default() {
        let provider = VaultKmsProvider::new(
            "http://vault.example.internal:8200",
            "epkg-master",
            VaultAuth::token("s.fake"),
        );
        let dek = SecretKey::generate();
        assert!(provider.wrap_key(&dek).is_err());
        assert!(provider.unwrap_key(b"vault:v1:abc").is_err());
    }
}
