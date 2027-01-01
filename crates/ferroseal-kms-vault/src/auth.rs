//! Authentication mechanisms for `HashiCorp` Vault.

#![allow(clippy::doc_markdown)]

use secrecy::{ExposeSecret, SecretString};

/// Authentication credential models supported by the Vault Transit provider.
#[derive(Clone)]
pub enum VaultAuth {
    /// Direct Vault Token authentication (e.g. `s.xxxxxxxxxxxxx` or periodic batch tokens).
    Token(SecretString),
    /// AppRole authentication with `role_id` and `secret_id`.
    AppRole {
        /// AppRole Role ID.
        role_id: String,
        /// AppRole Secret ID.
        secret_id: SecretString,
    },
}

impl VaultAuth {
    /// Construct a Token authentication model.
    #[must_use]
    pub fn token(token_str: impl Into<String>) -> Self {
        Self::Token(SecretString::from(token_str.into()))
    }

    /// Construct an AppRole authentication model.
    #[must_use]
    pub fn app_role(role_id: impl Into<String>, secret_id: impl Into<String>) -> Self {
        Self::AppRole {
            role_id: role_id.into(),
            secret_id: SecretString::from(secret_id.into()),
        }
    }

    /// Extract the direct Vault token if using `VaultAuth::Token`, or `None` for `VaultAuth::AppRole`
    /// (which requires exchanging `role_id` + `secret_id` against `/v1/auth/approle/login`).
    #[must_use]
    pub fn direct_token(&self) -> Option<&str> {
        match self {
            Self::Token(tok) => Some(tok.expose_secret()),
            Self::AppRole { .. } => None,
        }
    }
}
