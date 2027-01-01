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

    /// Extract the current active client token string.
    #[must_use]
    pub fn client_token(&self) -> String {
        match self {
            Self::Token(tok) => tok.expose_secret().to_string(),
            Self::AppRole { secret_id, .. } => secret_id.expose_secret().to_string(),
        }
    }
}
