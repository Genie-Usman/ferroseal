//! Local offline Key Management Service (KMS), Identity, Access Control, and Key Rotation.
//!
//! # Architecture
//! - [`provider`]: Unified `KmsProvider` trait for local key wrapping and unwrapping.
//! - [`argon`]: `PassphraseProvider` with Argon2id key derivation and brute-force resistance baselines.
//! - [`keyfile`]: `KeyfileProvider` with OS-level permission validation.
//! - [`keystore`]: `KeystoreProvider` bridging to macOS Keychain, Windows Credential Manager, and Linux Secret Service.
//! - [`envelope`]: Envelope encryption lifecycle orchestrator.
//! - [`policy`]: Multi-user local access control and deny-by-default rule evaluation.
//! - [`audit`]: Tamper-evident structured audit logger with SHA-256 hash chaining.
//! - [`rotation`]: Header-only container key rotation ($\mathcal{O}(1)$ crypto cost).

#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod argon;
pub mod audit;
pub mod envelope;
pub mod keyfile;
pub mod keystore;
pub mod policy;
pub mod provider;
pub mod quorum;
pub mod recipient;
pub mod rotation;

pub use argon::{
    PassphraseProvider, DEFAULT_ITERATIONS, DEFAULT_MEMORY_KIB, DEFAULT_PARALLELISM,
    MIN_SECURITY_ITERATIONS, MIN_SECURITY_MEMORY_KIB, MIN_SECURITY_PARALLELISM,
};
pub use audit::{AuditAction, AuditEvent, AuditLogger, AuditStatus};
pub use envelope::EnvelopeManager;
pub use keyfile::KeyfileProvider;
pub use keystore::{KeystoreProvider, MockKeystoreProvider};
pub use policy::{LocalPolicyEngine, PolicyAction, PolicyDecision, PolicyRule, UserContext};
pub use provider::KmsProvider;
pub use quorum::{
    reconstruct_secret, split_secret, unwrap_from_header_with_shares, unwrap_from_quorum_slot,
    wrap_for_quorum, RecoveryShare,
};
pub use recipient::{
    format_public_key, format_secret_key, parse_public_key, parse_secret_key,
    MultiRecipientEnvelope,
};
pub use rotation::ContainerRotator;
