//! Dynamic Security Profiles and Crypto-Agility Policy configuration.

use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::error::{CoreError, Result};
use serde::{Deserialize, Serialize};

/// Target cryptographic security tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityLevel {
    /// Classical 256-bit AES-GCM or ChaCha20-Poly1305 with Argon2id passphrase derivation.
    Standard,
    /// Optimized for high-throughput software pipelines.
    HighPerformance,
    /// Hybrid Classical + Post-Quantum (X25519 + ML-KEM-768 FIPS 203).
    HybridPostQuantum,
    /// Strict Post-Quantum lattice cryptography only.
    QuantumResistant,
}

/// Dynamic, serializable cryptographic configuration profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoProfile {
    /// Human-readable profile name.
    pub name: String,
    /// Security assurance level.
    pub security_level: SecurityLevel,
    /// Symmetric AEAD cipher suite.
    pub cipher_suite: CipherSuite,
    /// Key Encapsulation Mechanism name if asymmetric/hybrid mode is enabled.
    pub kem_algorithm: Option<String>,
    /// Streaming chunk size in bytes.
    pub chunk_size: u32,
    /// Minimum Argon2id memory cost in KiB.
    pub min_kdf_memory_kib: u32,
    /// Minimum Argon2id iterations.
    pub min_kdf_iterations: u32,
    /// Minimum Argon2id parallelism.
    pub min_kdf_parallelism: u32,
    /// Whether legacy or deprecated algorithms are accepted for decryption.
    pub allow_legacy_ciphers: bool,
}

impl CryptoProfile {
    /// Standard production profile (AES-256-GCM, Argon2id 64MB, 64KB chunks).
    #[must_use]
    pub fn standard() -> Self {
        Self {
            name: "NIST-SP800-Standard".into(),
            security_level: SecurityLevel::Standard,
            cipher_suite: CipherSuite::Aes256Gcm,
            kem_algorithm: None,
            chunk_size: 64 * 1024,
            min_kdf_memory_kib: 64 * 1024,
            min_kdf_iterations: 3,
            min_kdf_parallelism: 4,
            allow_legacy_ciphers: false,
        }
    }

    /// High-performance stream profile using ChaCha20-Poly1305.
    #[must_use]
    pub fn high_performance() -> Self {
        Self {
            name: "High-Performance-ChaCha".into(),
            security_level: SecurityLevel::HighPerformance,
            cipher_suite: CipherSuite::ChaCha20Poly1305,
            kem_algorithm: None,
            chunk_size: 64 * 1024,
            min_kdf_memory_kib: 64 * 1024,
            min_kdf_iterations: 3,
            min_kdf_parallelism: 4,
            allow_legacy_ciphers: false,
        }
    }

    /// Hybrid Post-Quantum profile (AES-256-GCM + X25519 + ML-KEM-768).
    #[must_use]
    pub fn hybrid_post_quantum() -> Self {
        Self {
            name: "FIPS-203-Hybrid-PQC".into(),
            security_level: SecurityLevel::HybridPostQuantum,
            cipher_suite: CipherSuite::Aes256Gcm,
            kem_algorithm: Some("x25519-ml-kem-768-hybrid".into()),
            chunk_size: 64 * 1024,
            min_kdf_memory_kib: 64 * 1024,
            min_kdf_iterations: 3,
            min_kdf_parallelism: 4,
            allow_legacy_ciphers: false,
        }
    }

    /// Serialize this profile to a JSON string.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on serialization error.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::CryptoError(format!("Failed to serialize profile: {e}")))
    }

    /// Deserialize a profile from a JSON string.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on parse error.
    pub fn from_json(json_str: &str) -> Result<Self> {
        serde_json::from_str(json_str)
            .map_err(|e| CoreError::CryptoError(format!("Failed to parse profile JSON: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crypto_profile_json_roundtrip() {
        let p = CryptoProfile::hybrid_post_quantum();
        let json = p.to_json().unwrap();
        let parsed = CryptoProfile::from_json(&json).unwrap();
        assert_eq!(p, parsed);
    }
}
