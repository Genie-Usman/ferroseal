//! Algorithm Registry and NIST SP 800-131A Cryptographic Migration Validator.

use super::hybrid_kem::HybridKem;
use super::profile::{CryptoProfile, SecurityLevel};
use super::traits::KemScheme;
use ferroseal_core::error::{CoreError, Result};
use std::collections::HashMap;
use std::sync::Arc;

/// Dynamic runtime registry of cryptographic algorithms and schemes.
#[derive(Clone)]
pub struct AlgorithmRegistry {
    kem_schemes: HashMap<String, Arc<dyn KemScheme>>,
}

impl Default for AlgorithmRegistry {
    fn default() -> Self {
        let mut registry = Self::new();
        registry.register_kem("x25519-ml-kem-768-hybrid", Arc::new(HybridKem));
        registry
    }
}

impl AlgorithmRegistry {
    /// Create a new empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            kem_schemes: HashMap::new(),
        }
    }

    /// Register a Key Encapsulation Mechanism under a canonical name.
    pub fn register_kem(&mut self, name: impl Into<String>, kem: Arc<dyn KemScheme>) {
        self.kem_schemes.insert(name.into(), kem);
    }

    /// Query a registered KEM scheme by algorithm name.
    #[must_use]
    pub fn get_kem(&self, name: &str) -> Option<Arc<dyn KemScheme>> {
        self.kem_schemes.get(name).cloned()
    }

    /// Validate that a crypto profile complies with NIST SP 800-131A and engine security rules.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if any algorithm or parameter is non-compliant.
    pub fn validate_profile(&self, profile: &CryptoProfile) -> Result<()> {
        if profile.chunk_size < ferroseal_core::format::MIN_CHUNK_SIZE
            || profile.chunk_size > ferroseal_core::format::MAX_CHUNK_SIZE
        {
            return Err(CoreError::InvalidChunkSize(profile.chunk_size));
        }

        if profile.min_kdf_memory_kib < 16 * 1024 {
            return Err(CoreError::CryptoError(
                "KDF memory cost cannot be less than 16384 KiB (16 MiB)".into(),
            ));
        }
        if profile.min_kdf_iterations < 1 {
            return Err(CoreError::CryptoError(
                "KDF iterations must be at least 1".into(),
            ));
        }
        if profile.min_kdf_parallelism < 1 {
            return Err(CoreError::CryptoError(
                "KDF parallelism must be at least 1".into(),
            ));
        }

        if let Some(ref kem_name) = profile.kem_algorithm {
            if !self.kem_schemes.contains_key(kem_name) {
                return Err(CoreError::CryptoError(format!(
                    "Requested KEM algorithm '{kem_name}' is not registered in runtime registry"
                )));
            }
        } else if profile.security_level == SecurityLevel::HybridPostQuantum
            || profile.security_level == SecurityLevel::QuantumResistant
        {
            return Err(CoreError::CryptoError(
                "Post-quantum security profile mandates a registered KEM algorithm".into(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_default_and_validation() {
        let registry = AlgorithmRegistry::default();
        assert!(registry.get_kem("x25519-ml-kem-768-hybrid").is_some());
        assert!(registry.get_kem("unknown-scheme").is_none());

        let valid_profile = CryptoProfile::hybrid_post_quantum();
        assert!(registry.validate_profile(&valid_profile).is_ok());

        let mut invalid_profile = CryptoProfile::hybrid_post_quantum();
        invalid_profile.kem_algorithm = Some("nonexistent-kem".into());
        assert!(registry.validate_profile(&invalid_profile).is_err());

        let mut weak_mem = CryptoProfile::standard();
        weak_mem.min_kdf_memory_kib = 1024;
        assert!(registry.validate_profile(&weak_mem).is_err());

        let mut zero_iter = CryptoProfile::standard();
        zero_iter.min_kdf_iterations = 0;
        assert!(registry.validate_profile(&zero_iter).is_err());

        let mut zero_par = CryptoProfile::standard();
        zero_par.min_kdf_parallelism = 0;
        assert!(registry.validate_profile(&zero_par).is_err());
    }
}
