use ferroseal_core::CipherSuite;
use ferroseal_crypto_agility::{AlgorithmRegistry, CryptoProfile, SecurityLevel};

#[test]
fn test_security_profiles_and_json_migration() {
    let standard = CryptoProfile::standard();
    assert_eq!(standard.security_level, SecurityLevel::Standard);
    assert_eq!(standard.cipher_suite, CipherSuite::Aes256Gcm);
    assert!(standard.kem_algorithm.is_none());

    let hybrid = CryptoProfile::hybrid_post_quantum();
    assert_eq!(hybrid.security_level, SecurityLevel::HybridPostQuantum);
    assert_eq!(
        hybrid.kem_algorithm.as_deref(),
        Some("x25519-ml-kem-768-hybrid")
    );

    // Profile JSON round-trip
    let json = hybrid.to_json().unwrap();
    let loaded = CryptoProfile::from_json(&json).unwrap();
    assert_eq!(hybrid, loaded);
}

#[test]
fn test_algorithm_registry_validation_and_registration() {
    let mut registry = AlgorithmRegistry::default();
    assert!(registry.get_kem("x25519-ml-kem-768-hybrid").is_some());

    let profile = CryptoProfile::hybrid_post_quantum();
    assert!(registry.validate_profile(&profile).is_ok());

    // Register a custom mock KEM
    struct CustomKem;
    impl ferroseal_crypto_agility::KemScheme for CustomKem {
        fn algorithm_name(&self) -> &'static str {
            "custom-kem-v1"
        }
        fn encapsulate(
            &self,
            _pk: &[u8],
        ) -> ferroseal_core::error::Result<(Vec<u8>, ferroseal_core::memory::SecretKey)> {
            Ok((vec![0u8; 32], ferroseal_core::memory::SecretKey::generate()))
        }
        fn decapsulate(
            &self,
            _sk: &[u8],
            _ct: &[u8],
        ) -> ferroseal_core::error::Result<ferroseal_core::memory::SecretKey> {
            Ok(ferroseal_core::memory::SecretKey::generate())
        }
    }

    registry.register_kem("custom-kem-v1", std::sync::Arc::new(CustomKem));
    assert!(registry.get_kem("custom-kem-v1").is_some());
}
