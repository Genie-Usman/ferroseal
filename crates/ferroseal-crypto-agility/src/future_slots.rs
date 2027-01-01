//! Pluggable architecture slots for emerging post-quantum algorithms (ML-KEM-1024, HQC, ML-DSA, FALCON).

use super::traits::{KemScheme, SignatureScheme};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::memory::SecretKey;

/// Specification metadata for an emerging cryptographic algorithm slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmSlotDescriptor {
    /// Canonical algorithm name.
    pub name: &'static str,
    /// NIST security strength category (1 to 5).
    pub nist_category: u8,
    /// Public key length in bytes.
    pub public_key_len: usize,
    /// Secret key length in bytes.
    pub secret_key_len: usize,
    /// Ciphertext or signature length in bytes.
    pub output_len: usize,
}

/// Extensibility slot for ML-KEM-1024 (NIST Category 5 Lattice KEM).
pub struct MlKem1024Slot;

impl MlKem1024Slot {
    /// Slot descriptor for ML-KEM-1024.
    pub const DESCRIPTOR: AlgorithmSlotDescriptor = AlgorithmSlotDescriptor {
        name: "ml-kem-1024",
        nist_category: 5,
        public_key_len: 1568,
        secret_key_len: 3168,
        output_len: 1568,
    };
}

impl KemScheme for MlKem1024Slot {
    fn algorithm_name(&self) -> &'static str {
        Self::DESCRIPTOR.name
    }

    fn encapsulate(&self, _recipient_public_key: &[u8]) -> Result<(Vec<u8>, SecretKey)> {
        Err(CoreError::CryptoError(
            "ML-KEM-1024 slot requires active hardware acceleration or dedicated provider plugin"
                .into(),
        ))
    }

    fn decapsulate(&self, _recipient_private_key: &[u8], _ciphertext: &[u8]) -> Result<SecretKey> {
        Err(CoreError::CryptoError(
            "ML-KEM-1024 slot requires active hardware acceleration or dedicated provider plugin"
                .into(),
        ))
    }
}

/// Extensibility slot for HQC (Hamming Quasi-Cyclic alternate code-based KEM).
pub struct HqcKemSlot;

impl HqcKemSlot {
    /// Slot descriptor for HQC-192.
    pub const DESCRIPTOR: AlgorithmSlotDescriptor = AlgorithmSlotDescriptor {
        name: "hqc-192",
        nist_category: 3,
        public_key_len: 4497,
        secret_key_len: 4561,
        output_len: 8978,
    };
}

impl KemScheme for HqcKemSlot {
    fn algorithm_name(&self) -> &'static str {
        Self::DESCRIPTOR.name
    }

    fn encapsulate(&self, _recipient_public_key: &[u8]) -> Result<(Vec<u8>, SecretKey)> {
        Err(CoreError::CryptoError(
            "HQC slot requires dedicated code-based provider plugin".into(),
        ))
    }

    fn decapsulate(&self, _recipient_private_key: &[u8], _ciphertext: &[u8]) -> Result<SecretKey> {
        Err(CoreError::CryptoError(
            "HQC slot requires dedicated code-based provider plugin".into(),
        ))
    }
}

/// Extensibility slot for FN-DSA / FALCON (Draft FIPS 206 signature scheme).
pub struct FalconSignatureSlot;

impl FalconSignatureSlot {
    /// Slot descriptor for FALCON-512.
    pub const DESCRIPTOR: AlgorithmSlotDescriptor = AlgorithmSlotDescriptor {
        name: "falcon-512",
        nist_category: 1,
        public_key_len: 897,
        secret_key_len: 1281,
        output_len: 666,
    };
}

impl SignatureScheme for FalconSignatureSlot {
    fn algorithm_name(&self) -> &'static str {
        Self::DESCRIPTOR.name
    }

    fn sign(&self, _secret_key: &[u8], _message: &[u8]) -> Result<Vec<u8>> {
        Err(CoreError::CryptoError(
            "FALCON signature slot requires dedicated signature plugin".into(),
        ))
    }

    fn verify(&self, _public_key: &[u8], _message: &[u8], _signature: &[u8]) -> Result<()> {
        Err(CoreError::CryptoError(
            "FALCON signature slot requires dedicated signature plugin".into(),
        ))
    }
}
