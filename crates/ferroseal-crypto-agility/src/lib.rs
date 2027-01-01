//! `ferroseal-crypto-agility`: Cryptographic agility and offline Hybrid Post-Quantum Key Encapsulation.
//!
//! # Architecture
//! - [`traits`]: Abstract `KemScheme` and `SignatureScheme` interfaces.
//! - [`hybrid_kem`]: Hybrid `X25519 + ML-KEM-768` (FIPS 203) offline encapsulation scheme and `HybridPqcProvider`.
//! - [`profile`]: Versioned, dynamic security profiles (`CryptoProfile`, `SecurityLevel`) per NIST SP 800-131A.
//! - [`registry`]: Dynamic runtime algorithm registry and policy validator.
//! - [`future_slots`]: Pluggable slots for emerging post-quantum algorithms (ML-KEM-1024, HQC, FALCON).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod future_slots;
pub mod hybrid_kem;
pub mod profile;
pub mod registry;
pub mod traits;

pub use future_slots::{AlgorithmSlotDescriptor, FalconSignatureSlot, HqcKemSlot, MlKem1024Slot};
pub use hybrid_kem::{
    format_hybrid_public_key, format_hybrid_secret_key, parse_hybrid_public_key,
    parse_hybrid_secret_key, unwrap_dek_from_hybrid_slot, unwrap_from_header_with_hybrid,
    wrap_dek_for_hybrid_slot, HybridCiphertext, HybridKem, HybridPqcProvider, HybridPublicKey,
    HybridSecretKey, HYBRID_CT_LEN, HYBRID_PK_LEN, HYBRID_SK_LEN, ML_KEM_768_CT_LEN,
    ML_KEM_768_PK_LEN, ML_KEM_768_SK_LEN,
};
pub use profile::{CryptoProfile, SecurityLevel};
pub use registry::AlgorithmRegistry;
pub use traits::{KemScheme, SignatureScheme};
