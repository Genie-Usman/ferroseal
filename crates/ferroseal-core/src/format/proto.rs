//! Protocol Buffers codec for the `.epkg` metadata header.

use crate::crypto::CipherSuite;
use crate::error::{CoreError, Result};
use prost::Message;

/// Protobuf-encoded cipher suite identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CipherSuiteProto {
    /// Unspecified or invalid cipher suite.
    Unspecified = 0,
    /// AES-256-GCM (FIPS-compliant, hardware accelerated).
    Aes256Gcm = 1,
    /// ChaCha20-Poly1305 (software-optimized stream cipher).
    Chacha20Poly1305 = 2,
}

impl From<CipherSuite> for CipherSuiteProto {
    fn from(suite: CipherSuite) -> Self {
        match suite {
            CipherSuite::Aes256Gcm => Self::Aes256Gcm,
            CipherSuite::ChaCha20Poly1305 => Self::Chacha20Poly1305,
        }
    }
}

impl TryFrom<CipherSuiteProto> for CipherSuite {
    type Error = CoreError;

    fn try_from(proto: CipherSuiteProto) -> Result<Self> {
        match proto {
            CipherSuiteProto::Aes256Gcm => Ok(Self::Aes256Gcm),
            CipherSuiteProto::Chacha20Poly1305 => Ok(Self::ChaCha20Poly1305),
            CipherSuiteProto::Unspecified => {
                Err(CoreError::InvalidHeader("Unspecified cipher suite".into()))
            }
        }
    }
}

/// Protobuf-encoded compression algorithm identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CompressionProto {
    /// No pre-encryption compression.
    None = 0,
    /// Zstandard streaming compression.
    Zstd = 1,
}

impl From<crate::compress::CompressionAlgorithm> for CompressionProto {
    fn from(algo: crate::compress::CompressionAlgorithm) -> Self {
        match algo {
            crate::compress::CompressionAlgorithm::None => Self::None,
            crate::compress::CompressionAlgorithm::Zstd => Self::Zstd,
        }
    }
}

impl From<CompressionProto> for crate::compress::CompressionAlgorithm {
    fn from(proto: CompressionProto) -> Self {
        match proto {
            CompressionProto::None => Self::None,
            CompressionProto::Zstd => Self::Zstd,
        }
    }
}

/// Protobuf-encoded recipient slot type identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum SlotTypeProto {
    /// Argon2id passphrase derivation.
    Passphrase = 0,
    /// Classical X25519 ECDH + HKDF.
    X25519 = 1,
    /// Post-Quantum Hybrid (X25519 + ML-KEM-768).
    HybridPqc = 2,
    /// Shamir's Secret Sharing (M-of-N) Quorum Recovery.
    QuorumRecovery = 3,
}

/// Protobuf representation of Argon2id KDF parameters.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct KdfParametersProto {
    /// 16-byte random salt.
    #[prost(bytes = "vec", tag = "1")]
    pub salt: Vec<u8>,
    /// Memory cost in KiB.
    #[prost(uint32, tag = "2")]
    pub memory_kib: u32,
    /// Iteration count / time cost.
    #[prost(uint32, tag = "3")]
    pub iterations: u32,
    /// Parallelism factor / lanes.
    #[prost(uint32, tag = "4")]
    pub parallelism: u32,
}

/// Protobuf representation of a multi-recipient envelope recipient slot.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RecipientSlotProto {
    /// 16-byte UUID, public-key fingerprint, or hash.
    #[prost(bytes = "vec", tag = "1")]
    pub recipient_id: Vec<u8>,
    /// Recipient slot type (Passphrase, X25519, `HybridPqc`, `QuorumRecovery`).
    #[prost(enumeration = "SlotTypeProto", tag = "2")]
    pub slot_type: i32,
    /// Ephemeral public key / encapsulation ciphertext (for asymmetric / PQC KEM).
    #[prost(bytes = "vec", tag = "3")]
    pub ephemeral_pubkey: Vec<u8>,
    /// Salt used for KDF derivation (for passphrase slots).
    #[prost(bytes = "vec", tag = "4")]
    pub kdf_salt: Vec<u8>,
    /// DEK wrapped under this recipient's derived KEK (ciphertext + 16B tag).
    #[prost(bytes = "vec", tag = "5")]
    pub wrapped_dek: Vec<u8>,
    /// Extra parameters (e.g. serialized Argon2 cost params: `memory_kib`, iterations, parallelism).
    #[prost(bytes = "vec", tag = "6")]
    pub extra_params: Vec<u8>,
}

/// Protobuf representation of a Shamir's Secret Sharing (M-of-N) break-glass recovery slot.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct QuorumRecoverySlotProto {
    /// 16-byte unique identifier for the quorum policy.
    #[prost(bytes = "vec", tag = "1")]
    pub slot_id: Vec<u8>,
    /// Minimum shares required for reconstruction (M).
    #[prost(uint32, tag = "2")]
    pub threshold_m: u32,
    /// Total shares minted (N).
    #[prost(uint32, tag = "3")]
    pub total_shares_n: u32,
    /// 32-byte salt for share derivation and key binding.
    #[prost(bytes = "vec", tag = "4")]
    pub ephemeral_salt: Vec<u8>,
    /// DEK encrypted under reconstructed Master Recovery Key (MRK).
    #[prost(bytes = "vec", tag = "5")]
    pub wrapped_dek: Vec<u8>,
    /// SHA-256 hash commitment to verify MRK integrity on reconstruction.
    #[prost(bytes = "vec", tag = "6")]
    pub commitment_hash: Vec<u8>,
}

/// Key-value metadata pair for deterministic canonical signing.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MetadataEntryProto {
    /// Metadata key name.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Metadata string value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// Protobuf representation of the canonical `.epkg` container metadata header.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct EpkgHeaderProto {
    /// Random per-file 128-bit unique identifier (16 bytes).
    #[prost(bytes = "vec", tag = "1")]
    pub file_id: Vec<u8>,
    /// Container specification version.
    #[prost(uint32, tag = "2")]
    pub container_version: u32,
    /// Symmetric AEAD cipher suite.
    #[prost(enumeration = "CipherSuiteProto", tag = "3")]
    pub cipher_suite: i32,
    /// Random per-file 96-bit base initialization vector (12 bytes).
    #[prost(bytes = "vec", tag = "4")]
    pub base_iv: Vec<u8>,
    /// Plaintext chunk size in bytes (default: 65536).
    #[prost(uint32, tag = "5")]
    pub chunk_size: u32,
    /// Wrapped Data Encryption Key (DEK) [Legacy/Fallback].
    #[prost(bytes = "vec", tag = "6")]
    pub encrypted_dek: Vec<u8>,
    /// KDF parameters for passphrase-derived KEK [Legacy/Fallback].
    #[prost(message, optional, tag = "7")]
    pub kdf_parameters: Option<KdfParametersProto>,
    /// Optional key identifier / fingerprint for keyfiles or keystores.
    #[prost(string, optional, tag = "8")]
    pub key_identifier: Option<String>,
    /// 256-bit Header-MAC covering canonical metadata (32 bytes).
    #[prost(bytes = "vec", tag = "9")]
    pub header_mac: Vec<u8>,
    /// Pre-encryption compression algorithm.
    #[prost(enumeration = "CompressionProto", tag = "10")]
    pub compression: i32,
    /// Pre-encryption compression level.
    #[prost(int32, tag = "11")]
    pub compression_level: i32,
    /// Multi-recipient envelope recipient slots.
    #[prost(message, repeated, tag = "12")]
    pub recipients: Vec<RecipientSlotProto>,
    /// Shamir quorum break-glass recovery slots.
    #[prost(message, repeated, tag = "13")]
    pub quorum_slots: Vec<QuorumRecoverySlotProto>,
    /// Authenticated user-defined metadata / build tags (sorted deterministically).
    #[prost(message, repeated, tag = "14")]
    pub custom_metadata: Vec<MetadataEntryProto>,
}

impl EpkgHeaderProto {
    /// Encode the message into a byte vector.
    #[must_use]
    pub fn encode_to_vec(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        let _ = self.encode(&mut buf);
        buf
    }

    /// Decode the message from a byte slice with strict validation.
    ///
    /// # Errors
    /// Returns `CoreError::InvalidHeader` on malformed protobuf stream.
    pub fn decode_from_slice(buf: &[u8]) -> Result<Self> {
        Self::decode(buf)
            .map_err(|e| CoreError::InvalidHeader(format!("Protobuf decode error: {e}")))
    }
}
