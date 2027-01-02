//! Binary `.epkg` container header parser and serializer backed by Protocol Buffers.

use super::proto::{
    CipherSuiteProto, CompressionProto, EpkgHeaderProto, KdfParametersProto, RecipientSlotProto,
    SlotTypeProto,
};
use crate::compress::CompressionAlgorithm;
use crate::crypto::{compute_header_mac, verify_header_mac, CipherSuite};
use crate::error::{CoreError, Result};
use crate::memory::SecretKey;
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::{Read, Seek, SeekFrom, Write};

/// Magic bytes prefix for all `.epkg` files ("EPKG" = `0x45 0x50 0x4B 0x47`).
pub const EPKG_MAGIC: [u8; 4] = [0x45, 0x50, 0x4B, 0x47];

/// Magic bytes identifier for SFX trailers ("EPKGSFX\0").
pub const SFX_MAGIC: &[u8; 8] = b"EPKGSFX\0";

/// Fixed length of the SFX trailer in bytes.
pub const SFX_TRAILER_LEN: u64 = 64;

/// Current container format specification version (Version 3.0).
pub const EPKG_VERSION: u16 = 3;

/// Default streaming chunk size (64 KB).
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

/// Minimum allowed chunk size (4 KB).
pub const MIN_CHUNK_SIZE: u32 = 4 * 1024;

/// Maximum allowed chunk size (16 MB).
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Minimum valid container header length.
pub const MIN_HEADER_SIZE: usize = 32;

/// Maximum allowed container header size (64 KB) to prevent denial-of-service allocations.
pub const MAX_HEADER_SIZE: usize = 64 * 1024;

/// Key management / encapsulation type of a recipient slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum SlotType {
    /// Argon2id passphrase derivation.
    Passphrase,
    /// Classical X25519 ECDH + HKDF.
    X25519,
    /// Post-Quantum Hybrid (X25519 + ML-KEM-768).
    HybridPqc,
    /// Shamir's Secret Sharing (M-of-N) Quorum Recovery.
    QuorumRecovery,
}

impl From<SlotType> for SlotTypeProto {
    fn from(t: SlotType) -> Self {
        match t {
            SlotType::Passphrase => Self::Passphrase,
            SlotType::X25519 => Self::X25519,
            SlotType::HybridPqc => Self::HybridPqc,
            SlotType::QuorumRecovery => Self::QuorumRecovery,
        }
    }
}

impl From<SlotTypeProto> for SlotType {
    fn from(proto: SlotTypeProto) -> Self {
        match proto {
            SlotTypeProto::Passphrase => Self::Passphrase,
            SlotTypeProto::X25519 => Self::X25519,
            SlotTypeProto::HybridPqc => Self::HybridPqc,
            SlotTypeProto::QuorumRecovery => Self::QuorumRecovery,
        }
    }
}

/// A single recipient slot inside the multi-recipient envelope header.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecipientSlot {
    /// 16-byte UUID, public-key fingerprint, or hash.
    pub recipient_id: Vec<u8>,
    /// Recipient slot key management / encapsulation type.
    pub slot_type: SlotType,
    /// Ephemeral public key / encapsulation ciphertext.
    pub ephemeral_pubkey: Vec<u8>,
    /// Salt used for KDF derivation (for passphrase slots).
    pub kdf_salt: [u8; 16],
    /// DEK wrapped under this recipient's derived KEK (ciphertext + 16B tag).
    pub wrapped_dek: Vec<u8>,
    /// Extra parameters (e.g. serialized Argon2 cost params: `memory_kib`, iterations, parallelism).
    pub extra_params: Vec<u8>,
}

/// A Shamir's Secret Sharing (M-of-N) break-glass recovery slot.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QuorumRecoverySlot {
    /// 16-byte unique identifier for the quorum policy.
    pub slot_id: Vec<u8>,
    /// Minimum shares required for reconstruction (M).
    pub threshold_m: u32,
    /// Total shares minted (N).
    pub total_shares_n: u32,
    /// 32-byte salt for share derivation and key binding.
    pub ephemeral_salt: [u8; 32],
    /// DEK encrypted under reconstructed Master Recovery Key (MRK).
    pub wrapped_dek: Vec<u8>,
    /// SHA-256 hash commitment to verify MRK integrity on reconstruction.
    pub commitment_hash: [u8; 32],
}

/// Container header carrying cryptographic metadata required for offline decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerHeader {
    /// Format version number.
    pub version: u16,
    /// Random per-file 128-bit identifier.
    pub file_id: [u8; 16],
    /// Random per-file 96-bit base initialization vector.
    pub base_iv: [u8; 12],
    /// Symmetric AEAD cipher suite used for chunk encryption.
    pub cipher_suite: CipherSuite,
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
    /// Wrapped Data Encryption Key (DEK).
    pub wrapped_dek: Vec<u8>,
    /// Argon2id KDF salt.
    pub kdf_salt: [u8; 16],
    /// Argon2id memory cost in KiB.
    pub kdf_memory_kib: u32,
    /// Argon2id time cost (iterations).
    pub kdf_iterations: u32,
    /// Argon2id parallelism factor (lanes).
    pub kdf_parallelism: u32,
    /// Optional key identifier (fingerprint) for keyfile / OS keystore lookups.
    pub key_identifier: Option<String>,
    /// Pre-encryption compression algorithm.
    pub compression: CompressionAlgorithm,
    /// Pre-encryption compression level (e.g. 3 for zstd).
    pub compression_level: i32,
    /// 256-bit Header-MAC covering the canonical serialized metadata.
    pub header_mac: [u8; 32],
    /// Multi-recipient envelope slots.
    pub recipients: Vec<RecipientSlot>,
    /// Shamir quorum break-glass recovery slots.
    pub quorum_slots: Vec<QuorumRecoverySlot>,
    /// Authenticated user-defined metadata and build tags.
    pub custom_metadata: std::collections::BTreeMap<String, String>,
}

impl ContainerHeader {
    /// Create a new container header with freshly generated random `file_id` and `base_iv`.
    #[must_use]
    pub fn new(
        cipher_suite: CipherSuite,
        chunk_size: u32,
        wrapped_dek: Vec<u8>,
        kdf_salt: [u8; 16],
        kdf_memory_kib: u32,
        kdf_iterations: u32,
        kdf_parallelism: u32,
    ) -> Self {
        let mut file_id = [0u8; 16];
        let mut base_iv = [0u8; 12];
        OsRng.fill_bytes(&mut file_id);
        OsRng.fill_bytes(&mut base_iv);

        let default_slot = RecipientSlot {
            recipient_id: kdf_salt.to_vec(),
            slot_type: SlotType::Passphrase,
            ephemeral_pubkey: Vec::new(),
            kdf_salt,
            wrapped_dek: wrapped_dek.clone(),
            extra_params: {
                let mut p = Vec::with_capacity(12);
                p.extend_from_slice(&kdf_memory_kib.to_le_bytes());
                p.extend_from_slice(&kdf_iterations.to_le_bytes());
                p.extend_from_slice(&kdf_parallelism.to_le_bytes());
                p
            },
        };

        Self {
            version: EPKG_VERSION,
            file_id,
            base_iv,
            cipher_suite,
            chunk_size,
            wrapped_dek,
            kdf_salt,
            kdf_memory_kib,
            kdf_iterations,
            kdf_parallelism,
            key_identifier: None,
            compression: CompressionAlgorithm::None,
            compression_level: 3,
            header_mac: [0u8; 32],
            recipients: vec![default_slot],
            quorum_slots: Vec::new(),
            custom_metadata: std::collections::BTreeMap::new(),
        }
    }

    /// Add a recipient slot to the multi-recipient envelope header.
    pub fn add_recipient(&mut self, slot: RecipientSlot) {
        self.recipients.push(slot);
    }

    /// Replace all recipient slots in the header.
    pub fn set_recipients(&mut self, slots: Vec<RecipientSlot>) {
        self.recipients = slots;
    }

    /// Add a Shamir's Secret Sharing quorum recovery slot.
    pub fn add_quorum_slot(&mut self, slot: QuorumRecoverySlot) {
        self.quorum_slots.push(slot);
    }

    /// Replace all quorum recovery slots in the header.
    pub fn set_quorum_slots(&mut self, slots: Vec<QuorumRecoverySlot>) {
        self.quorum_slots = slots;
    }

    /// Set the pre-encryption compression algorithm and level.
    pub fn set_compression(&mut self, compression: CompressionAlgorithm, level: i32) {
        self.compression = compression;
        self.compression_level = level;
    }

    /// Set an optional key identifier for keyfile or OS keystore lookups.
    pub fn set_key_identifier(&mut self, key_id: impl Into<String>) {
        self.key_identifier = Some(key_id.into());
    }

    /// Add or update a custom metadata / build tag.
    pub fn set_custom_metadata(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.custom_metadata.insert(key.into(), value.into());
    }

    /// Retrieve a custom metadata value by key.
    #[must_use]
    pub fn get_custom_metadata(&self, key: &str) -> Option<&str> {
        self.custom_metadata.get(key).map(String::as_str)
    }

    /// Convert into Protobuf representation without Header-MAC for canonical signing.
    #[must_use]
    pub fn canonical_proto(&self) -> EpkgHeaderProto {
        let recipients = self
            .recipients
            .iter()
            .map(|r| RecipientSlotProto {
                recipient_id: r.recipient_id.clone(),
                slot_type: SlotTypeProto::from(r.slot_type) as i32,
                ephemeral_pubkey: r.ephemeral_pubkey.clone(),
                kdf_salt: r.kdf_salt.to_vec(),
                wrapped_dek: r.wrapped_dek.clone(),
                extra_params: r.extra_params.clone(),
            })
            .collect();

        let quorum_slots = self
            .quorum_slots
            .iter()
            .map(|q| super::proto::QuorumRecoverySlotProto {
                slot_id: q.slot_id.clone(),
                threshold_m: q.threshold_m,
                total_shares_n: q.total_shares_n,
                ephemeral_salt: q.ephemeral_salt.to_vec(),
                wrapped_dek: q.wrapped_dek.clone(),
                commitment_hash: q.commitment_hash.to_vec(),
            })
            .collect();

        let custom_metadata = self
            .custom_metadata
            .iter()
            .map(|(k, v)| super::proto::MetadataEntryProto {
                key: k.clone(),
                value: v.clone(),
            })
            .collect();

        EpkgHeaderProto {
            file_id: self.file_id.to_vec(),
            container_version: u32::from(self.version),
            cipher_suite: CipherSuiteProto::from(self.cipher_suite) as i32,
            base_iv: self.base_iv.to_vec(),
            chunk_size: self.chunk_size,
            encrypted_dek: self.wrapped_dek.clone(),
            kdf_parameters: Some(KdfParametersProto {
                salt: self.kdf_salt.to_vec(),
                memory_kib: self.kdf_memory_kib,
                iterations: self.kdf_iterations,
                parallelism: self.kdf_parallelism,
            }),
            key_identifier: self.key_identifier.clone(),
            header_mac: Vec::new(),
            compression: CompressionProto::from(self.compression) as i32,
            compression_level: self.compression_level,
            recipients,
            quorum_slots,
            custom_metadata,
        }
    }

    /// Serialize the canonical metadata payload (without Header-MAC).
    #[must_use]
    pub fn canonical_payload(&self) -> Vec<u8> {
        self.canonical_proto().encode_to_vec()
    }

    /// Serialize the entire container header into a binary buffer, computing the Header-MAC.
    ///
    /// # Errors
    /// Returns `CoreError::InvalidChunkSize` if `chunk_size` is outside valid bounds.
    pub fn serialize(&mut self, mac_key: &SecretKey) -> Result<Vec<u8>> {
        if self.chunk_size < MIN_CHUNK_SIZE || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(CoreError::InvalidChunkSize(self.chunk_size));
        }

        let canonical_payload = self.canonical_payload();
        self.header_mac = compute_header_mac(mac_key, &canonical_payload);

        let mut full_proto = self.canonical_proto();
        full_proto.header_mac = self.header_mac.to_vec();

        let encoded_proto = full_proto.encode_to_vec();
        if encoded_proto.len() > MAX_HEADER_SIZE {
            return Err(CoreError::InvalidHeader(format!(
                "Serialized header length {} exceeds maximum allowed size ({MAX_HEADER_SIZE})",
                encoded_proto.len()
            )));
        }
        let header_body_len = u32::try_from(encoded_proto.len())
            .map_err(|_| CoreError::InvalidHeader("Header body length exceeds u32".into()))?;

        let mut out = Vec::with_capacity(10 + encoded_proto.len());
        // 1. Magic (4B)
        out.extend_from_slice(&EPKG_MAGIC);
        // 2. Version (2B)
        out.extend_from_slice(&self.version.to_be_bytes());
        // 3. Header Length (4B)
        out.extend_from_slice(&header_body_len.to_be_bytes());
        // 4. Protobuf Metadata Body
        out.extend_from_slice(&encoded_proto);

        Ok(out)
    }

    /// Write the serialized header to a writer.
    ///
    /// # Errors
    /// Returns `CoreError::Io` on write failure.
    pub fn write_to<W: Write>(&mut self, writer: &mut W, mac_key: &SecretKey) -> Result<usize> {
        let bytes = self.serialize(mac_key)?;
        writer.write_all(&bytes)?;
        Ok(bytes.len())
    }

    /// Deserialize and parse a container header from a reader.
    ///
    /// If `mac_key` is provided, verifies the Header-MAC before parsing metadata.
    ///
    /// # Errors
    /// Returns `CoreError::InvalidMagic`, `CoreError::UnsupportedVersion`, `CoreError::HeaderMacMismatch`, or `CoreError::InvalidHeader`.
    #[allow(clippy::too_many_lines)]
    pub fn read_from<R: Read>(reader: &mut R, mac_key: Option<&SecretKey>) -> Result<Self> {
        // 1. Read Magic (4B)
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if magic != EPKG_MAGIC {
            return Err(CoreError::InvalidMagic);
        }

        // 2. Read Version (2B)
        let mut version_bytes = [0u8; 2];
        reader.read_exact(&mut version_bytes)?;
        let version = u16::from_be_bytes(version_bytes);
        if version != EPKG_VERSION {
            return Err(CoreError::UnsupportedVersion(version));
        }

        // 3. Read Header Length (4B)
        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes)?;
        let header_len = u32::from_be_bytes(len_bytes) as usize;
        if !(MIN_HEADER_SIZE..=MAX_HEADER_SIZE).contains(&header_len) {
            return Err(CoreError::InvalidHeader(format!(
                "Header length {header_len} is invalid or exceeds maximum size"
            )));
        }

        // 4. Read Protobuf Header Body
        let mut body = vec![0u8; header_len];
        reader.read_exact(&mut body)?;

        let proto = EpkgHeaderProto::decode_from_slice(&body)?;

        // Validate container version and chunk_size bounds (fail-closed before allocating/decrypting)
        if proto.container_version != u32::from(version) {
            return Err(CoreError::InvalidHeader(format!(
                "Header container_version ({}) does not match binary prefix version ({version})",
                proto.container_version
            )));
        }
        if proto.chunk_size < MIN_CHUNK_SIZE || proto.chunk_size > MAX_CHUNK_SIZE {
            return Err(CoreError::InvalidChunkSize(proto.chunk_size));
        }

        // Validate required field lengths
        if proto.file_id.len() != 16 {
            return Err(CoreError::InvalidHeader(
                "Invalid file_id length in protobuf".into(),
            ));
        }
        if proto.base_iv.len() != 12 {
            return Err(CoreError::InvalidHeader(
                "Invalid base_iv length in protobuf".into(),
            ));
        }
        if proto.header_mac.len() != 32 {
            return Err(CoreError::InvalidHeader(
                "Invalid header_mac length in protobuf".into(),
            ));
        }

        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(&proto.file_id);

        let mut base_iv = [0u8; 12];
        base_iv.copy_from_slice(&proto.base_iv);

        let cipher_proto = CipherSuiteProto::try_from(proto.cipher_suite).map_err(|_| {
            CoreError::InvalidHeader(format!("Unknown cipher suite code: {}", proto.cipher_suite))
        })?;
        let cipher_suite = CipherSuite::try_from(cipher_proto)?;

        let mut header_mac = [0u8; 32];
        header_mac.copy_from_slice(&proto.header_mac);

        let kdf_params = proto
            .kdf_parameters
            .ok_or_else(|| CoreError::InvalidHeader("Missing KDF parameters in header".into()))?;

        if kdf_params.salt.len() != 16 {
            return Err(CoreError::InvalidHeader("Invalid KDF salt length".into()));
        }
        let mut kdf_salt = [0u8; 16];
        kdf_salt.copy_from_slice(&kdf_params.salt);

        let compression = CompressionProto::try_from(proto.compression)
            .map_err(|_| {
                CoreError::InvalidHeader(format!(
                    "Unknown compression algorithm code: {}",
                    proto.compression
                ))
            })?
            .into();
        let compression_level = proto.compression_level;

        let mut recipients = Vec::new();
        for r_proto in proto.recipients {
            let slot_type_proto = SlotTypeProto::try_from(r_proto.slot_type).map_err(|_| {
                CoreError::InvalidHeader(format!(
                    "Unknown recipient slot type code: {}",
                    r_proto.slot_type
                ))
            })?;
            let slot_type = SlotType::from(slot_type_proto);
            let mut slot_kdf_salt = [0u8; 16];
            if r_proto.kdf_salt.len() == 16 {
                slot_kdf_salt.copy_from_slice(&r_proto.kdf_salt);
            } else if !(r_proto.kdf_salt.is_empty() && slot_type != SlotType::Passphrase) {
                return Err(CoreError::InvalidHeader(format!(
                    "Invalid recipient slot kdf_salt length: {}",
                    r_proto.kdf_salt.len()
                )));
            }
            recipients.push(RecipientSlot {
                recipient_id: r_proto.recipient_id,
                slot_type,
                ephemeral_pubkey: r_proto.ephemeral_pubkey,
                kdf_salt: slot_kdf_salt,
                wrapped_dek: r_proto.wrapped_dek,
                extra_params: r_proto.extra_params,
            });
        }

        let mut quorum_slots = Vec::new();
        for q_proto in proto.quorum_slots {
            if q_proto.ephemeral_salt.len() != 32 {
                return Err(CoreError::InvalidHeader(format!(
                    "Invalid quorum slot ephemeral_salt length: {}",
                    q_proto.ephemeral_salt.len()
                )));
            }
            if q_proto.commitment_hash.len() != 32 {
                return Err(CoreError::InvalidHeader(format!(
                    "Invalid quorum slot commitment_hash length: {}",
                    q_proto.commitment_hash.len()
                )));
            }
            let mut ephemeral_salt = [0u8; 32];
            ephemeral_salt.copy_from_slice(&q_proto.ephemeral_salt);
            let mut commitment_hash = [0u8; 32];
            commitment_hash.copy_from_slice(&q_proto.commitment_hash);
            quorum_slots.push(QuorumRecoverySlot {
                slot_id: q_proto.slot_id,
                threshold_m: q_proto.threshold_m,
                total_shares_n: q_proto.total_shares_n,
                ephemeral_salt,
                wrapped_dek: q_proto.wrapped_dek,
                commitment_hash,
            });
        }

        let mut custom_metadata = std::collections::BTreeMap::new();
        for entry in proto.custom_metadata {
            if custom_metadata.insert(entry.key, entry.value).is_some() {
                return Err(CoreError::InvalidHeader(
                    "Duplicate key in container custom_metadata".into(),
                ));
            }
        }

        let header = Self {
            version,
            file_id,
            base_iv,
            cipher_suite,
            chunk_size: proto.chunk_size,
            wrapped_dek: proto.encrypted_dek,
            kdf_salt,
            kdf_memory_kib: kdf_params.memory_kib,
            kdf_iterations: kdf_params.iterations,
            kdf_parallelism: kdf_params.parallelism,
            key_identifier: proto.key_identifier,
            compression,
            compression_level,
            header_mac,
            recipients,
            quorum_slots,
            custom_metadata,
        };

        // 5. Enforce strict Protobuf wire canonicality so unknown tags, duplicate
        // fields, non-canonical varints, or out-of-order metadata entries can never
        // be smuggled past the Header-MAC.
        let mut canonical_full = header.canonical_proto();
        canonical_full.header_mac = header.header_mac.to_vec();
        if canonical_full.encode_to_vec() != body {
            return Err(CoreError::InvalidHeader(
                "Non-canonical protobuf encoding or unexpected trailing/unknown fields in header"
                    .into(),
            ));
        }

        // 6. Verify Header-MAC against the canonical wire fields
        if let Some(key) = mac_key {
            let canonical_payload = header.canonical_payload();
            verify_header_mac(key, &canonical_payload, &header.header_mac)?;
        }

        Ok(header)
    }
}

/// Maximum safe byte length for an extracted SFX filename (leaves ample room for OS temp dir prefix under Windows `MAX_PATH`).
const MAX_SAFE_SFX_FILENAME_LEN: usize = 180;

/// Check whether a candidate filename is safe for local extraction across Windows and Unix.
fn is_safe_sfx_filename(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_SAFE_SFX_FILENAME_LEN
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.ends_with('.')
        || name.ends_with(' ')
    {
        return false;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' || c == ' ')
    {
        return false;
    }
    // Reject Windows reserved device names (with or without extension or trailing spaces before extension, e.g. "CON .exe")
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    !matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Sanitize an untrusted SFX target filename (from trailer or metadata), falling back to `"payload.exe"`.
#[must_use]
pub fn sanitize_sfx_filename(raw: &str) -> String {
    let trimmed = raw.trim_matches('\0').trim();
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed == ".." || trimmed == "." {
        return "payload.exe".to_string();
    }
    let base = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if is_safe_sfx_filename(base) {
        base.to_string()
    } else {
        "payload.exe".to_string()
    }
}

/// Floor a byte index down to the nearest valid UTF-8 char boundary (MSRV 1.83 compatible).
fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    let mut len = max_bytes.min(s.len());
    while len > 0 && !s.is_char_boundary(len) {
        len -= 1;
    }
    len
}

/// Obfuscate/encrypt the 40-byte SFX trailer filename field using a key derived from the container salt.
/// Preserves the file extension and valid UTF-8 char boundaries when truncating filenames longer than 40 bytes.
#[must_use]
pub fn mask_sfx_filename(filename: &str, salt: &[u8; 16]) -> [u8; 40] {
    use sha2::{Digest, Sha256};
    let mut out = [0u8; 40];
    let bytes = filename.as_bytes();
    if bytes.len() <= 40 {
        out[..bytes.len()].copy_from_slice(bytes);
    } else if let Some(dot_idx) = filename.rfind('.') {
        let ext = &filename.as_bytes()[dot_idx..];
        if ext.len() >= 2 && ext.len() <= 12 && dot_idx > 0 {
            let stem_budget = 40 - ext.len();
            let stem_str = &filename[..dot_idx];
            let copy_stem = floor_utf8_boundary(stem_str, stem_budget);
            out[..copy_stem].copy_from_slice(&stem_str.as_bytes()[..copy_stem]);
            out[copy_stem..copy_stem + ext.len()].copy_from_slice(ext);
        } else {
            let copy_len = floor_utf8_boundary(filename, 40);
            out[..copy_len].copy_from_slice(&bytes[..copy_len]);
        }
    } else {
        let copy_len = floor_utf8_boundary(filename, 40);
        out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    }

    let mut key = [0u8; 40];
    let mut h = Sha256::new();
    h.update(b"EPKG_SFX_FILENAME_MASK_KEY_V1");
    h.update(salt);
    let digest = h.finalize();
    key[..32].copy_from_slice(&digest);
    for i in 32..40 {
        key[i] = digest[i - 32] ^ salt[i - 32];
    }

    for i in 0..40 {
        out[i] ^= key[i];
    }
    out
}

/// De-obfuscate/decrypt the 40-byte SFX trailer filename field using the container salt.
/// Gracefully falls back to plain ASCII for backward compatibility with legacy unmasked trailers,
/// and rejects traversal names (`..`, `.`) and Windows reserved device names (`CON`, `NUL`, etc.).
#[must_use]
pub fn unmask_sfx_filename(masked: &[u8; 40], salt: &[u8; 16]) -> String {
    use sha2::{Digest, Sha256};
    let mut key = [0u8; 40];
    let mut h = Sha256::new();
    h.update(b"EPKG_SFX_FILENAME_MASK_KEY_V1");
    h.update(salt);
    let digest = h.finalize();
    key[..32].copy_from_slice(&digest);
    for i in 32..40 {
        key[i] = digest[i - 32] ^ salt[i - 32];
    }

    let mut unmasked = [0u8; 40];
    for i in 0..40 {
        unmasked[i] = masked[i] ^ key[i];
    }

    let s = String::from_utf8_lossy(&unmasked)
        .trim_matches('\0')
        .trim()
        .to_string();

    if is_safe_sfx_filename(&s) {
        s
    } else {
        // Fallback: check if the trailer was encoded in raw ASCII plaintext
        let raw_s = String::from_utf8_lossy(masked)
            .trim_matches('\0')
            .trim()
            .to_string();
        if is_safe_sfx_filename(&raw_s) {
            raw_s
        } else {
            "payload.exe".to_string()
        }
    }
}

fn validate_sfx_trailer_bounds(trailer: &[u8; 64], trailer_pos: u64, file_len: u64) -> bool {
    let Ok(offset_bytes) = <[u8; 8]>::try_from(&trailer[0..8]) else {
        return false;
    };
    let Ok(len_bytes) = <[u8; 8]>::try_from(&trailer[8..16]) else {
        return false;
    };
    let payload_offset = u64::from_le_bytes(offset_bytes);
    let payload_len = u64::from_le_bytes(len_bytes);
    payload_len > 0
        && payload_offset < file_len
        && payload_offset.checked_add(payload_len) == Some(trailer_pos)
}

/// Robustly locate the 64-byte SFX trailer anywhere near the end of a binary stream.
///
/// This scanning algorithm handles both exact-end trailers and scenarios where
/// external tools or digital signatures have appended data after the overlay,
/// while strictly validating `payload_offset + payload_len == trailer_pos` on all paths.
pub fn find_sfx_trailer<R: Read + Seek>(reader: &mut R, file_len: u64) -> Option<(u64, [u8; 64])> {
    if file_len < SFX_TRAILER_LEN {
        return None;
    }
    // 1. Fast path: check exact end of file
    let trailer_seek = i64::try_from(SFX_TRAILER_LEN).ok().map(|n| -n);
    if let Some(neg_len) = trailer_seek {
        if reader.seek(SeekFrom::End(neg_len)).is_ok() {
            let mut trailer = [0u8; 64];
            if reader.read_exact(&mut trailer).is_ok() && &trailer[56..64] == SFX_MAGIC {
                let offset = file_len - SFX_TRAILER_LEN;
                if validate_sfx_trailer_bounds(&trailer, offset, file_len) {
                    return Some((offset, trailer));
                }
            }
        }
    }
    // 2. Scan backwards (up to 1MB from the end) to locate SFX_MAGIC
    let scan_window = file_len.min(1024 * 1024);
    let start_offset = file_len - scan_window;
    if reader.seek(SeekFrom::Start(start_offset)).is_ok() {
        let mut buffer = vec![0u8; usize::try_from(scan_window).unwrap_or(0)];
        if reader.read_exact(&mut buffer).is_ok() {
            let mut i = buffer.len().saturating_sub(8);
            while i >= 56 {
                if &buffer[i..i + 8] == SFX_MAGIC {
                    let trailer_start = i - 56;
                    let mut trailer = [0u8; 64];
                    trailer.copy_from_slice(&buffer[trailer_start..trailer_start + 64]);
                    let actual_trailer_pos = start_offset + trailer_start as u64;
                    if validate_sfx_trailer_bounds(&trailer, actual_trailer_pos, file_len) {
                        return Some((actual_trailer_pos, trailer));
                    }
                }
                if i == 0 {
                    break;
                }
                i -= 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protobuf_header_roundtrip_serialization() {
        let dek = SecretKey::generate();
        let mac_key = crate::crypto::derive_header_mac_key(&dek);

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            DEFAULT_CHUNK_SIZE,
            dek.as_bytes().to_vec(),
            [0x77; 16],
            64 * 1024,
            3,
            4,
        );
        header.set_key_identifier("local-key-001");
        header.set_compression(CompressionAlgorithm::Zstd, 7);

        let quorum_slot = QuorumRecoverySlot {
            slot_id: vec![0x11; 16],
            threshold_m: 3,
            total_shares_n: 5,
            ephemeral_salt: [0x22; 32],
            wrapped_dek: vec![0x33; 48],
            commitment_hash: [0x44; 32],
        };
        header.add_quorum_slot(quorum_slot.clone());

        let bytes = header.serialize(&mac_key).unwrap();
        let mut cursor = std::io::Cursor::new(bytes);
        let parsed = ContainerHeader::read_from(&mut cursor, Some(&mac_key)).unwrap();

        assert_eq!(header.file_id, parsed.file_id);
        assert_eq!(header.base_iv, parsed.base_iv);
        assert_eq!(header.cipher_suite, parsed.cipher_suite);
        assert_eq!(header.chunk_size, parsed.chunk_size);
        assert_eq!(header.wrapped_dek, parsed.wrapped_dek);
        assert_eq!(header.kdf_salt, parsed.kdf_salt);
        assert_eq!(header.key_identifier, Some("local-key-001".into()));
        assert_eq!(header.compression, CompressionAlgorithm::Zstd);
        assert_eq!(header.compression_level, 7);
        assert_eq!(header.header_mac, parsed.header_mac);
        assert_eq!(parsed.quorum_slots.len(), 1);
        assert_eq!(parsed.quorum_slots[0], quorum_slot);
    }

    #[test]
    fn test_custom_metadata_roundtrip_and_mac_integrity() {
        let mac_key = SecretKey::new([0x42; 32]);
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            64 * 1024,
            vec![0xAA; 48],
            [0xBB; 16],
            64 * 1024,
            3,
            4,
        );
        header.set_custom_metadata("version", "1.5.0");
        header.set_custom_metadata("author", "Security Team");
        header.set_custom_metadata("build", "commit-abc1234");

        let bytes = header.serialize(&mac_key).unwrap();
        let mut cursor = std::io::Cursor::new(bytes);
        let parsed = ContainerHeader::read_from(&mut cursor, Some(&mac_key)).unwrap();

        assert_eq!(parsed.get_custom_metadata("version"), Some("1.5.0"));
        assert_eq!(parsed.get_custom_metadata("author"), Some("Security Team"));
        assert_eq!(parsed.get_custom_metadata("build"), Some("commit-abc1234"));
        assert_eq!(parsed.get_custom_metadata("nonexistent"), None);
    }

    #[test]
    fn test_find_sfx_trailer_exact_and_shifted() {
        let stub_len = 100u64;
        let payload_len = 500u64;
        let total_len = usize::try_from(stub_len + payload_len).unwrap();
        let binary = vec![0u8; total_len];

        let mut trailer = [0u8; 64];
        trailer[0..8].copy_from_slice(&stub_len.to_le_bytes());
        trailer[8..16].copy_from_slice(&payload_len.to_le_bytes());
        trailer[56..64].copy_from_slice(SFX_MAGIC);

        // Case 1: Exact end
        let mut case1 = binary.clone();
        case1.extend_from_slice(&trailer);
        let len1 = case1.len() as u64;
        let found1 = find_sfx_trailer(&mut std::io::Cursor::new(case1), len1);
        assert!(found1.is_some());
        let (pos1, t1) = found1.unwrap();
        assert_eq!(pos1, stub_len + payload_len);
        assert_eq!(&t1, &trailer);

        // Case 2: Appended certificate/data (50 bytes after trailer)
        let mut case2 = binary.clone();
        case2.extend_from_slice(&trailer);
        case2.extend_from_slice(&[0xAA; 50]);
        let len2 = case2.len() as u64;
        let found2 = find_sfx_trailer(&mut std::io::Cursor::new(case2), len2);
        assert!(found2.is_some());
        let (pos2, t2) = found2.unwrap();
        assert_eq!(pos2, stub_len + payload_len);
        assert_eq!(&t2, &trailer);

        // Case 3: Crafted fast-path trailer with u64::MAX bounds must be rejected
        let mut bad_trailer = [0u8; 64];
        bad_trailer[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        bad_trailer[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        bad_trailer[56..64].copy_from_slice(SFX_MAGIC);
        let mut case3 = binary;
        case3.extend_from_slice(&bad_trailer);
        let len3 = case3.len() as u64;
        assert!(find_sfx_trailer(&mut std::io::Cursor::new(case3), len3).is_none());
    }

    #[test]
    fn test_sfx_filename_extension_preservation_and_sanitization() {
        let salt = [0x42u8; 16];
        let long_name = "my_enterprise_application_installer_x64_v2_final.exe";
        let masked = mask_sfx_filename(long_name, &salt);
        let unmasked = unmask_sfx_filename(&masked, &salt);
        assert!(
            std::path::Path::new(&unmasked)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe")),
            "extension lost: {unmasked}"
        );
        assert!(unmasked.len() <= 40);

        for bad in [
            "..",
            ".",
            "CON",
            "CON .exe",
            "nul.exe",
            "NUL  .txt",
            "COM1.txt",
            "../evil.exe",
        ] {
            let m = mask_sfx_filename(bad, &salt);
            assert_eq!(unmask_sfx_filename(&m, &salt), "payload.exe");
            assert_eq!(sanitize_sfx_filename(bad), "payload.exe");
        }

        // Benign double-dot inside name is allowed; over-long (>180B) metadata name is rejected
        assert_eq!(sanitize_sfx_filename("app..v2.exe"), "app..v2.exe");
        let huge_name = format!("{}.exe", "a".repeat(220));
        assert_eq!(sanitize_sfx_filename(&huge_name), "payload.exe");
    }

    #[test]
    fn test_header_rejects_smuggled_unknown_protobuf_field_and_duplicate_metadata() {
        let mac_key = SecretKey::new([0x33; 32]);
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            64 * 1024,
            vec![0xAA; 48],
            [0xBB; 16],
            64 * 1024,
            3,
            4,
        );
        header.set_custom_metadata("env", "prod");

        let valid_bytes = header.serialize(&mac_key).unwrap();

        // 1. Append an unknown protobuf field (field 99, wire type 2 = length-delimited)
        let mut smuggled_body = valid_bytes[10..].to_vec();
        // Tag (99 << 3) | 2 = 794 => varint [0x9A, 0x06], length 4, payload "EVIL"
        smuggled_body.extend_from_slice(&[0x9A, 0x06, 0x04, b'E', b'V', b'I', b'L']);
        let mut smuggled_wire = Vec::new();
        smuggled_wire.extend_from_slice(&valid_bytes[..6]);
        smuggled_wire
            .extend_from_slice(&(u32::try_from(smuggled_body.len()).unwrap()).to_be_bytes());
        smuggled_wire.extend_from_slice(&smuggled_body);

        // Must fail BOTH with and without MAC verification
        assert!(
            ContainerHeader::read_from(&mut std::io::Cursor::new(&smuggled_wire), None).is_err()
        );
        assert!(ContainerHeader::read_from(
            &mut std::io::Cursor::new(&smuggled_wire),
            Some(&mac_key)
        )
        .is_err());

        // 2. Inject a duplicate custom_metadata key ("env" = "staging")
        let mut dup_proto = EpkgHeaderProto::decode_from_slice(&valid_bytes[10..]).unwrap();
        dup_proto
            .custom_metadata
            .push(super::super::proto::MetadataEntryProto {
                key: "env".into(),
                value: "staging".into(),
            });
        let dup_body = dup_proto.encode_to_vec();
        let mut dup_wire = Vec::new();
        dup_wire.extend_from_slice(&valid_bytes[..6]);
        dup_wire.extend_from_slice(&(u32::try_from(dup_body.len()).unwrap()).to_be_bytes());
        dup_wire.extend_from_slice(&dup_body);

        assert!(ContainerHeader::read_from(&mut std::io::Cursor::new(&dup_wire), None).is_err());
    }
}
