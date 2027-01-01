//! Data Transfer Objects (DTOs) and IPC contracts for ferroseal-desktop.

use serde::{Deserialize, Serialize};

/// IPC Request for file encryption.
#[derive(Debug, Clone, Deserialize)]
pub struct EncryptRequest {
    pub input_path: String,
    pub output_path: Option<String>,
    pub passphrase: Option<String>,
    pub key_file_path: Option<String>,
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default = "default_cipher")]
    pub cipher: String,
    #[serde(default = "default_compress")]
    pub compress: String,
    #[serde(default = "default_compress_level")]
    pub compress_level: i32,
    #[serde(default = "default_chunk_size")]
    pub chunk_size: u32,
    #[serde(default = "default_kdf_mem")]
    pub kdf_memory_kib: u32,
    #[serde(default = "default_kdf_iter")]
    pub kdf_iterations: u32,
    #[serde(default = "default_kdf_parallel")]
    pub kdf_parallelism: u32,
    pub threads: Option<usize>,
    #[serde(default)]
    pub is_sfx: bool,
    #[serde(default)]
    pub sfx_inno: bool,
    #[serde(default)]
    pub app_icon_path: Option<String>,
}

fn default_cipher() -> String {
    "auto".into()
}

fn default_compress() -> String {
    "zstd".into()
}

const fn default_compress_level() -> i32 {
    3
}

const fn default_chunk_size() -> u32 {
    65536
}

const fn default_kdf_mem() -> u32 {
    65536
}

const fn default_kdf_iter() -> u32 {
    3
}

const fn default_kdf_parallel() -> u32 {
    4
}

/// IPC Request for file decryption.
#[derive(Debug, Clone, Deserialize)]
pub struct DecryptRequest {
    pub input_path: String,
    pub output_path: Option<String>,
    pub passphrase: Option<String>,
    pub key_file_path: Option<String>,
    pub secret_key: Option<String>,
    #[serde(default)]
    pub shares: Vec<String>,
}

/// IPC Request for zero-disk-write cryptographic container verification.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyRequest {
    pub input_path: String,
    pub passphrase: Option<String>,
    pub secret_key: Option<String>,
    #[serde(default)]
    pub shares: Vec<String>,
}

/// IPC Response summarizing cryptographic container verification.
#[derive(Debug, Clone, Serialize)]
pub struct VerifySummary {
    pub file_path: String,
    pub valid: bool,
    pub container_version: u16,
    pub total_chunks: u64,
    pub ciphertext_bytes: u64,
    pub cipher_suite: String,
    pub compression: String,
    pub file_id: String,
}

/// IPC Request for header-only key rotation.
#[derive(Debug, Clone, Deserialize)]
pub struct RotateRequest {
    pub input_path: String,
    pub output_path: Option<String>,
    pub old_passphrase: String,
    pub new_passphrase: String,
}

/// IPC Response summarizing successful key rotation.
#[derive(Debug, Clone, Serialize)]
pub struct RotateSummary {
    pub input_path: String,
    pub output_path: String,
    pub chunk_bytes_copied: u64,
    pub new_key_identifier: Option<String>,
}

/// IPC Request for Shamir M-of-N quorum secret splitting.
#[derive(Debug, Clone, Deserialize)]
pub struct QuorumSplitRequest {
    pub threshold_m: u8,
    pub total_shares_n: u8,
    pub secret_hex: Option<String>,
}

/// IPC Response for Shamir M-of-N quorum secret splitting.
#[derive(Debug, Clone, Serialize)]
pub struct QuorumSplitResponse {
    pub threshold_m: u8,
    pub total_shares_n: u8,
    pub secret_hex: String,
    pub shares: Vec<String>,
}

/// IPC Request for Shamir M-of-N quorum secret reconstruction.
#[derive(Debug, Clone, Deserialize)]
pub struct QuorumReconstructRequest {
    pub shares: Vec<String>,
}

/// IPC Response for Shamir M-of-N quorum secret reconstruction.
#[derive(Debug, Clone, Serialize)]
pub struct QuorumReconstructResponse {
    pub secret_hex: String,
    pub shares_used: usize,
}

/// IPC Response summarizing successful encryption.
#[derive(Debug, Clone, Serialize)]
pub struct EncryptSummary {
    pub input_path: String,
    pub output_path: String,
    pub bytes_encrypted: u64,
    pub cipher_suite: String,
    pub compression: String,
    pub file_id: String,
    pub recipient_count: usize,
}

/// IPC Response summarizing successful decryption.
#[derive(Debug, Clone, Serialize)]
pub struct DecryptSummary {
    pub input_path: String,
    pub output_path: String,
    pub bytes_decrypted: u64,
    pub cipher_suite: String,
    pub compression: String,
}

/// Detailed non-decrypting container inspection summary.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerInspection {
    pub file_path: String,
    pub file_size: u64,
    pub file_id: String,
    pub version: u16,
    pub cipher_suite: String,
    pub compression_algorithm: String,
    pub compression_level: i32,
    pub chunk_size: u32,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub recipient_slots: Vec<RecipientSlotSummary>,
    pub quorum_slot: Option<QuorumSlotSummary>,
    pub created_at: Option<String>,
    pub key_identifier: Option<String>,
    pub custom_metadata: std::collections::BTreeMap<String, String>,
}

/// Individual recipient slot summary.
#[derive(Debug, Clone, Serialize)]
pub struct RecipientSlotSummary {
    pub slot_id: String,
    pub slot_type: String,
    pub recipient_id: String,
}

/// Quorum recovery slot summary.
#[derive(Debug, Clone, Serialize)]
pub struct QuorumSlotSummary {
    pub slot_id: String,
    pub threshold_m: u32,
    pub total_shares_n: u32,
}

/// Real-time progress update event emitted over Tauri window IPC.
#[derive(Debug, Clone, Serialize)]
pub struct ProgressEventPayload {
    pub job_id: String,
    pub bytes_processed: u64,
    pub total_bytes: u64,
    pub speed_mbps: f64,
    pub percent: f64,
    pub eta_seconds: u64,
    pub status: String,
    pub error: Option<String>,
}

/// Generated X25519 keypair formatted for multi-recipient slots.
#[derive(Debug, Clone, Serialize)]
pub struct KeyPairResponse {
    pub public_key: String,
    pub secret_key: String,
}

/// Hardware cryptographic acceleration and CPU feature detection.
#[derive(Debug, Clone, Serialize)]
pub struct HardwareInfoResponse {
    pub aes_ni: bool,
    pub avx2: bool,
    pub neon: bool,
    pub recommended_cipher: String,
    pub cpu_cores: usize,
}

/// Metadata information about a selected filesystem path.
#[derive(Debug, Clone, Serialize)]
pub struct FileInfoResponse {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub exists: bool,
}
