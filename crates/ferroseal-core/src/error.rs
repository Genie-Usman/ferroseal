//! Comprehensive error hierarchy for `ferroseal-core`.

use thiserror::Error;

/// Error types emitted across cryptographic, container parsing, and streaming operations.
#[derive(Error, Debug)]
pub enum CoreError {
    /// Standard I/O operation error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// AEAD tag mismatch or ciphertext corruption detected.
    #[error(
        "Authentication/Decryption failure: cryptographic tag mismatch or tampered ciphertext"
    )]
    AuthFailure,

    /// AEAD tag mismatch at a specific chunk index.
    #[error("Chunk authentication failure at chunk index {chunk_index}: cryptographic tag mismatch or tampered ciphertext")]
    ChunkAuthFailure {
        /// The 0-based chunk index that failed authentication.
        chunk_index: u64,
    },

    /// Chunk splicing or index mismatch detected in authenticated data.
    #[error("Chunk ordering mismatch: expected chunk index {expected}, got {actual}")]
    ChunkIndexMismatch {
        /// Expected chunk sequence index.
        expected: u64,
        /// Actual chunk sequence index found.
        actual: u64,
    },

    /// File ID mismatch in chunk AAD (chunk splicing from another file).
    #[error("File ID mismatch: chunk belongs to a different container")]
    FileIdMismatch,

    /// Stream ended prematurely before encountering the authenticated FINAL chunk.
    #[error("Stream truncated: missing or corrupted FINAL chunk flag")]
    TruncatedStream,

    /// Header-MAC tag mismatch indicating metadata tampering.
    #[error("Header MAC verification failure: container metadata has been tampered with")]
    HeaderMacMismatch,

    /// Magic bytes mismatch.
    #[error("Invalid magic bytes: expected EPKG (0x45504B47)")]
    InvalidMagic,

    /// Unsupported container specification version.
    #[error("Unsupported container version: {0} (engine supports version 3)")]
    UnsupportedVersion(u16),

    /// Invalid chunk size configuration.
    #[error("Invalid chunk size: {0} bytes (must be between 4 KB and 16 MB)")]
    InvalidChunkSize(u32),

    /// Header deserialization or length error.
    #[error("Invalid container header: {0}")]
    InvalidHeader(String),

    /// Memory allocation or buffer limit violation.
    #[error("Buffer limit exceeded: allocated {allocated} bytes, max allowed is {max}")]
    BufferLimitExceeded {
        /// Bytes attempted to allocate.
        allocated: usize,
        /// Maximum allowed limit.
        max: usize,
    },

    /// Low-level cryptographic primitive error.
    #[error("Cryptographic error: {0}")]
    CryptoError(String),
}

/// Convenience alias for `std::result::Result<T, CoreError>`.
pub type Result<T> = std::result::Result<T, CoreError>;
