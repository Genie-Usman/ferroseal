//! Pre-encryption streaming chunk compression layer.
//!
//! Provides chunk-level `zstd` compression applied prior to AEAD sealing,
//! with automatic expansion bypass and decompression bomb guards.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};

/// Supported pre-encryption chunk compression algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum CompressionAlgorithm {
    /// No compression (raw plaintext streaming).
    #[default]
    None = 0,
    /// Fast and high-ratio `zstd` streaming compression.
    Zstd = 1,
}

impl CompressionAlgorithm {
    /// Convert raw integer code to `CompressionAlgorithm`.
    #[must_use]
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            _ => None,
        }
    }

    /// Return the numerical identifier.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Chunk compression flag byte prepended to compressed frames.
pub const COMPRESSION_FLAG_RAW: u8 = 0x00;
/// Chunk is compressed with Zstandard.
pub const COMPRESSION_FLAG_ZSTD: u8 = 0x01;

/// Chunk compressor.
pub struct ChunkCompressor;

impl ChunkCompressor {
    /// Compress a plaintext chunk using `zstd`.
    ///
    /// # Expansion Bypass
    /// If the compressed size exceeds or equals the original chunk length,
    /// compression is automatically bypassed to avoid negative ratio expansion.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on internal compression failure.
    pub fn compress(data: &[u8], level: i32) -> Result<(bool, Vec<u8>)> {
        if data.is_empty() {
            return Ok((false, Vec::new()));
        }

        #[cfg(feature = "zstd-compress")]
        {
            let compressed = zstd::bulk::compress(data, level)
                .map_err(|e| CoreError::CryptoError(format!("zstd compression failed: {e}")))?;

            // If compressed data is not smaller than original, keep raw plaintext
            if compressed.len() >= data.len() {
                Ok((false, data.to_vec()))
            } else {
                Ok((true, compressed))
            }
        }

        #[cfg(not(feature = "zstd-compress"))]
        {
            let _ = level;
            // Pure-Rust / wasm32 fallback: store uncompressed chunk frames
            Ok((false, data.to_vec()))
        }
    }
}

/// Chunk decompressor with strict memory safety guards.
pub struct ChunkDecompressor;

impl ChunkDecompressor {
    /// Decompress a chunk payload.
    ///
    /// # Decompression Bomb Guard
    /// Rejects any chunk claiming an `uncompressed_len` greater than `max_len` (container `chunk_size`).
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if claimed uncompressed size exceeds `max_len` or if decompression fails.
    pub fn decompress(
        data: &[u8],
        is_compressed: bool,
        uncompressed_len: usize,
        max_len: usize,
    ) -> Result<Vec<u8>> {
        if !is_compressed {
            return Ok(data.to_vec());
        }

        if uncompressed_len > max_len {
            return Err(CoreError::AuthFailure);
        }

        #[cfg(feature = "zstd-compress")]
        {
            zstd::bulk::decompress(data, uncompressed_len).map_err(|_| CoreError::AuthFailure)
        }

        #[cfg(not(feature = "zstd-compress"))]
        {
            let _ = data;
            Err(CoreError::CryptoError(
                "Zstd decompression is not enabled in this build (missing 'zstd-compress' feature)"
                    .into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compress_decompress_roundtrip() {
        let original = b"The quick brown fox jumps over the lazy dog. The quick brown fox jumps over the lazy dog.".repeat(10);
        let (is_compressed, compressed) = ChunkCompressor::compress(&original, 3).unwrap();
        assert!(is_compressed);
        assert!(compressed.len() < original.len());

        let decompressed =
            ChunkDecompressor::decompress(&compressed, true, original.len(), 64 * 1024).unwrap();
        assert_eq!(decompressed, original);
    }

    #[test]
    fn test_expansion_bypass_incompressible_data() {
        use rand::RngCore;
        let mut random_data = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut random_data);
        let (is_compressed, out) = ChunkCompressor::compress(&random_data, 3).unwrap();
        assert!(!is_compressed);
        assert_eq!(out, random_data);
    }

    #[test]
    fn test_decompression_bomb_guard() {
        let data = b"test payload";
        let err = ChunkDecompressor::decompress(data, true, 100 * 1024, 64 * 1024);
        assert!(err.is_err());
    }
}
