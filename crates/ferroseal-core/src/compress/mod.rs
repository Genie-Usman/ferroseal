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
            let out = zstd::bulk::decompress(data, uncompressed_len)
                .map_err(|_| CoreError::AuthFailure)?;
            if out.len() != uncompressed_len {
                return Err(CoreError::AuthFailure);
            }
            Ok(out)
        }

        #[cfg(all(not(feature = "zstd-compress"), feature = "zstd-pure-decompress"))]
        {
            Self::decompress_zstd_pure(data, uncompressed_len)
        }

        #[cfg(all(not(feature = "zstd-compress"), not(feature = "zstd-pure-decompress")))]
        {
            let _ = data;
            Err(CoreError::CryptoError(
                "Zstd decompression is not enabled in this build (missing 'zstd-compress' or 'zstd-pure-decompress' feature)"
                    .into(),
            ))
        }
    }

    #[cfg(feature = "zstd-pure-decompress")]
    #[cfg_attr(feature = "zstd-compress", allow(dead_code))]
    fn decompress_zstd_pure(data: &[u8], uncompressed_len: usize) -> Result<Vec<u8>> {
        use std::io::Read;
        let decoder =
            ruzstd::decoding::StreamingDecoder::new(data).map_err(|_| CoreError::AuthFailure)?;
        let limit = u64::try_from(uncompressed_len)
            .map_err(|_| CoreError::AuthFailure)?
            .saturating_add(1);
        let mut out = Vec::with_capacity(uncompressed_len);
        decoder
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|_| CoreError::AuthFailure)?;
        if out.len() != uncompressed_len {
            return Err(CoreError::AuthFailure);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "zstd-compress")]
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

    #[cfg(any(feature = "zstd-compress", feature = "zstd-pure-decompress"))]
    #[test]
    fn test_zstd_decompress_known_rfc8878_frame_and_length_guard() {
        // Minimal RFC 8878 Zstd RLE frame: 32 bytes of 'A' (0x41)
        // Magic: 28 B5 2F FD | FHD: 0x20 (Single_Segment) | FCS: 32 | BlockHdr: RLE+Last len=32 | Byte: 'A'
        let zstd_frame: &[u8] = &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x20, 0x03, 0x01, 0x00, 0x41];
        let decompressed = ChunkDecompressor::decompress(zstd_frame, true, 32, 64 * 1024).unwrap();
        assert_eq!(decompressed, vec![b'A'; 32]);

        // Mismatched claimed uncompressed_len (both under- and over-claimed) must fail closed
        assert!(ChunkDecompressor::decompress(zstd_frame, true, 31, 64 * 1024).is_err());
        assert!(ChunkDecompressor::decompress(zstd_frame, true, 33, 64 * 1024).is_err());
        // Bomb guard (uncompressed_len > max_len) must reject before decoding
        assert!(ChunkDecompressor::decompress(zstd_frame, true, 32, 16).is_err());

        #[cfg(feature = "zstd-pure-decompress")]
        {
            let pure = ChunkDecompressor::decompress_zstd_pure(zstd_frame, 32).unwrap();
            assert_eq!(pure, vec![b'A'; 32]);
            assert!(ChunkDecompressor::decompress_zstd_pure(zstd_frame, 31).is_err());
            assert!(ChunkDecompressor::decompress_zstd_pure(zstd_frame, 33).is_err());
        }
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
