//! Synchronous `std::io` streaming encryption and decryption pipeline.
//!
//! Enforces bounded memory allocation $\le 2 \times \text{chunk size}$, payload-agnostic
//! streaming, AAD binding, pre-encryption compression, and truncation defense.

use crate::compress::{
    ChunkCompressor, ChunkDecompressor, CompressionAlgorithm, COMPRESSION_FLAG_RAW,
    COMPRESSION_FLAG_ZSTD,
};
use crate::crypto::{create_cipher, derive_chunk_nonce, ChunkAad};
use crate::error::{CoreError, Result};
use crate::format::ContainerHeader;
use crate::memory::{SecretKey, ZeroizingBuffer};
use std::io::{ErrorKind, Read, Write};
use zeroize::Zeroizing;

/// Streaming encryption context for standard synchronous I/O.
pub struct SyncEncryptor;

impl SyncEncryptor {
    /// Encrypt a byte stream from `reader` and write the `.epkg` container to `writer`.
    ///
    /// # Memory Boundedness
    /// Memory consumption is strictly bounded to $\le 2 \times \text{chunk size}$.
    ///
    /// # Errors
    /// Returns `CoreError::Io` on I/O failure or `CoreError::CryptoError` on encryption error.
    pub fn encrypt<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        dek: &SecretKey,
        header: &mut ContainerHeader,
    ) -> Result<u64> {
        // 1. Derive Header-MAC key and write serialized container header
        let mac_key = crate::crypto::derive_header_mac_key(dek);
        header.write_to(writer, &mac_key)?;

        let cipher = create_cipher(header.cipher_suite, dek);
        let chunk_size = header.chunk_size as usize;

        // Allocate bounded zeroizing double buffers (2 x chunk_size)
        let mut current_buf = ZeroizingBuffer::zeros(chunk_size);
        let mut next_buf = ZeroizingBuffer::zeros(chunk_size);

        // Initial read for lookahead buffering
        let mut current_len = Self::read_full(reader, &mut current_buf)?;
        let mut chunk_index: u64 = 0;
        let mut total_plaintext_bytes: u64 = current_len as u64;

        loop {
            // Read ahead into the next buffer to detect EOF
            let next_len = Self::read_full(reader, &mut next_buf)?;
            total_plaintext_bytes += next_len as u64;

            let is_final = next_len == 0;

            // Prepare chunk payload (compression framing + plaintext, zeroized on drop)
            let mut chunk_data = Zeroizing::new(Vec::with_capacity(current_len + 21));
            match header.compression {
                CompressionAlgorithm::None => {
                    chunk_data.extend_from_slice(&current_buf[..current_len]);
                }
                CompressionAlgorithm::Zstd => {
                    let (is_compressed, compressed_payload) = ChunkCompressor::compress(
                        &current_buf[..current_len],
                        header.compression_level,
                    )?;
                    let compressed_payload = Zeroizing::new(compressed_payload);
                    if is_compressed {
                        chunk_data.push(COMPRESSION_FLAG_ZSTD);
                        let raw_len = u32::try_from(current_len).map_err(|_| {
                            CoreError::CryptoError("Chunk length exceeds u32".into())
                        })?;
                        chunk_data.extend_from_slice(&raw_len.to_be_bytes());
                    } else {
                        chunk_data.push(COMPRESSION_FLAG_RAW);
                    }
                    chunk_data.extend_from_slice(&compressed_payload);
                }
            }

            let nonce = derive_chunk_nonce(&header.base_iv, chunk_index);
            let aad =
                ChunkAad::new(header.file_id, header.version, chunk_index, is_final).to_bytes();

            cipher.encrypt(&nonce, &aad, &mut chunk_data)?;

            // Write 4-byte chunk frame length (big-endian) followed by ciphertext + tag
            let frame_len = u32::try_from(chunk_data.len()).map_err(|_| {
                CoreError::CryptoError("Chunk data frame length exceeds u32".into())
            })?;
            writer.write_all(&frame_len.to_be_bytes())?;
            writer.write_all(&chunk_data)?;

            if is_final {
                break;
            }

            // Slide next buffer to current buffer
            current_buf[..next_len].copy_from_slice(&next_buf[..next_len]);
            current_len = next_len;
            chunk_index += 1;
        }

        writer.flush()?;
        Ok(total_plaintext_bytes)
    }

    fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut total = 0;
        while total < buf.len() {
            match reader.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
}

/// Streaming decryption context for standard synchronous I/O.
pub struct SyncDecryptor;

impl SyncDecryptor {
    /// Decrypt an `.epkg` container from `reader` and stream plaintext to `writer`.
    ///
    /// # Truncation Defense
    /// The stream is rejected with `CoreError::TruncatedStream` if the authenticated
    /// `FINAL` chunk flag is missing or stream ends prematurely.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure`, `CoreError::TruncatedStream`, `CoreError::HeaderMacMismatch`, or `CoreError::Io`.
    pub fn decrypt<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        dek: &SecretKey,
    ) -> Result<(ContainerHeader, u64)> {
        // 1. Derive Header-MAC key and read & authenticate container header
        let mac_key = crate::crypto::derive_header_mac_key(dek);
        let header = ContainerHeader::read_from(reader, Some(&mac_key))?;

        let cipher = create_cipher(header.cipher_suite, dek);
        let max_frame_len = (header.chunk_size as usize) + 64;

        let mut chunk_index: u64 = 0;
        let mut total_plaintext_bytes: u64 = 0;
        let mut saw_final_chunk = false;

        let mut len_bytes = [0u8; 4];

        while !saw_final_chunk {
            // Read 4-byte chunk frame length
            match reader.read_exact(&mut len_bytes) {
                Ok(()) => {}
                Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return Err(CoreError::TruncatedStream);
                }
                Err(e) => return Err(CoreError::Io(e)),
            }

            let frame_len = u32::from_be_bytes(len_bytes) as usize;
            if frame_len < 16 || frame_len > max_frame_len {
                return Err(CoreError::AuthFailure);
            }

            let mut chunk_data = vec![0u8; frame_len];
            reader.read_exact(&mut chunk_data)?;

            let nonce = derive_chunk_nonce(&header.base_iv, chunk_index);

            // Attempt decryption with intermediate chunk AAD
            let intermediate_aad =
                ChunkAad::new(header.file_id, header.version, chunk_index, false).to_bytes();
            let mut decrypt_buf = Zeroizing::new(chunk_data.clone());

            if cipher
                .decrypt(&nonce, &intermediate_aad, &mut decrypt_buf)
                .is_ok()
            {
                // Verified as intermediate chunk -> Decompress after AEAD verification
                let plaintext = Zeroizing::new(Self::decode_chunk(&header, &decrypt_buf)?);
                writer.write_all(&plaintext)?;
                total_plaintext_bytes += plaintext.len() as u64;
                chunk_index += 1;
                continue;
            }

            // Attempt decryption with final chunk AAD
            let final_aad =
                ChunkAad::new(header.file_id, header.version, chunk_index, true).to_bytes();
            let mut final_decrypt_buf = Zeroizing::new(chunk_data);

            if cipher
                .decrypt(&nonce, &final_aad, &mut final_decrypt_buf)
                .is_ok()
            {
                // Verified as final chunk -> Decompress after AEAD verification
                let plaintext = Zeroizing::new(Self::decode_chunk(&header, &final_decrypt_buf)?);
                writer.write_all(&plaintext)?;
                total_plaintext_bytes += plaintext.len() as u64;
                saw_final_chunk = true;
                break;
            }

            // If neither succeeded, authentication failed (tampering, corruption, or reordering)
            return Err(CoreError::AuthFailure);
        }

        if !saw_final_chunk {
            return Err(CoreError::TruncatedStream);
        }

        // Reject trailing unauthenticated bytes appended after the authenticated FINAL frame
        let mut trailing = [0u8; 1];
        loop {
            match reader.read(&mut trailing) {
                Ok(0) => break,
                Ok(_) => return Err(CoreError::AuthFailure),
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(CoreError::Io(e)),
            }
        }

        writer.flush()?;
        Ok((header, total_plaintext_bytes))
    }

    fn decode_chunk(header: &ContainerHeader, decrypt_buf: &[u8]) -> Result<Vec<u8>> {
        if header.compression == CompressionAlgorithm::None {
            Ok(decrypt_buf.to_vec())
        } else if decrypt_buf.is_empty() {
            Ok(Vec::new())
        } else {
            let flag = decrypt_buf[0];
            if flag == COMPRESSION_FLAG_RAW {
                Ok(decrypt_buf[1..].to_vec())
            } else if flag == COMPRESSION_FLAG_ZSTD {
                if decrypt_buf.len() < 5 {
                    return Err(CoreError::AuthFailure);
                }
                let raw_len_bytes: [u8; 4] = decrypt_buf[1..5]
                    .try_into()
                    .map_err(|_| CoreError::AuthFailure)?;
                let uncompressed_len = u32::from_be_bytes(raw_len_bytes) as usize;
                ChunkDecompressor::decompress(
                    &decrypt_buf[5..],
                    true,
                    uncompressed_len,
                    header.chunk_size as usize,
                )
            } else {
                Err(CoreError::AuthFailure)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CipherSuite;
    use std::io::Cursor;

    #[test]
    fn test_sync_stream_roundtrip_empty() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            64 * 1024,
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"";
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, 0);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_sync_stream_roundtrip_multi_chunk() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            4 * 1024, // 4 KB chunk size for test
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = vec![0x42u8; 10 * 1024 + 137]; // 10.1 KB
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, plaintext.len() as u64);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_sync_stream_with_zstd_compression() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            8 * 1024,
            dek.as_bytes().to_vec(),
            [0x55; 16],
            64 * 1024,
            3,
            4,
        );
        header.set_compression(CompressionAlgorithm::Zstd, 3);

        // Highly compressible repeated string
        let plaintext =
            b"STREAMING_ENCRYPTION_AND_ZSTD_COMPRESSION_VALIDATION_STRING_PAYLOAD_".repeat(200);
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        // Ensure encrypted container is significantly smaller than original plaintext when zstd-compress is enabled
        #[cfg(feature = "zstd-compress")]
        assert!(encrypted.len() < plaintext.len());

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, plaintext.len() as u64);
        assert_eq!(decrypted, plaintext);
    }
}
