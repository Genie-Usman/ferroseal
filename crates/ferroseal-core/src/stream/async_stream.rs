//! Asynchronous `tokio::io` streaming encryption and decryption pipeline.
//!
//! Non-blocking I/O with bounded memory guarantees ($\le 2 \times \text{chunk size}$)
//! for asynchronous network, disk, or pipeline tasks.

use crate::compress::{
    ChunkCompressor, ChunkDecompressor, CompressionAlgorithm, COMPRESSION_FLAG_RAW,
    COMPRESSION_FLAG_ZSTD,
};
use crate::crypto::{create_cipher, derive_chunk_nonce, ChunkAad};
use crate::error::{CoreError, Result};
use crate::format::ContainerHeader;
use crate::memory::{SecretKey, ZeroizingBuffer};
use std::io::ErrorKind;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Asynchronous streaming encryption context.
pub struct AsyncEncryptor;

impl AsyncEncryptor {
    /// Asynchronously encrypt a byte stream from `reader` and write the `.epkg` container to `writer`.
    ///
    /// # Errors
    /// Returns `CoreError::Io` on I/O failure or `CoreError::CryptoError` on encryption error.
    pub async fn encrypt<R, W>(
        reader: &mut R,
        writer: &mut W,
        dek: &SecretKey,
        header: &mut ContainerHeader,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // 1. Derive Header-MAC key and write serialized container header
        let mac_key = crate::crypto::derive_header_mac_key(dek);
        let header_bytes = header.serialize(&mac_key)?;
        writer.write_all(&header_bytes).await?;

        let cipher = create_cipher(header.cipher_suite, dek);
        let chunk_size = header.chunk_size as usize;

        // Allocate bounded zeroizing double buffers (2 x chunk_size)
        let mut current_buf = ZeroizingBuffer::zeros(chunk_size);
        let mut next_buf = ZeroizingBuffer::zeros(chunk_size);

        // Initial read for lookahead buffering
        let mut current_len = Self::read_full_async(reader, &mut current_buf).await?;
        let mut chunk_index: u64 = 0;
        let mut total_plaintext_bytes: u64 = current_len as u64;

        loop {
            // Read ahead into the next buffer to detect EOF
            let next_len = Self::read_full_async(reader, &mut next_buf).await?;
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
            let frame_len = u32::try_from(chunk_data.len())
                .map_err(|_| CoreError::CryptoError("Chunk frame length exceeds u32".into()))?;
            writer.write_all(&frame_len.to_be_bytes()).await?;
            writer.write_all(&chunk_data).await?;

            if is_final {
                break;
            }

            // Slide next buffer to current buffer
            current_buf[..next_len].copy_from_slice(&next_buf[..next_len]);
            current_len = next_len;
            chunk_index += 1;
        }

        writer.flush().await?;
        Ok(total_plaintext_bytes)
    }

    async fn read_full_async<R: AsyncRead + Unpin>(
        reader: &mut R,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        let mut total = 0;
        while total < buf.len() {
            match reader.read(&mut buf[total..]).await {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
}

/// Asynchronous streaming decryption context.
pub struct AsyncDecryptor;

impl AsyncDecryptor {
    /// Asynchronously decrypt an `.epkg` container from `reader` and stream plaintext to `writer`.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure`, `CoreError::TruncatedStream`, `CoreError::HeaderMacMismatch`, or `CoreError::Io`.
    pub async fn decrypt<R, W>(
        reader: &mut R,
        writer: &mut W,
        dek: &SecretKey,
    ) -> Result<(ContainerHeader, u64)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // 1. Read Magic (4B)
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).await?;
        if magic != crate::format::EPKG_MAGIC {
            return Err(CoreError::InvalidMagic);
        }

        // 2. Read Version (2B)
        let mut version_bytes = [0u8; 2];
        reader.read_exact(&mut version_bytes).await?;
        let version = u16::from_be_bytes(version_bytes);
        if version != crate::format::EPKG_VERSION {
            return Err(CoreError::UnsupportedVersion(version));
        }

        // 3. Read Header Length (4B)
        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes).await?;
        let header_len = u32::from_be_bytes(len_bytes) as usize;
        if !(crate::format::MIN_HEADER_SIZE..=crate::format::MAX_HEADER_SIZE).contains(&header_len)
        {
            return Err(CoreError::InvalidHeader("Invalid header length".into()));
        }

        // 4. Read Header Body
        let mut body = vec![0u8; header_len];
        reader.read_exact(&mut body).await?;

        let mac_key = crate::crypto::derive_header_mac_key(dek);
        let mut full_header_bytes = Vec::with_capacity(10 + header_len);
        full_header_bytes.extend_from_slice(&magic);
        full_header_bytes.extend_from_slice(&version_bytes);
        full_header_bytes.extend_from_slice(&len_bytes);
        full_header_bytes.extend_from_slice(&body);

        let mut cursor = std::io::Cursor::new(full_header_bytes);
        let header = ContainerHeader::read_from(&mut cursor, Some(&mac_key))?;

        let cipher = create_cipher(header.cipher_suite, dek);
        let max_frame_len = (header.chunk_size as usize) + 64;

        let mut chunk_index: u64 = 0;
        let mut total_plaintext_bytes: u64 = 0;
        let mut saw_final_chunk = false;

        let mut frame_len_bytes = [0u8; 4];

        while !saw_final_chunk {
            // Read 4-byte chunk frame length
            match reader.read_exact(&mut frame_len_bytes).await {
                Ok(_) => {}
                Err(ref e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return Err(CoreError::TruncatedStream);
                }
                Err(e) => return Err(CoreError::Io(e)),
            }

            let frame_len = u32::from_be_bytes(frame_len_bytes) as usize;
            if frame_len < 16 || frame_len > max_frame_len {
                return Err(CoreError::AuthFailure);
            }

            let mut chunk_data = vec![0u8; frame_len];
            reader.read_exact(&mut chunk_data).await?;

            let nonce = derive_chunk_nonce(&header.base_iv, chunk_index);

            // Attempt decryption with intermediate chunk AAD
            let intermediate_aad =
                ChunkAad::new(header.file_id, header.version, chunk_index, false).to_bytes();
            let mut decrypt_buf = Zeroizing::new(chunk_data.clone());

            if cipher
                .decrypt(&nonce, &intermediate_aad, &mut decrypt_buf)
                .is_ok()
            {
                let plaintext = Zeroizing::new(Self::decode_chunk(&header, &decrypt_buf)?);
                writer.write_all(&plaintext).await?;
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
                let plaintext = Zeroizing::new(Self::decode_chunk(&header, &final_decrypt_buf)?);
                writer.write_all(&plaintext).await?;
                total_plaintext_bytes += plaintext.len() as u64;
                saw_final_chunk = true;
                break;
            }

            // Authentication failure
            return Err(CoreError::AuthFailure);
        }

        if !saw_final_chunk {
            return Err(CoreError::TruncatedStream);
        }

        // Reject trailing unauthenticated bytes appended after the authenticated FINAL frame
        let mut trailing = [0u8; 1];
        loop {
            match reader.read(&mut trailing).await {
                Ok(0) => break,
                Ok(_) => return Err(CoreError::AuthFailure),
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(CoreError::Io(e)),
            }
        }

        writer.flush().await?;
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

    #[tokio::test]
    async fn test_async_stream_roundtrip() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4 * 1024,
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"Hello from async streaming encryption!";
        let mut encrypted = Vec::new();
        AsyncEncryptor::encrypt(
            &mut Cursor::new(plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .await
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, len) = AsyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek)
            .await
            .unwrap();

        assert_eq!(len, plaintext.len() as u64);
        assert_eq!(&decrypted, plaintext);
    }
}
