//! Seekable random-access chunk decryption engine for virtual filesystems.

use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::{
    create_cipher, derive_chunk_nonce, derive_header_mac_key, AeadCipher, ChunkAad,
};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use zeroize::Zeroizing;

/// A random-access seekable decrypted reader over an `.epkg` container.
pub struct SeekableChunkReader<R: Read + Seek> {
    reader: R,
    header: ContainerHeader,
    header_len: u64,
    cipher: Box<dyn AeadCipher>,
    chunk_offsets: Vec<u64>,
    plaintext_total_len: u64,
}

impl<R: Read + Seek> SeekableChunkReader<R> {
    /// Create a new `SeekableChunkReader` from a seekable stream.
    ///
    /// Reads and verifies the container header and builds the internal chunk index.
    ///
    /// # Errors
    /// Returns `CoreError` if header reading or MAC verification fails.
    #[allow(clippy::cast_possible_truncation)]
    pub fn new(mut reader: R, dek: &SecretKey) -> Result<Self> {
        reader.seek(SeekFrom::Start(0))?;

        // 1. Derive Header-MAC key & read header with automatic verification
        let mac_key = derive_header_mac_key(dek);
        let header = ContainerHeader::read_from(&mut reader, Some(&mac_key))?;
        if header.compression != CompressionAlgorithm::None {
            return Err(CoreError::CryptoError(
                "Seekable random-access FUSE reader requires uncompressed containers (--compress none)".into(),
            ));
        }
        let header_len = reader.stream_position()?;
        // For uncompressed streams (`CompressionAlgorithm::None`), every non-final chunk has
        // exact ciphertext length `chunk_size + 16`, and the final chunk has `16..=chunk_size + 16`.
        let expected_full_ct_len = u64::from(header.chunk_size) + 16;

        // 2. Initialize cipher
        let cipher = create_cipher(header.cipher_suite, dek);

        // 3. Index chunk offsets and validate exact stream framing against total length
        let total_stream_len = reader.seek(SeekFrom::End(0))?;
        let mut chunk_offsets = Vec::new();
        let mut plaintext_total_len: u64 = 0;
        let mut current_pos = header_len;

        loop {
            if current_pos == total_stream_len {
                break;
            }
            if current_pos > total_stream_len {
                return Err(CoreError::TruncatedStream);
            }
            reader.seek(SeekFrom::Start(current_pos))?;
            let mut len_buf = [0u8; 4];
            let first_read = loop {
                match reader.read(&mut len_buf[..1]) {
                    Ok(n) => break n,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(CoreError::Io(e)),
                }
            };
            if first_read == 0 {
                break;
            }
            reader
                .read_exact(&mut len_buf[1..])
                .map_err(|_| CoreError::AuthFailure)?;

            let chunk_ct_len = u64::from(u32::from_be_bytes(len_buf));
            if chunk_ct_len < 16 || chunk_ct_len > expected_full_ct_len {
                return Err(CoreError::CryptoError(
                    "Corrupted or out-of-bounds chunk ciphertext length".into(),
                ));
            }
            let next_pos = current_pos
                .checked_add(4 + chunk_ct_len)
                .ok_or_else(|| CoreError::CryptoError("Chunk offset overflow".into()))?;
            if next_pos > total_stream_len {
                return Err(CoreError::TruncatedStream);
            }
            // Non-final chunks in an uncompressed stream MUST be full `chunk_size` frames;
            // rejecting short non-final frames prevents forging `total_plaintext_len()`.
            if next_pos < total_stream_len && chunk_ct_len != expected_full_ct_len {
                return Err(CoreError::AuthFailure);
            }
            chunk_offsets.push(current_pos);
            plaintext_total_len = plaintext_total_len
                .checked_add(chunk_ct_len - 16)
                .ok_or_else(|| CoreError::CryptoError("Plaintext length overflow".into()))?;
            current_pos = next_pos;
        }

        if chunk_offsets.is_empty() {
            return Err(CoreError::TruncatedStream);
        }

        // 4. Cryptographically authenticate stream termination by verifying the FINAL chunk
        // with `is_final = true`. Rejects truncated streams and forged empty containers up front.
        let last_idx = chunk_offsets.len() - 1;
        reader.seek(SeekFrom::Start(chunk_offsets[last_idx]))?;
        let mut last_len_buf = [0u8; 4];
        reader.read_exact(&mut last_len_buf)?;
        let last_ct_len = usize::try_from(u32::from_be_bytes(last_len_buf))
            .map_err(|_| CoreError::AuthFailure)?;
        let mut last_ct_buf = Zeroizing::new(vec![0u8; last_ct_len]);
        reader.read_exact(&mut last_ct_buf)?;

        let last_nonce = derive_chunk_nonce(&header.base_iv, last_idx as u64);
        let last_aad =
            ChunkAad::new(header.file_id, header.version, last_idx as u64, true).to_bytes();
        cipher.decrypt(&last_nonce, &last_aad, &mut last_ct_buf)?;

        Ok(Self {
            reader,
            header,
            header_len,
            cipher,
            chunk_offsets,
            plaintext_total_len,
        })
    }

    /// Total decrypted plaintext size in bytes.
    #[must_use]
    pub fn total_plaintext_len(&self) -> u64 {
        self.plaintext_total_len
    }

    /// Container header reference.
    #[must_use]
    pub fn header(&self) -> &ContainerHeader {
        &self.header
    }

    /// Header length in bytes on disk.
    #[must_use]
    pub fn header_len(&self) -> u64 {
        self.header_len
    }

    /// Read decrypted plaintext at an arbitrary byte offset into `buf`.
    ///
    /// Transparently determines chunk span, decrypts only required chunks in memory,
    /// and copies the requested slice without any plaintext disk caching.
    ///
    /// # Errors
    /// Returns `CoreError` on read or authentication failure.
    #[allow(clippy::cast_possible_truncation)]
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.plaintext_total_len || buf.is_empty() {
            return Ok(0);
        }

        let chunk_size = u64::from(self.header.chunk_size);
        let max_read =
            usize::try_from((self.plaintext_total_len - offset).min(buf.len() as u64))
                .map_err(|_| CoreError::CryptoError("Read length exceeds platform usize".into()))?;
        let target_slice = &mut buf[..max_read];

        let start_chunk = usize::try_from(offset / chunk_size)
            .map_err(|_| CoreError::CryptoError("Chunk index exceeds platform usize".into()))?;
        let end_chunk = usize::try_from((offset + max_read as u64 - 1) / chunk_size)
            .map_err(|_| CoreError::CryptoError("Chunk index exceeds platform usize".into()))?;

        let mut bytes_written = 0;

        for chunk_idx in start_chunk..=end_chunk {
            if chunk_idx >= self.chunk_offsets.len() {
                break;
            }

            let chunk_pos = self.chunk_offsets[chunk_idx];
            self.reader.seek(SeekFrom::Start(chunk_pos))?;

            let mut len_buf = [0u8; 4];
            self.reader.read_exact(&mut len_buf)?;
            let ct_len = u32::from_be_bytes(len_buf) as usize;
            let max_frame_len = (self.header.chunk_size as usize) + 64;
            if ct_len < 16 || ct_len > max_frame_len {
                return Err(CoreError::AuthFailure);
            }

            let mut ct_buf = Zeroizing::new(vec![0u8; ct_len]);
            self.reader.read_exact(&mut ct_buf)?;

            // Derive chunk nonce & AAD
            let nonce = derive_chunk_nonce(&self.header.base_iv, chunk_idx as u64);
            let is_final = chunk_idx == self.chunk_offsets.len() - 1;
            let aad = ChunkAad::new(
                self.header.file_id,
                self.header.version,
                chunk_idx as u64,
                is_final,
            )
            .to_bytes();

            self.cipher.decrypt(&nonce, &aad, &mut ct_buf)?;
            let chunk_plaintext = ct_buf; // decrypted in place and zeroized on drop

            // Determine slice overlap within this chunk
            let chunk_start_offset = chunk_idx as u64 * chunk_size;
            let chunk_end_offset = chunk_start_offset + chunk_plaintext.len() as u64;

            let read_start = offset.max(chunk_start_offset);
            let read_end = (offset + max_read as u64).min(chunk_end_offset);

            if read_start < read_end {
                let chunk_slice_start = (read_start - chunk_start_offset) as usize;
                let chunk_slice_end = (read_end - chunk_start_offset) as usize;
                let slice_len = chunk_slice_end - chunk_slice_start;

                let dst_start = (read_start - offset) as usize;
                target_slice[dst_start..dst_start + slice_len]
                    .copy_from_slice(&chunk_plaintext[chunk_slice_start..chunk_slice_end]);

                bytes_written += slice_len;
            }
        }

        Ok(bytes_written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferroseal_core::crypto::CipherSuite;
    use ferroseal_core::stream::SyncEncryptor;
    use std::io::Cursor;

    #[test]
    fn test_seekable_reader_rejects_truncated_stream_and_forged_empty_file() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4 * 1024,
            dek.as_bytes().to_vec(),
            [0x11; 16],
            1024,
            1,
            1,
        );
        let plaintext = vec![0x42u8; 10 * 1024]; // 3 chunks (4K + 4K + 2K)
        let mut container = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut container,
            &dek,
            &mut header,
        )
        .unwrap();

        // Valid seekable read works
        let mut reader = SeekableChunkReader::new(Cursor::new(container.clone()), &dek).unwrap();
        assert_eq!(reader.total_plaintext_len(), plaintext.len() as u64);
        let mut out = vec![0u8; 16];
        assert_eq!(reader.read_at(4090, &mut out).unwrap(), 16);
        assert_eq!(out, vec![0x42u8; 16]);

        // Truncating the final chunk MUST fail immediately in `new()` (FINAL flag auth failure)
        let final_frame_len = 4 + 2 * 1024 + 16;
        let truncated = container[..container.len() - final_frame_len].to_vec();
        assert!(SeekableChunkReader::new(Cursor::new(truncated), &dek).is_err());

        // Forged empty container (valid header + 16-byte garbage tag) MUST fail in `new()`
        let header_only_len = usize::try_from(reader.header_len()).unwrap();
        let mut forged_empty = container[..header_only_len].to_vec();
        forged_empty.extend_from_slice(&16u32.to_be_bytes());
        forged_empty.extend_from_slice(&[0xDEu8; 16]);
        assert!(SeekableChunkReader::new(Cursor::new(forged_empty), &dek).is_err());
    }
}
