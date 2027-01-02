//! High-throughput, non-writing container integrity verification routine.
//!
//! Validates Header-MAC, chunk framing, AEAD authentication tags, and stream termination
//! while immediately zeroizing temporary decrypted chunk buffers without writing plaintext
//! to disk or executing decompression.

use crate::compress::CompressionAlgorithm;
use crate::crypto::{create_cipher, derive_chunk_nonce, ChunkAad, CipherSuite};
use crate::error::{CoreError, Result};
use crate::format::ContainerHeader;
use crate::memory::SecretKey;
#[cfg(feature = "parallel")]
use crate::stream::ParallelConfig;
#[cfg(feature = "parallel")]
use crossbeam_channel::{bounded, Receiver, Sender};
use serde::{Deserialize, Serialize};
#[cfg(feature = "parallel")]
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use zeroize::Zeroizing;

/// Cryptographic verification outcome and container metadata report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    /// True if Header-MAC, all chunk AEAD tags, and terminal FINAL bit verified cleanly.
    pub valid: bool,
    /// Container format specification version.
    pub container_version: u16,
    /// Total number of authenticated chunks verified.
    pub total_chunks: u64,
    /// Total ciphertext bytes verified across all chunk frames.
    pub ciphertext_bytes: u64,
    /// Symmetric AEAD cipher suite used for chunk encryption.
    pub cipher: CipherSuite,
    /// Pre-encryption compression algorithm.
    pub compression: CompressionAlgorithm,
    /// Hex-encoded unique 128-bit file identifier.
    pub file_id: String,
}

/// Synchronous, single-threaded container verifier.
pub struct SyncVerifier;

impl SyncVerifier {
    /// Verify the cryptographic integrity of an `.epkg` container from `reader`.
    ///
    /// # Zero Plaintext Overhead
    /// Validates AEAD tags in-place without disk writes or decompression memory allocations.
    ///
    /// # Errors
    /// Returns `CoreError` on Header-MAC failure, chunk tag mismatch, or truncation.
    pub fn verify<R: Read>(reader: &mut R, dek: &SecretKey) -> Result<VerificationReport> {
        // 1. Authenticate Header-MAC
        let mac_key = crate::crypto::derive_header_mac_key(dek);
        let header = ContainerHeader::read_from(reader, Some(&mac_key))?;

        let cipher = create_cipher(header.cipher_suite, dek);
        let max_frame_len = (header.chunk_size as usize) + 64;

        let mut chunk_index: u64 = 0;
        let mut total_ciphertext_bytes: u64 = 0;
        let mut saw_final_chunk = false;

        let mut len_bytes = [0u8; 4];
        let mut chunk_data = Vec::new();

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
                return Err(CoreError::ChunkAuthFailure { chunk_index });
            }

            chunk_data.resize(frame_len, 0);
            reader.read_exact(&mut chunk_data)?;
            total_ciphertext_bytes += frame_len as u64;

            let nonce = derive_chunk_nonce(&header.base_iv, chunk_index);

            // Attempt verification with intermediate chunk AAD
            let intermediate_aad =
                ChunkAad::new(header.file_id, header.version, chunk_index, false).to_bytes();
            let mut decrypt_buf = Zeroizing::new(chunk_data.clone());

            if cipher
                .decrypt(&nonce, &intermediate_aad, &mut decrypt_buf)
                .is_ok()
            {
                chunk_index += 1;
                continue;
            }

            // Attempt verification with final chunk AAD
            let final_aad =
                ChunkAad::new(header.file_id, header.version, chunk_index, true).to_bytes();
            let mut final_decrypt_buf = Zeroizing::new(chunk_data);

            if cipher
                .decrypt(&nonce, &final_aad, &mut final_decrypt_buf)
                .is_ok()
            {
                saw_final_chunk = true;
                chunk_index += 1;
                break;
            }

            return Err(CoreError::ChunkAuthFailure { chunk_index });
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

        Ok(VerificationReport {
            valid: true,
            container_version: header.version,
            total_chunks: chunk_index,
            ciphertext_bytes: total_ciphertext_bytes,
            cipher: header.cipher_suite,
            compression: header.compression,
            file_id: hex::encode(header.file_id),
        })
    }
}

#[cfg(feature = "parallel")]
struct VerifyJob {
    chunk_index: u64,
    ciphertext: Vec<u8>,
}

#[cfg(feature = "parallel")]
struct VerifiedChunk {
    chunk_index: u64,
    is_final: bool,
    ciphertext_len: usize,
}

/// Multi-worker parallel container verifier.
#[cfg(feature = "parallel")]
pub struct ParallelStreamVerifier;

#[cfg(feature = "parallel")]
impl ParallelStreamVerifier {
    /// Concurrently verify all chunk AEAD tags across worker threads.
    ///
    /// # Errors
    /// Returns `CoreError` on Header-MAC failure, chunk tag mismatch, or truncation.
    pub fn verify<R: Read + Send>(
        reader: &mut R,
        dek: &SecretKey,
        config: Option<ParallelConfig>,
    ) -> Result<VerificationReport> {
        let mac_key = crate::crypto::derive_header_mac_key(dek);
        let header = ContainerHeader::read_from(reader, Some(&mac_key))?;

        let cfg = config.unwrap_or_default();
        let num_workers = cfg.num_workers.max(1);
        let queue_cap = cfg.channel_capacity.max(num_workers * 2);
        let max_frame_len = (header.chunk_size as usize) + 64;

        std::thread::scope(|scope| -> Result<VerificationReport> {
            // Keep channels strictly inside `thread::scope` and drop receivers/permits before the
            // scope closes so early errors from `sequencer_loop` immediately unblock
            // worker and producer sends (preventing channel-full deadlocks).
            let (job_tx, job_rx) = bounded::<VerifyJob>(queue_cap);
            let (res_tx, res_rx) = bounded::<Result<VerifiedChunk>>(queue_cap);
            // Global in-flight permit semaphore bounding total chunks across job queue,
            // workers, result queue, and sequencer `BTreeMap` reorder buffer to `<= queue_cap`.
            let (permit_tx, permit_rx) = bounded::<()>(queue_cap);
            for _ in 0..queue_cap {
                let _ = permit_tx.send(());
            }

            let producer_res_tx = res_tx.clone();

            // 1. Producer Thread: stream chunk frames
            scope.spawn(move || {
                if let Err(e) = Self::producer_loop(reader, &job_tx, &permit_rx, max_frame_len) {
                    let _ = producer_res_tx.send(Err(e));
                }
            });

            // 2. Worker Threads: verify AEAD tags in parallel
            for _ in 0..num_workers {
                let worker_rx = job_rx.clone();
                let worker_tx = res_tx.clone();
                let cipher_suite = header.cipher_suite;
                let dek_clone = dek.clone();
                let base_iv = header.base_iv;
                let file_id = header.file_id;
                let version = header.version;

                scope.spawn(move || {
                    let cipher = create_cipher(cipher_suite, &dek_clone);
                    Self::worker_loop(
                        &worker_rx,
                        &worker_tx,
                        cipher.as_ref(),
                        &base_iv,
                        file_id,
                        version,
                    );
                });
            }

            // Drop the main thread's copies so closing workers unblocks producer cleanly
            drop(job_rx);
            drop(res_tx);

            // 3. Sequencer Loop on current thread; consumes `res_rx` and `permit_tx` by value
            // so both are guaranteed dropped BEFORE `scope` joins on early Err or unwind.
            Self::sequencer_loop(res_rx, permit_tx, &header)
        })
    }

    fn producer_loop<R: Read>(
        reader: &mut R,
        job_tx: &Sender<VerifyJob>,
        permit_rx: &Receiver<()>,
        max_frame_len: usize,
    ) -> Result<()> {
        let mut len_bytes = [0u8; 4];
        let mut chunk_index: u64 = 0;

        loop {
            // Acquire an in-flight permit before reading/allocating the next chunk frame
            if permit_rx.recv().is_err() {
                break;
            }

            // Read the first byte separately (retrying on EINTR) so 1..=3 trailing
            // garbage bytes are never mistaken for a clean EOF after CHUNK_FLAG_FINAL.
            let first = loop {
                match reader.read(&mut len_bytes[..1]) {
                    Ok(n) => break n,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(CoreError::Io(e)),
                }
            };
            if first == 0 {
                break;
            }
            if let Err(e) = reader.read_exact(&mut len_bytes[1..]) {
                return if e.kind() == ErrorKind::UnexpectedEof {
                    Err(CoreError::AuthFailure)
                } else {
                    Err(CoreError::Io(e))
                };
            }

            let frame_len = u32::from_be_bytes(len_bytes) as usize;
            if frame_len < 16 || frame_len > max_frame_len {
                return Err(CoreError::ChunkAuthFailure { chunk_index });
            }

            let mut ciphertext = vec![0u8; frame_len];
            reader.read_exact(&mut ciphertext)?;

            if job_tx
                .send(VerifyJob {
                    chunk_index,
                    ciphertext,
                })
                .is_err()
            {
                break;
            }

            chunk_index += 1;
        }

        Ok(())
    }

    fn worker_loop(
        job_rx: &Receiver<VerifyJob>,
        res_tx: &Sender<Result<VerifiedChunk>>,
        cipher: &dyn crate::crypto::AeadCipher,
        base_iv: &[u8; 12],
        file_id: [u8; 16],
        version: u16,
    ) {
        while let Ok(job) = job_rx.recv() {
            let nonce = derive_chunk_nonce(base_iv, job.chunk_index);

            // Check intermediate AAD
            let intermediate_aad =
                ChunkAad::new(file_id, version, job.chunk_index, false).to_bytes();
            let mut decrypt_buf = Zeroizing::new(job.ciphertext.clone());

            if cipher
                .decrypt(&nonce, &intermediate_aad, &mut decrypt_buf)
                .is_ok()
            {
                if res_tx
                    .send(Ok(VerifiedChunk {
                        chunk_index: job.chunk_index,
                        is_final: false,
                        ciphertext_len: job.ciphertext.len(),
                    }))
                    .is_err()
                {
                    break;
                }
                continue;
            }

            // Check final AAD
            let final_aad = ChunkAad::new(file_id, version, job.chunk_index, true).to_bytes();
            let mut final_decrypt_buf = Zeroizing::new(job.ciphertext);

            if cipher
                .decrypt(&nonce, &final_aad, &mut final_decrypt_buf)
                .is_ok()
            {
                if res_tx
                    .send(Ok(VerifiedChunk {
                        chunk_index: job.chunk_index,
                        is_final: true,
                        ciphertext_len: final_decrypt_buf.len() + 16,
                    }))
                    .is_err()
                {
                    break;
                }
                continue;
            }

            // Authentication failure
            let _ = res_tx.send(Err(CoreError::ChunkAuthFailure {
                chunk_index: job.chunk_index,
            }));
            break;
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn sequencer_loop(
        res_rx: Receiver<Result<VerifiedChunk>>,
        permit_tx: Sender<()>,
        header: &ContainerHeader,
    ) -> Result<VerificationReport> {
        let mut expected_chunk_index: u64 = 0;
        let mut buffer = BTreeMap::<u64, VerifiedChunk>::new();
        let mut total_ciphertext_bytes: u64 = 0;

        loop {
            let mut saw_final = false;
            while let Some(chunk) = buffer.remove(&expected_chunk_index) {
                total_ciphertext_bytes += chunk.ciphertext_len as u64;
                expected_chunk_index += 1;
                let _ = permit_tx.try_send(());

                if chunk.is_final {
                    saw_final = true;
                    break;
                }
            }

            if saw_final {
                break;
            }

            match res_rx.recv() {
                Ok(Ok(chunk)) => {
                    if chunk.chunk_index == expected_chunk_index {
                        total_ciphertext_bytes += chunk.ciphertext_len as u64;
                        expected_chunk_index += 1;
                        let _ = permit_tx.try_send(());

                        if chunk.is_final {
                            break;
                        }
                    } else {
                        buffer.insert(chunk.chunk_index, chunk);
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    if !buffer.contains_key(&expected_chunk_index) {
                        return Err(CoreError::TruncatedStream);
                    }
                }
            }
        }

        // Reject any trailing data/chunks beyond the authenticated FINAL chunk
        if !buffer.is_empty() || res_rx.recv().is_ok() {
            return Err(CoreError::AuthFailure);
        }

        Ok(VerificationReport {
            valid: true,
            container_version: header.version,
            total_chunks: expected_chunk_index,
            ciphertext_bytes: total_ciphertext_bytes,
            cipher: header.cipher_suite,
            compression: header.compression,
            file_id: hex::encode(header.file_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "parallel")]
    use crate::stream::ParallelStreamEncryptor;
    use crate::stream::SyncEncryptor;
    use std::io::Cursor;

    #[test]
    fn test_sync_verify_valid_stream() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            8 * 1024,
            dek.as_bytes().to_vec(),
            [0x44; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"VERIFICATION_TEST_DATA_STREAM".repeat(500);
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        let report = SyncVerifier::verify(&mut Cursor::new(&encrypted), &dek).unwrap();
        assert!(report.valid);
        assert_eq!(report.container_version, 3);
        assert_eq!(report.cipher, CipherSuite::Aes256Gcm);
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_parallel_verify_valid_stream() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            4 * 1024,
            dek.as_bytes().to_vec(),
            [0x55; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"PARALLEL_VERIFICATION_TEST_STREAM".repeat(800);
        let mut encrypted = Vec::new();
        ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
            None,
        )
        .unwrap();

        let report =
            ParallelStreamVerifier::verify(&mut Cursor::new(&encrypted), &dek, None).unwrap();
        assert!(report.valid);
        assert_eq!(report.total_chunks, 7);
    }

    #[test]
    fn test_verify_tampered_header_mac_fails() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            8 * 1024,
            dek.as_bytes().to_vec(),
            [0x66; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"PAYLOAD";
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        // Tamper with magic or header bytes
        encrypted[15] ^= 0x55;

        let err = SyncVerifier::verify(&mut Cursor::new(&encrypted), &dek);
        assert!(err.is_err());
    }

    #[test]
    fn test_verify_tampered_chunk_tag_fails_with_chunk_index() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4 * 1024,
            dek.as_bytes().to_vec(),
            [0x77; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = vec![0x33u8; 12 * 1024]; // 3 chunks
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        // Tamper with byte in the middle chunk
        let mid = encrypted.len() / 2;
        encrypted[mid] ^= 0xAA;

        let err = SyncVerifier::verify(&mut Cursor::new(&encrypted), &dek);
        assert!(err.is_err());
        match err.unwrap_err() {
            CoreError::ChunkAuthFailure { .. } | CoreError::AuthFailure => {}
            other => panic!("Expected ChunkAuthFailure, got: {other:?}"),
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_parallel_verify_rejects_trailing_garbage_bytes() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4 * 1024,
            dek.as_bytes().to_vec(),
            [0x88; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"trailing byte authenticity check";
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        for extra_len in 1..=5 {
            let mut tampered = encrypted.clone();
            tampered.extend(std::iter::repeat_n(0xFFu8, extra_len));
            assert!(
                ParallelStreamVerifier::verify(&mut Cursor::new(&tampered), &dek, None).is_err(),
                "ParallelStreamVerifier must reject {extra_len} trailing unauthenticated byte(s)"
            );
        }
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn test_parallel_verify_multi_chunk_early_error_does_not_deadlock() {
        let dek = SecretKey::generate();
        let chunk_size = 4 * 1024;
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            chunk_size,
            dek.as_bytes().to_vec(),
            [0x99; 16],
            64 * 1024,
            3,
            4,
        );

        // 48 chunks — far larger than queue_cap=4 so a leaked channel receiver would deadlock
        let plaintext = vec![0x5Au8; (chunk_size as usize) * 48];
        let mut encrypted = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();

        // Corrupt chunk 1 near the start of the ciphertext stream
        let tamper_pos = encrypted.len() / 24;
        encrypted[tamper_pos] ^= 0xFF;

        let cfg = ParallelConfig {
            num_workers: 2,
            channel_capacity: 4,
        };
        let res = ParallelStreamVerifier::verify(&mut Cursor::new(&encrypted), &dek, Some(cfg));
        assert!(res.is_err());
    }
}
