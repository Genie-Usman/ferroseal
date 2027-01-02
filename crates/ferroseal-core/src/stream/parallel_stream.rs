//! Multi-worker parallel chunk streaming encryption pipeline.
//!
//! Eliminates single-core bottlenecks on large streams by deploying a bounded
//! producer-worker-sequencer pipeline across hardware threads with strict memory bounds
//! and multi-threaded `zstd` pre-encryption compression.

use crate::compress::{
    ChunkCompressor, CompressionAlgorithm, COMPRESSION_FLAG_RAW, COMPRESSION_FLAG_ZSTD,
};
use crate::crypto::{create_cipher, derive_chunk_nonce, ChunkAad};
use crate::error::{CoreError, Result};
use crate::format::ContainerHeader;
use crate::memory::{SecretKey, ZeroizingBuffer};
use crossbeam_channel::{bounded, Receiver, Sender};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use zeroize::Zeroizing;

/// Configuration options for parallel stream encryption.
#[derive(Debug, Clone, Copy)]
pub struct ParallelConfig {
    /// Number of worker encryption threads (defaults to logical CPU cores).
    pub num_workers: usize,
    /// Bounded in-flight channel capacity (defaults to `num_workers * 2`).
    pub channel_capacity: usize,
}

impl Default for ParallelConfig {
    fn default() -> Self {
        let num_workers = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
        Self {
            num_workers,
            channel_capacity: num_workers * 2,
        }
    }
}

struct ChunkJob {
    chunk_index: u64,
    is_final: bool,
    data: ZeroizingBuffer,
    len: usize,
}

struct EncryptedChunk {
    chunk_index: u64,
    is_final: bool,
    frame_len: u32,
    ciphertext: Vec<u8>,
    plaintext_len: usize,
}

/// High-throughput parallel stream encryptor.
pub struct ParallelStreamEncryptor;

impl ParallelStreamEncryptor {
    /// Encrypt a byte stream from `reader` using a multi-threaded worker pipeline,
    /// writing the authenticated `.epkg` container to `writer`.
    ///
    /// # Bounded Memory & Backpressure
    /// Maximum in-flight buffer memory is strictly bounded by
    /// $\le 2 \times \text{num\_workers} \times \text{chunk\_size}$.
    ///
    /// # Byte-for-Byte Compatibility
    /// Produces a deterministic container format 100% compatible with `SyncDecryptor`.
    ///
    /// # Errors
    /// Returns `CoreError::Io` on I/O error or `CoreError::CryptoError` on encryption failure.
    pub fn encrypt<R: Read + Send, W: Write>(
        reader: &mut R,
        writer: &mut W,
        dek: &SecretKey,
        header: &mut ContainerHeader,
        config: Option<ParallelConfig>,
    ) -> Result<u64> {
        // 1. Derive Header-MAC key and write serialized container header
        let mac_key = crate::crypto::derive_header_mac_key(dek);
        header.write_to(writer, &mac_key)?;

        let cfg = config.unwrap_or_default();
        let num_workers = cfg.num_workers.max(1);
        let queue_cap = cfg.channel_capacity.max(num_workers * 2);
        let chunk_size = header.chunk_size as usize;

        // 2. Scoped concurrency: Reader (Producer), Worker Pool, and Sequencer (Writer).
        // Channels are created strictly INSIDE `std::thread::scope` so that on any early
        // error (or unwind) in `sequencer_loop`, `res_rx` and `permit_tx` are dropped BEFORE
        // the scope attempts to join the producer and worker threads — eliminating deadlock.
        let total_plaintext_bytes = std::thread::scope(|scope| -> Result<u64> {
            let (job_tx, job_rx) = bounded::<ChunkJob>(queue_cap);
            let (res_tx, res_rx) = bounded::<Result<EncryptedChunk>>(queue_cap);
            // Global in-flight permit semaphore: bounds total chunks across job queue,
            // workers, result queue, and sequencer BTreeMap to `queue_cap` without deadlock.
            let (permit_tx, permit_rx) = bounded::<()>(queue_cap);
            for _ in 0..queue_cap {
                let _ = permit_tx.send(());
            }

            // A. Spawn Reader Thread (Producer)
            let producer_res_tx = res_tx.clone();
            scope.spawn(move || {
                if let Err(e) = Self::producer_loop(reader, &job_tx, &permit_rx, chunk_size) {
                    let _ = producer_res_tx.send(Err(e));
                }
            });

            // B. Spawn Worker Threads
            for _ in 0..num_workers {
                let worker_rx = job_rx.clone();
                let worker_tx = res_tx.clone();
                let cipher_suite = header.cipher_suite;
                let dek_clone = dek.clone();
                let base_iv = header.base_iv;
                let file_id = header.file_id;
                let version = header.version;
                let compression = header.compression;
                let compression_level = header.compression_level;

                scope.spawn(move || {
                    let cipher = create_cipher(cipher_suite, &dek_clone);
                    Self::worker_loop(
                        &worker_rx,
                        &worker_tx,
                        cipher.as_ref(),
                        &base_iv,
                        file_id,
                        version,
                        compression,
                        compression_level,
                    );
                });
            }

            // Drop master endpoints so producer/workers detect early termination cleanly
            drop(job_rx);
            drop(res_tx);

            // C. Sequencer Loop (on current thread); takes `res_rx` and `permit_tx` by value
            // so both are guaranteed dropped on early Err or unwind before `scope` joins.
            Self::sequencer_loop(writer, res_rx, permit_tx)
        })?;

        writer.flush()?;
        Ok(total_plaintext_bytes)
    }

    fn producer_loop<R: Read>(
        reader: &mut R,
        job_tx: &Sender<ChunkJob>,
        permit_rx: &Receiver<()>,
        chunk_size: usize,
    ) -> Result<()> {
        let mut current_buf = ZeroizingBuffer::zeros(chunk_size);
        let mut next_buf = ZeroizingBuffer::zeros(chunk_size);

        let mut current_len = Self::read_full(reader, &mut current_buf).map_err(CoreError::Io)?;
        let mut chunk_index: u64 = 0;

        loop {
            // Acquire an in-flight permit before buffering/submitting the next chunk
            if permit_rx.recv().is_err() {
                break;
            }

            let next_len = Self::read_full(reader, &mut next_buf).map_err(CoreError::Io)?;
            let is_final = next_len == 0;

            let mut job_data = ZeroizingBuffer::zeros(current_len);
            job_data[..current_len].copy_from_slice(&current_buf[..current_len]);

            if job_tx
                .send(ChunkJob {
                    chunk_index,
                    is_final,
                    data: job_data,
                    len: current_len,
                })
                .is_err()
            {
                // Sequencer or workers terminated early (e.g. error occurred)
                break;
            }

            if is_final {
                break;
            }

            current_buf[..next_len].copy_from_slice(&next_buf[..next_len]);
            current_len = next_len;
            chunk_index += 1;
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn worker_loop(
        job_rx: &Receiver<ChunkJob>,
        res_tx: &Sender<Result<EncryptedChunk>>,
        cipher: &dyn crate::crypto::AeadCipher,
        base_iv: &[u8; 12],
        file_id: [u8; 16],
        version: u16,
        compression: CompressionAlgorithm,
        compression_level: i32,
    ) {
        while let Ok(job) = job_rx.recv() {
            let mut chunk_data = Zeroizing::new(Vec::with_capacity(job.len + 21));
            match compression {
                CompressionAlgorithm::None => {
                    chunk_data.extend_from_slice(&job.data[..job.len]);
                }
                CompressionAlgorithm::Zstd => {
                    let (is_compressed, compressed_payload) =
                        match ChunkCompressor::compress(&job.data[..job.len], compression_level) {
                            Ok(res) => res,
                            Err(e) => {
                                let _ = res_tx.send(Err(e));
                                break;
                            }
                        };
                    let compressed_payload = Zeroizing::new(compressed_payload);
                    if is_compressed {
                        chunk_data.push(COMPRESSION_FLAG_ZSTD);
                        let Ok(raw_len) = u32::try_from(job.len) else {
                            let _ = res_tx.send(Err(CoreError::CryptoError(
                                "Chunk length exceeds u32".into(),
                            )));
                            break;
                        };
                        chunk_data.extend_from_slice(&raw_len.to_be_bytes());
                    } else {
                        chunk_data.push(COMPRESSION_FLAG_RAW);
                    }
                    chunk_data.extend_from_slice(&compressed_payload);
                }
            }

            let nonce = derive_chunk_nonce(base_iv, job.chunk_index);
            let aad = ChunkAad::new(file_id, version, job.chunk_index, job.is_final).to_bytes();

            match cipher.encrypt(&nonce, &aad, &mut chunk_data) {
                Ok(()) => {
                    let Ok(frame_len) = u32::try_from(chunk_data.len()) else {
                        let _ = res_tx.send(Err(CoreError::CryptoError(
                            "Chunk data frame length exceeds u32".into(),
                        )));
                        break;
                    };

                    // `chunk_data` now holds authenticated ciphertext only; move it out without copying.
                    let ciphertext = std::mem::take(&mut *chunk_data);
                    if res_tx
                        .send(Ok(EncryptedChunk {
                            chunk_index: job.chunk_index,
                            is_final: job.is_final,
                            frame_len,
                            ciphertext,
                            plaintext_len: job.len,
                        }))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    let _ = res_tx.send(Err(e));
                    break;
                }
            }
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn sequencer_loop<W: Write>(
        writer: &mut W,
        res_rx: Receiver<Result<EncryptedChunk>>,
        permit_tx: Sender<()>,
    ) -> Result<u64> {
        let mut expected_chunk_index: u64 = 0;
        let mut buffer = BTreeMap::<u64, EncryptedChunk>::new();
        let mut total_plaintext_bytes: u64 = 0;

        loop {
            // 1. Drain any in-order chunks already buffered
            let mut saw_final = false;
            while let Some(chunk) = buffer.remove(&expected_chunk_index) {
                writer
                    .write_all(&chunk.frame_len.to_be_bytes())
                    .map_err(CoreError::Io)?;
                writer.write_all(&chunk.ciphertext).map_err(CoreError::Io)?;
                total_plaintext_bytes += chunk.plaintext_len as u64;
                let _ = permit_tx.try_send(());

                if chunk.is_final {
                    saw_final = true;
                    break;
                }
                expected_chunk_index += 1;
            }

            if saw_final {
                break;
            }

            // 2. Wait for next chunk result from workers
            match res_rx.recv() {
                Ok(Ok(chunk)) => {
                    if chunk.chunk_index == expected_chunk_index {
                        writer
                            .write_all(&chunk.frame_len.to_be_bytes())
                            .map_err(CoreError::Io)?;
                        writer.write_all(&chunk.ciphertext).map_err(CoreError::Io)?;
                        total_plaintext_bytes += chunk.plaintext_len as u64;
                        let _ = permit_tx.try_send(());

                        if chunk.is_final {
                            break;
                        }
                        expected_chunk_index += 1;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CipherSuite;
    use crate::stream::SyncDecryptor;
    use std::io::Cursor;

    #[test]
    fn test_parallel_stream_roundtrip_empty() {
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
        ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(plaintext),
            &mut encrypted,
            &dek,
            &mut header,
            Some(ParallelConfig {
                num_workers: 4,
                channel_capacity: 8,
            }),
        )
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, 0);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_parallel_stream_roundtrip_multi_chunk_aes() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            8 * 1024, // 8 KB chunk size
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        // Generate 256 KB test payload (32 chunks)
        let plaintext: Vec<u8> = (0..256 * 1024_usize)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();

        let mut encrypted = Vec::new();
        ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
            Some(ParallelConfig {
                num_workers: 8,
                channel_capacity: 16,
            }),
        )
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, plaintext.len() as u64);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_parallel_stream_roundtrip_multi_chunk_chacha() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            4 * 1024, // 4 KB chunk size
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext: Vec<u8> = (0..128 * 1024_usize + 777)
            .map(|i| u8::try_from(i % 255).unwrap())
            .collect();

        let mut encrypted = Vec::new();
        ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
            None,
        )
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, plaintext.len() as u64);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_parallel_stream_with_zstd_compression() {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            8 * 1024,
            dek.as_bytes().to_vec(),
            [0x88; 16],
            64 * 1024,
            3,
            4,
        );
        header.set_compression(CompressionAlgorithm::Zstd, 3);

        let plaintext = b"MULTI_WORKER_PARALLEL_ZSTD_STREAMING_COMPRESSION_TEST_BLOCK_".repeat(500);
        let mut encrypted = Vec::new();

        ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
            Some(ParallelConfig {
                num_workers: 4,
                channel_capacity: 8,
            }),
        )
        .unwrap();

        assert!(encrypted.len() < plaintext.len());

        let mut decrypted = Vec::new();
        let (_, len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(len, plaintext.len() as u64);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_parallel_stream_early_write_error_does_not_deadlock() {
        struct FailingWriter {
            limit: usize,
            written: usize,
        }
        impl Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.written >= self.limit {
                    return Err(std::io::Error::new(
                        ErrorKind::BrokenPipe,
                        "simulated disk full / broken pipe",
                    ));
                }
                let n = buf.len().min(self.limit - self.written);
                self.written += n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4 * 1024,
            dek.as_bytes().to_vec(),
            [0x55; 16],
            64 * 1024,
            3,
            4,
        );

        // 64 chunks (256 KiB) with queue_cap = 4; writer fails after ~10 KiB (header + 2 chunks).
        let plaintext = vec![0xABu8; 64 * 4 * 1024];
        let mut writer = FailingWriter {
            limit: 10 * 1024,
            written: 0,
        };

        let res = ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut writer,
            &dek,
            &mut header,
            Some(ParallelConfig {
                num_workers: 4,
                channel_capacity: 4,
            }),
        );
        assert!(matches!(res, Err(CoreError::Io(_))));
    }
}
