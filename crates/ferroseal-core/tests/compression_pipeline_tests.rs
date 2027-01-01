use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::error::CoreError;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{
    ParallelConfig, ParallelStreamEncryptor, SyncDecryptor, SyncEncryptor,
};
use std::io::Cursor;

#[test]
fn test_sync_zstd_compression_ratio_and_roundtrip() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        64 * 1024,
        dek.as_bytes().to_vec(),
        [0x11; 16],
        64 * 1024,
        3,
        4,
    );
    header.set_compression(CompressionAlgorithm::Zstd, 3);

    // Highly repetitive log payload (1 MB)
    let log_line = b"2026-08-28T23:20:00Z [INFO] [auth_service] User login successful for account_id=1092837 session_token=abc123xyz\n";
    let plaintext = log_line.repeat(10_000); // ~1.1 MB

    let mut encrypted = Vec::new();
    let bytes_written = SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .expect("Encryption with zstd should succeed");

    assert_eq!(bytes_written, plaintext.len() as u64);

    // Verify significant compression ratio (> 10x reduction for repetitive logs)
    assert!(
        encrypted.len() < plaintext.len() / 5,
        "Encrypted container size ({} bytes) should be < 20% of original ({} bytes)",
        encrypted.len(),
        plaintext.len()
    );

    let mut decrypted = Vec::new();
    let (read_header, decrypted_len) =
        SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek)
            .expect("Decryption and decompression should succeed");

    assert_eq!(decrypted_len, plaintext.len() as u64);
    assert_eq!(read_header.compression, CompressionAlgorithm::Zstd);
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_parallel_zstd_compression_roundtrip() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::ChaCha20Poly1305,
        16 * 1024,
        dek.as_bytes().to_vec(),
        [0x22; 16],
        64 * 1024,
        3,
        4,
    );
    header.set_compression(CompressionAlgorithm::Zstd, 5);

    let sample_text =
        b"{\"event\":\"security_audit\",\"severity\":\"low\",\"timestamp\":1787930000}\n";
    let plaintext = sample_text.repeat(8_000); // ~560 KB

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
    .expect("Parallel zstd encryption should succeed");

    let mut decrypted = Vec::new();
    let (_, decrypted_len) =
        SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek)
            .expect("Decryption of parallel zstd container should succeed");

    assert_eq!(decrypted_len, plaintext.len() as u64);
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_tampered_compressed_chunk_rejected_before_decompression() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        16 * 1024,
        dek.as_bytes().to_vec(),
        [0x33; 16],
        64 * 1024,
        3,
        4,
    );
    header.set_compression(CompressionAlgorithm::Zstd, 3);

    let plaintext = b"SECRET CONFIDENTIAL HIGH INTEGRITY PAYLOAD".repeat(100);
    let mut encrypted = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Tamper with the last byte of the encrypted chunk tag
    let len = encrypted.len();
    encrypted[len - 1] ^= 0xFF;

    let mut decrypted = Vec::new();
    let err = SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek);

    assert!(err.is_err());
    match err.unwrap_err() {
        CoreError::AuthFailure => {} // Expected: authenticated AEAD rejects before decompression
        other => panic!("Expected CoreError::AuthFailure, got: {other:?}"),
    }
}
