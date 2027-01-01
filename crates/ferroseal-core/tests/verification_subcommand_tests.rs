use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{
    ParallelConfig, ParallelStreamEncryptor, ParallelStreamVerifier, SyncEncryptor, SyncVerifier,
};
use std::io::Cursor;

#[test]
fn test_verification_report_correctness() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        16 * 1024,
        dek.as_bytes().to_vec(),
        [0xAA; 16],
        64 * 1024,
        3,
        4,
    );
    header.set_compression(CompressionAlgorithm::Zstd, 3);

    let plaintext = b"INTEGRITY_VERIFICATION_TEST_BLOCK_DATA\n".repeat(2000); // ~78 KB (5 chunks)

    let mut encrypted = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    let report = SyncVerifier::verify(&mut Cursor::new(&encrypted), &dek)
        .expect("Verification must succeed on intact container");

    assert!(report.valid);
    assert_eq!(report.container_version, 3);
    assert_eq!(report.cipher, CipherSuite::Aes256Gcm);
    assert_eq!(report.compression, CompressionAlgorithm::Zstd);
    assert_eq!(report.total_chunks, 5);
    assert_eq!(report.file_id, hex::encode(header.file_id));
}

#[test]
fn test_parallel_verification_on_multi_worker_stream() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::ChaCha20Poly1305,
        8 * 1024,
        dek.as_bytes().to_vec(),
        [0xBB; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = vec![0xFEu8; 100 * 1024]; // 100 KB (13 chunks)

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

    let report = ParallelStreamVerifier::verify(
        &mut Cursor::new(&encrypted),
        &dek,
        Some(ParallelConfig {
            num_workers: 8,
            channel_capacity: 16,
        }),
    )
    .expect("Parallel verification should succeed");

    assert!(report.valid);
    assert_eq!(report.total_chunks, 13);
}

#[test]
fn test_verification_rejects_tampered_header() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        16 * 1024,
        dek.as_bytes().to_vec(),
        [0xCC; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = b"IMPORTANT DATA";
    let mut encrypted = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Tamper with magic header bytes
    encrypted[2] ^= 0xFF;

    let res = SyncVerifier::verify(&mut Cursor::new(&encrypted), &dek);
    assert!(res.is_err());
}

#[test]
fn test_verification_rejects_truncated_stream() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        4 * 1024,
        dek.as_bytes().to_vec(),
        [0xDD; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = vec![0x11u8; 16 * 1024]; // 4 chunks
    let mut encrypted = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Truncate the final chunk off the end of the file
    let truncated_len = encrypted.len() - 100;
    let truncated = &encrypted[..truncated_len];

    let res = SyncVerifier::verify(&mut Cursor::new(truncated), &dek);
    assert!(res.is_err());
}
