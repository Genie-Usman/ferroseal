use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{ParallelConfig, ParallelStreamEncryptor, SyncDecryptor};
use std::io::Cursor;

#[test]
fn test_parallel_stream_roundtrip_large_payload() {
    let dek = SecretKey::generate();
    let chunk_size = 16 * 1024; // 16 KB chunks

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        chunk_size,
        dek.as_bytes().to_vec(),
        [0xAA; 16],
        64 * 1024,
        3,
        4,
    );

    // 2 MB test payload (128 chunks)
    let plaintext: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|i| ((i * 31 + 17) % 256) as u8)
        .collect();

    let mut encrypted = Vec::new();
    let bytes_written = ParallelStreamEncryptor::encrypt(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
        Some(ParallelConfig {
            num_workers: 8,
            channel_capacity: 16,
        }),
    )
    .expect("Parallel encryption should succeed");

    assert_eq!(bytes_written, plaintext.len() as u64);

    let mut decrypted = Vec::new();
    let (read_header, decrypted_len) =
        SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek)
            .expect("Decryption should succeed");

    assert_eq!(decrypted_len, plaintext.len() as u64);
    assert_eq!(read_header.file_id, header.file_id);
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_parallel_stream_different_thread_counts() {
    for num_workers in [1, 2, 3, 4, 7, 12] {
        let dek = SecretKey::generate();
        let chunk_size = 8 * 1024;

        let mut header = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            chunk_size,
            dek.as_bytes().to_vec(),
            [0x55; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext: Vec<u8> = (0..512 * 1024 + 123).map(|i| (i % 251) as u8).collect();

        let mut encrypted = Vec::new();
        ParallelStreamEncryptor::encrypt(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
            Some(ParallelConfig {
                num_workers,
                channel_capacity: num_workers * 2,
            }),
        )
        .unwrap();

        let mut decrypted = Vec::new();
        let (_, decrypted_len) =
            SyncDecryptor::decrypt(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(decrypted_len, plaintext.len() as u64);
        assert_eq!(decrypted, plaintext);
    }
}
