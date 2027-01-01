use ferroseal_core::{
    decrypt_stream, decrypt_stream_async, encrypt_stream, encrypt_stream_async, CipherSuite,
    ContainerHeader, SecretKey, DEFAULT_CHUNK_SIZE,
};
use rand::RngCore;
use std::io::Cursor;

fn generate_random_bytes(len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut data);
    data
}

#[test]
fn test_roundtrip_empty_stream() {
    for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            suite,
            DEFAULT_CHUNK_SIZE,
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        let plaintext = b"";
        let mut encrypted = Vec::new();
        let written = encrypt_stream(
            &mut Cursor::new(plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();
        assert_eq!(written, 0);

        let mut decrypted = Vec::new();
        let (read_header, decrypted_len) =
            decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

        assert_eq!(decrypted_len, 0);
        assert_eq!(decrypted, plaintext);
        assert_eq!(read_header.cipher_suite, suite);
    }
}

#[test]
fn test_roundtrip_single_byte() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        dek.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = b"X";
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    let mut decrypted = Vec::new();
    let (_, decrypted_len) =
        decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

    assert_eq!(decrypted_len, 1);
    assert_eq!(&decrypted, plaintext);
}

#[test]
fn test_roundtrip_exact_chunk_boundary() {
    let chunk_size = 4096; // 4 KB
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::ChaCha20Poly1305,
        chunk_size,
        dek.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    // Exact 1 chunk (4096 bytes)
    let plaintext_1 = generate_random_bytes(4096);
    let mut encrypted_1 = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plaintext_1),
        &mut encrypted_1,
        &dek,
        &mut header,
    )
    .unwrap();

    let mut decrypted_1 = Vec::new();
    let (_, len_1) =
        decrypt_stream(&mut Cursor::new(&encrypted_1), &mut decrypted_1, &dek).unwrap();
    assert_eq!(len_1, 4096);
    assert_eq!(decrypted_1, plaintext_1);

    // Exact 3 chunks (12288 bytes)
    let plaintext_3 = generate_random_bytes(12288);
    let mut encrypted_3 = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plaintext_3),
        &mut encrypted_3,
        &dek,
        &mut header,
    )
    .unwrap();

    let mut decrypted_3 = Vec::new();
    let (_, len_3) =
        decrypt_stream(&mut Cursor::new(&encrypted_3), &mut decrypted_3, &dek).unwrap();
    assert_eq!(len_3, 12288);
    assert_eq!(decrypted_3, plaintext_3);
}

#[test]
fn test_roundtrip_arbitrary_sizes_both_ciphers() {
    let test_sizes = [
        13,
        1024,
        4095,
        4097,
        16 * 1024 + 777,
        100 * 1024 + 13,
        1024 * 1024 + 512, // ~1 MB
    ];

    for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
        for &size in &test_sizes {
            let dek = SecretKey::generate();
            let mut header = ContainerHeader::new(
                suite,
                8192, // 8 KB chunk size
                dek.as_bytes().to_vec(),
                [0u8; 16],
                64 * 1024,
                3,
                4,
            );

            let plaintext = generate_random_bytes(size);
            let mut encrypted = Vec::new();
            encrypt_stream(
                &mut Cursor::new(&plaintext),
                &mut encrypted,
                &dek,
                &mut header,
            )
            .unwrap();

            let mut decrypted = Vec::new();
            let (_, len) =
                decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();

            assert_eq!(len, size as u64);
            assert_eq!(decrypted, plaintext);
        }
    }
}

#[tokio::test]
async fn test_roundtrip_async_stream() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        4096,
        dek.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = generate_random_bytes(50 * 1024 + 333); // ~50 KB
    let mut encrypted = Vec::new();
    encrypt_stream_async(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .await
    .unwrap();

    let mut decrypted = Vec::new();
    let (_, len) = decrypt_stream_async(&mut Cursor::new(&encrypted), &mut decrypted, &dek)
        .await
        .unwrap();

    assert_eq!(len, plaintext.len() as u64);
    assert_eq!(decrypted, plaintext);
}
