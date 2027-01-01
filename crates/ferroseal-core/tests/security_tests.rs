use ferroseal_core::{
    decrypt_stream, encrypt_stream, CipherSuite, ContainerHeader, CoreError, SecretKey,
};
use std::io::Cursor;

#[test]
fn test_tampered_ciphertext_fails_auth() {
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

    let plaintext = vec![0xABu8; 10000];
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Tamper with a byte in the ciphertext body (past the header)
    let header_len = 10 + u32::from_be_bytes(encrypted[6..10].try_into().unwrap()) as usize;
    let tamper_idx = header_len + 4 + 50; // Inside Chunk 0 ciphertext
    encrypted[tamper_idx] ^= 0xFF;

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek);

    assert!(matches!(result, Err(CoreError::AuthFailure)));
}

#[test]
fn test_truncated_stream_missing_final_chunk() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::ChaCha20Poly1305,
        4096,
        dek.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = vec![0x11u8; 12000]; // 3 chunks (4096 + 4096 + 3808)
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Find and truncate the last chunk completely
    let header_len = 10 + u32::from_be_bytes(encrypted[6..10].try_into().unwrap()) as usize;
    let mut cursor = header_len;
    let mut chunk_offsets = Vec::new();

    while cursor < encrypted.len() {
        let frame_len =
            u32::from_be_bytes(encrypted[cursor..cursor + 4].try_into().unwrap()) as usize;
        chunk_offsets.push((cursor, frame_len));
        cursor += 4 + frame_len;
    }

    assert_eq!(chunk_offsets.len(), 3);

    // Truncate before chunk 2 (the final chunk)
    let truncated_data = &encrypted[..chunk_offsets[2].0];

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(truncated_data), &mut decrypted, &dek);

    assert!(matches!(result, Err(CoreError::TruncatedStream)));
}

#[test]
fn test_reordered_chunks_fails_auth() {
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

    let plaintext = vec![0x22u8; 12000]; // 3 chunks
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    let header_len = 10 + u32::from_be_bytes(encrypted[6..10].try_into().unwrap()) as usize;
    let mut cursor = header_len;
    let mut chunks = Vec::new();

    while cursor < encrypted.len() {
        let frame_len =
            u32::from_be_bytes(encrypted[cursor..cursor + 4].try_into().unwrap()) as usize;
        let chunk_bytes = encrypted[cursor..cursor + 4 + frame_len].to_vec();
        chunks.push(chunk_bytes);
        cursor += 4 + frame_len;
    }

    assert_eq!(chunks.len(), 3);

    // Swap Chunk 0 and Chunk 1
    let mut reordered = encrypted[..header_len].to_vec();
    reordered.extend_from_slice(&chunks[1]);
    reordered.extend_from_slice(&chunks[0]);
    reordered.extend_from_slice(&chunks[2]);

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&reordered), &mut decrypted, &dek);

    assert!(matches!(result, Err(CoreError::AuthFailure)));
}

#[test]
fn test_spliced_chunk_from_different_file_fails_auth() {
    let dek = SecretKey::generate();

    let mut header_a = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        4096,
        dek.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let mut header_b = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        4096,
        dek.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext_a = vec![0xAAu8; 12000];
    let plaintext_b = vec![0xBBu8; 12000];

    let mut enc_a = Vec::new();
    let mut enc_b = Vec::new();
    encrypt_stream(
        &mut Cursor::new(&plaintext_a),
        &mut enc_a,
        &dek,
        &mut header_a,
    )
    .unwrap();
    encrypt_stream(
        &mut Cursor::new(&plaintext_b),
        &mut enc_b,
        &dek,
        &mut header_b,
    )
    .unwrap();

    let header_len_a = 10 + u32::from_be_bytes(enc_a[6..10].try_into().unwrap()) as usize;
    let header_len_b = 10 + u32::from_be_bytes(enc_b[6..10].try_into().unwrap()) as usize;

    let chunk_0_len_a =
        u32::from_be_bytes(enc_a[header_len_a..header_len_a + 4].try_into().unwrap()) as usize;
    let chunk_0_len_b =
        u32::from_be_bytes(enc_b[header_len_b..header_len_b + 4].try_into().unwrap()) as usize;

    let chunk_1_offset_a = header_len_a + 4 + chunk_0_len_a;
    let chunk_1_offset_b = header_len_b + 4 + chunk_0_len_b;

    let chunk_1_len_b = u32::from_be_bytes(
        enc_b[chunk_1_offset_b..chunk_1_offset_b + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let chunk_1_b = &enc_b[chunk_1_offset_b..chunk_1_offset_b + 4 + chunk_1_len_b];

    // Splice Chunk 1 from File B into File A
    let mut spliced = enc_a[..chunk_1_offset_a].to_vec();
    spliced.extend_from_slice(chunk_1_b);
    let chunk_1_len_a = u32::from_be_bytes(
        enc_a[chunk_1_offset_a..chunk_1_offset_a + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    spliced.extend_from_slice(&enc_a[chunk_1_offset_a + 4 + chunk_1_len_a..]);

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&spliced), &mut decrypted, &dek);

    assert!(matches!(result, Err(CoreError::AuthFailure)));
}

#[test]
fn test_tampered_header_fails_mac() {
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

    let plaintext = b"Metadata integrity test";
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Tamper with File ID inside header metadata payload (byte 12)
    encrypted[12] ^= 0x01;

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek);

    assert!(matches!(result, Err(CoreError::HeaderMacMismatch)));
}

#[test]
fn test_corrupted_magic_bytes() {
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

    let plaintext = b"Magic test";
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Corrupt magic byte "EPKG" -> "XPKG"
    encrypted[0] = b'X';

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek);

    assert!(matches!(result, Err(CoreError::InvalidMagic)));
}

#[test]
fn test_wrong_dek_fails() {
    let dek1 = SecretKey::generate();
    let dek2 = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        4096,
        dek1.as_bytes().to_vec(),
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = b"Decryption key verification";
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(plaintext),
        &mut encrypted,
        &dek1,
        &mut header,
    )
    .unwrap();

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek2);

    assert!(matches!(result, Err(CoreError::HeaderMacMismatch)));
}

#[test]
fn test_trailing_unauthenticated_bytes_rejected() {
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

    let plaintext = b"Strict EOF check after FINAL chunk";
    let mut encrypted = Vec::new();
    encrypt_stream(
        &mut Cursor::new(plaintext),
        &mut encrypted,
        &dek,
        &mut header,
    )
    .unwrap();

    // Append unauthenticated trailing bytes after FINAL chunk
    encrypted.extend_from_slice(b"TRAILING_JUNK");

    let mut decrypted = Vec::new();
    let result = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek);
    assert!(matches!(result, Err(CoreError::AuthFailure)));
}
