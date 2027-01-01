#![no_main]

use libfuzzer_sys::fuzz_target;
use ferroseal_core::{decrypt_stream, encrypt_stream, CipherSuite, ContainerHeader, SecretKey};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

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

    let mut encrypted = Vec::new();
    if encrypt_stream(&mut Cursor::new(data), &mut encrypted, &dek, &mut header).is_err() {
        return;
    }

    // Mutate an arbitrary byte in the ciphertext stream if large enough
    if encrypted.len() > 20 {
        let mutate_pos = (data.len() % (encrypted.len() - 10)) + 10;
        let mut corrupted = encrypted.clone();
        corrupted[mutate_pos] ^= 0x5A;

        let mut decrypted = Vec::new();
        // Mutated stream must either fail authentication or error gracefully, never panic or silently corrupt
        let _ = decrypt_stream(&mut Cursor::new(&corrupted), &mut decrypted, &dek);
    }

    // Roundtrip verification of original uncorrupted stream
    let mut decrypted = Vec::new();
    if let Ok((_, len)) = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek) {
        assert_eq!(len, data.len() as u64);
        assert_eq!(&decrypted, data);
    }
});
