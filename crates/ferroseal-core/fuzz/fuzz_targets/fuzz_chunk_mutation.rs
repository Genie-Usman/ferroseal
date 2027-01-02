#![no_main]

use ferroseal_core::{decrypt_stream, encrypt_stream, CipherSuite, ContainerHeader, SecretKey};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::OnceLock;

fn static_dek() -> &'static SecretKey {
    static DEK: OnceLock<SecretKey> = OnceLock::new();
    DEK.get_or_init(|| SecretKey::new([0x42u8; 32]))
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let dek = static_dek();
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
    if encrypt_stream(&mut Cursor::new(data), &mut encrypted, dek, &mut header).is_err() {
        return;
    }

    // Mutate an arbitrary byte anywhere in the authenticated container (preamble, header, or chunks)
    if !encrypted.is_empty() {
        let mutate_pos = usize::from(data[0]) % encrypted.len();
        let mask = data.get(1).copied().unwrap_or(0x5A).max(1);
        let mut corrupted = encrypted.clone();
        corrupted[mutate_pos] ^= mask;

        let mut decrypted = Vec::new();
        // Every non-zero mutation in the container MUST fail authentication — never silently succeed
        let res = decrypt_stream(&mut Cursor::new(&corrupted), &mut decrypted, dek);
        assert!(
            res.is_err(),
            "mutated container at byte {mutate_pos} (mask=0x{mask:02x}) unexpectedly authenticated"
        );
    }

    // Roundtrip verification of original uncorrupted stream
    let mut decrypted = Vec::new();
    let (_, len) = decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, dek)
        .expect("uncorrupted container must decrypt cleanly");
    assert_eq!(len, data.len() as u64);
    assert_eq!(&decrypted, data);
});
