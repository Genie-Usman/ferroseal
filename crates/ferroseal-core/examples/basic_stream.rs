//! Minimal end-to-end streaming encrypt, verify, and decrypt example using `ferroseal-core`.
//!
//! Run with:
//! `cargo run -p ferroseal-core --example basic_stream`

use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor, SyncVerifier};
use std::io::Cursor;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Generate a random 256-bit Data Encryption Key (zeroized automatically on drop)
    let dek = SecretKey::generate();
    let salt = [0x42u8; 16];

    // 2. Initialize a container header (AES-256-GCM, 64 KiB streaming chunks)
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        Vec::new(),
        salt,
        65_536,
        3,
        4,
    );
    header.set_custom_metadata("example", "basic_stream");

    // 3. Stream-encrypt plaintext in O(1) bounded memory
    let plaintext = b"FerroSeal authenticated streaming encryption example!";
    let mut ciphertext = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(plaintext),
        &mut ciphertext,
        &dek,
        &mut header,
    )?;
    println!(
        "Encrypted {} bytes -> {} byte .epkg container",
        plaintext.len(),
        ciphertext.len()
    );

    // 4. Verify Header-MAC + every chunk AEAD tag without writing plaintext to disk
    let report = SyncVerifier::verify(&mut Cursor::new(&ciphertext), &dek)?;
    println!(
        "Verified valid={} chunks={} cipher={:?}",
        report.valid, report.total_chunks, report.cipher
    );

    // 5. Stream-decrypt back to plaintext
    let mut decrypted = Vec::new();
    SyncDecryptor::decrypt(&mut Cursor::new(&ciphertext), &mut decrypted, &dek)?;
    assert_eq!(decrypted.as_slice(), plaintext);
    println!("Decrypted cleanly: {}", String::from_utf8_lossy(&decrypted));

    Ok(())
}
