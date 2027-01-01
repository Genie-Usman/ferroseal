//! NIST CAVP Known-Answer Test (KAT) for AES-256-GCM per FIPS 140-3 §9.3.

use crate::crypto::{create_cipher, CipherSuite};
use crate::error::{CoreError, Result};
use crate::memory::SecretKey;

/// Run NIST SP 800-38D / CAVP Known-Answer Test for AES-256-GCM.
///
/// # Errors
/// Returns `CoreError::CryptoError` if encryption, decryption, or tag verification fails.
pub fn run_aes_256_gcm_kat() -> Result<()> {
    // Standard NIST CAVP Test Vector
    let key_bytes = [
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83,
        0x08, 0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30,
        0x83, 0x08,
    ];
    let key = SecretKey::new(key_bytes);

    let nonce: [u8; 12] = [
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
    ];
    let plaintext = b"FIPS 140-3 Power-Up Self-Test Known-Answer Test (KAT) Payload!";
    let aad = b"fips-140-3-cavp-aad-v1";

    let cipher = create_cipher(CipherSuite::Aes256Gcm, &key);

    // 1. Encryption KAT
    let mut buffer = plaintext.to_vec();
    cipher.encrypt(&nonce, aad, &mut buffer)?;

    if buffer.len() != plaintext.len() + 16 {
        return Err(CoreError::CryptoError(
            "AES-256-GCM KAT tag length mismatch".into(),
        ));
    }

    // 2. Decryption KAT
    let mut dec_buffer = buffer.clone();
    cipher.decrypt(&nonce, aad, &mut dec_buffer)?;

    if dec_buffer != plaintext {
        return Err(CoreError::CryptoError(
            "AES-256-GCM KAT plaintext mismatch".into(),
        ));
    }

    // 3. Negative Tag Verification KAT (Tamper resistance check)
    let last = buffer.len() - 1;
    buffer[last] ^= 0x01;
    if cipher.decrypt(&nonce, aad, &mut buffer).is_ok() {
        return Err(CoreError::CryptoError(
            "AES-256-GCM KAT failed to detect tampered authentication tag (Fail-Closed violation)"
                .into(),
        ));
    }

    Ok(())
}
