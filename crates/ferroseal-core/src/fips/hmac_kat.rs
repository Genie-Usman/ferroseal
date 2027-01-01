//! Known-Answer Test (KAT) for HMAC-SHA256 using RFC 4231 Test Case 1 & Test Case 2.

use crate::crypto::{compute_header_mac, verify_header_mac};
use crate::error::{CoreError, Result};
use crate::memory::SecretKey;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Run RFC 4231 Known-Answer Tests for HMAC-SHA256 (Test Cases 1 & 2) plus
/// Header-MAC positive/negative verification.
///
/// # Errors
/// Returns `CoreError::CryptoError` if HMAC-SHA256 output diverges from RFC 4231
/// or if tampered MAC verification fails to reject.
pub fn run_hmac_sha256_kat() -> Result<()> {
    // RFC 4231 Test Case 1 (20-byte key of 0x0b, data = "Hi There")
    const TC1_KEY: [u8; 20] = [0x0b; 20];
    const TC1_DATA: &[u8] = b"Hi There";
    const TC1_EXPECTED: [u8; 32] = [
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1,
        0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32,
        0xcf, 0xf7,
    ];
    // RFC 4231 Test Case 2 (key = "Jefe", data = "what do ya want for nothing?")
    const TC2_KEY: &[u8] = b"Jefe";
    const TC2_DATA: &[u8] = b"what do ya want for nothing?";
    const TC2_EXPECTED: [u8; 32] = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75,
        0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec,
        0x38, 0x43,
    ];

    // 1. Verify RFC 4231 Test Case 1
    let mut mac1 = HmacSha256::new_from_slice(&TC1_KEY)
        .map_err(|e| CoreError::CryptoError(format!("HMAC-SHA256 KAT init failed: {e}")))?;
    mac1.update(TC1_DATA);
    if mac1.finalize().into_bytes().as_slice() != TC1_EXPECTED {
        return Err(CoreError::CryptoError(
            "HMAC-SHA256 KAT mismatch against RFC 4231 Test Case 1".into(),
        ));
    }

    // 2. Verify RFC 4231 Test Case 2
    let mut mac2 = HmacSha256::new_from_slice(TC2_KEY)
        .map_err(|e| CoreError::CryptoError(format!("HMAC-SHA256 KAT init failed: {e}")))?;
    mac2.update(TC2_DATA);
    if mac2.finalize().into_bytes().as_slice() != TC2_EXPECTED {
        return Err(CoreError::CryptoError(
            "HMAC-SHA256 KAT mismatch against RFC 4231 Test Case 2".into(),
        ));
    }

    // 3. Header-MAC constant-time verification & negative tamper rejection
    let mac_key = SecretKey::new(TC1_EXPECTED);
    let computed_mac = compute_header_mac(&mac_key, TC2_DATA);
    verify_header_mac(&mac_key, TC2_DATA, &computed_mac)?;

    let mut tampered_mac = computed_mac;
    tampered_mac[0] ^= 0x01;
    if verify_header_mac(&mac_key, TC2_DATA, &tampered_mac).is_ok() {
        return Err(CoreError::CryptoError(
            "HMAC-SHA256 KAT failed to detect tampered MAC (Fail-Closed violation)".into(),
        ));
    }

    Ok(())
}
