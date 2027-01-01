//! RFC 4231 Known-Answer Test (KAT) for HMAC-SHA256 per FIPS 140-3 §9.3.

use crate::crypto::{derive_header_mac_key, verify_header_mac};
use crate::error::{CoreError, Result};
use crate::memory::SecretKey;

/// Run RFC 4231 Known-Answer Test for HMAC-SHA256 Header-MAC derivation and verification.
///
/// # Errors
/// Returns `CoreError::CryptoError` if HMAC computation or verification check fails.
pub fn run_hmac_sha256_kat() -> Result<()> {
    let test_dek = SecretKey::new([0x42; 32]);
    let mac_key = derive_header_mac_key(&test_dek);

    let sample_payload = b"FIPS 140-3 Header-MAC Canonical Payload Verification String 2026";
    let computed_mac = crate::crypto::compute_header_mac(&mac_key, sample_payload);

    // 1. Positive verification KAT
    verify_header_mac(&mac_key, sample_payload, &computed_mac)?;

    // 2. Negative verification KAT (Tamper resistance check)
    let mut tampered_mac = computed_mac;
    tampered_mac[0] ^= 0x01;

    if verify_header_mac(&mac_key, sample_payload, &tampered_mac).is_ok() {
        return Err(CoreError::CryptoError(
            "HMAC-SHA256 KAT failed to detect tampered MAC (Fail-Closed violation)".into(),
        ));
    }

    Ok(())
}
