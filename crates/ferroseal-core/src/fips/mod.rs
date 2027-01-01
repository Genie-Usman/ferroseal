//! Cryptographic Power-Up Self-Tests (POST) & Known-Answer Tests (KAT).
//!
//! Validates core cryptographic primitives at runtime against published
//! NIST SP 800-38D (AES-256-GCM) and RFC 4231 (HMAC-SHA256) test vectors.
//!
//! > **Disclaimer:** FerroSeal has **not** undergone formal CMVP / FIPS 140-3
//! > laboratory certification. These self-tests provide fail-closed runtime
//! > integrity verification of the underlying RustCrypto primitives.

pub mod aes_kat;
pub mod hmac_kat;

pub use aes_kat::run_aes_256_gcm_kat;
pub use hmac_kat::run_hmac_sha256_kat;

use crate::error::Result;
use std::sync::atomic::{AtomicBool, Ordering};

static SELF_TESTS_PASSED: AtomicBool = AtomicBool::new(false);

/// Run all cryptographic Power-Up Self-Tests (POST) against official NIST/RFC Known-Answer Test vectors.
///
/// Must be invoked at application startup when runtime primitive verification is desired.
///
/// # Errors
/// Returns `CoreError::CryptoError` if any cryptographic primitive diverges from expected KAT outputs.
pub fn run_power_up_self_tests() -> Result<()> {
    // 1. Run NIST SP 800-38D AES-256-GCM Known-Answer Test
    run_aes_256_gcm_kat()?;

    // 2. Run RFC 4231 HMAC-SHA256 Known-Answer Test
    run_hmac_sha256_kat()?;

    SELF_TESTS_PASSED.store(true, Ordering::Release);
    Ok(())
}

/// Returns `true` if the runtime cryptographic Power-Up Self-Tests have passed in this process.
///
/// Note: This indicates local KAT execution only, not formal CMVP/FIPS certification.
#[must_use]
pub fn is_fips_validated() -> bool {
    SELF_TESTS_PASSED.load(Ordering::Acquire)
}
