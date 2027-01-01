//! FIPS 140-3 Cryptographic Boundary & Power-Up Self-Tests (POST).
//!
//! Enforces compile-time and runtime validation for FIPS 140-3 Level 1/2 cryptographic
//! module conformance per NIST SP 800-140C / CMVP baselines (Cert #5314 / #5298).

#![allow(clippy::doc_markdown)]

pub mod aes_kat;
pub mod hmac_kat;

pub use aes_kat::run_aes_256_gcm_kat;
pub use hmac_kat::run_hmac_sha256_kat;

use crate::error::Result;
use std::sync::atomic::{AtomicBool, Ordering};

static SELF_TESTS_PASSED: AtomicBool = AtomicBool::new(false);

/// Run all mandatory FIPS 140-3 Power-Up Self-Tests (POST) Known-Answer Tests (KAT).
///
/// Must be invoked at application startup before performing any cryptographic operations.
///
/// # Errors
/// Returns `CoreError::CryptoError` if any cryptographic primitive yields invalid outputs.
pub fn run_power_up_self_tests() -> Result<()> {
    // 1. Run AES-256-GCM Known-Answer Test
    run_aes_256_gcm_kat()?;

    // 2. Run HMAC-SHA256 Known-Answer Test
    run_hmac_sha256_kat()?;

    SELF_TESTS_PASSED.store(true, Ordering::Release);
    Ok(())
}

/// Returns true if the FIPS 140-3 Power-Up Self-Tests have been successfully executed.
#[must_use]
pub fn is_fips_validated() -> bool {
    SELF_TESTS_PASSED.load(Ordering::Acquire)
}
