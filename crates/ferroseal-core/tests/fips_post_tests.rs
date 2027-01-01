use ferroseal_core::fips::{
    is_fips_validated, run_aes_256_gcm_kat, run_hmac_sha256_kat, run_power_up_self_tests,
};

#[test]
fn test_fips_power_up_self_tests_lifecycle() {
    assert!(!is_fips_validated());

    // 1. Run individual KATs
    run_aes_256_gcm_kat().expect("AES-256-GCM KAT must pass");
    run_hmac_sha256_kat().expect("HMAC-SHA256 KAT must pass");

    // 2. Run combined Power-Up Self-Tests (POST)
    run_power_up_self_tests().expect("FIPS 140-3 POST must pass");
    assert!(is_fips_validated());
}
