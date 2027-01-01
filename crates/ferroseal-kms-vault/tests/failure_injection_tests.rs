use ferroseal_core::memory::SecretKey;
use ferroseal_kms_vault::{MockVaultTransit, VaultKmsProvider};
use ferroseal_local_kms::KmsProvider;

#[test]
fn test_vault_network_drop_fails_closed() {
    let mock_server = MockVaultTransit::new();
    let provider = VaultKmsProvider::mock("epkg-master-key", mock_server.clone());

    let dek = SecretKey::generate();
    let wrapped = provider.wrap_key(&dek).unwrap();

    // 1. Simulate network failure / connection refused
    mock_server.simulate_network_failure(true);

    // Both wrap and unwrap must fail closed immediately
    assert!(provider.wrap_key(&dek).is_err());
    assert!(provider.unwrap_key(&wrapped).is_err());

    // 2. Restore network
    mock_server.simulate_network_failure(false);
    assert_eq!(provider.unwrap_key(&wrapped).unwrap(), dek);
}

#[test]
fn test_vault_revoked_token_fails_closed() {
    let mock_server = MockVaultTransit::new();
    let provider = VaultKmsProvider::mock("epkg-master-key", mock_server.clone());

    let dek = SecretKey::generate();
    let wrapped = provider.wrap_key(&dek).unwrap();

    // Simulate token revocation
    mock_server.simulate_token_revocation(true);

    assert!(provider.wrap_key(&dek).is_err());
    assert!(provider.unwrap_key(&wrapped).is_err());
}
