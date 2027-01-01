use ferroseal_core::memory::SecretKey;
use ferroseal_local_kms::{KeyfileProvider, KmsProvider, MockKeystoreProvider, PassphraseProvider};
use tempfile::tempdir;

#[test]
fn test_passphrase_provider_lifecycle() {
    let provider =
        PassphraseProvider::new_with_fresh_salt("SecurePassphrase123!", 1024, 1, 1).unwrap();

    assert_eq!(provider.provider_id(), "passphrase-argon2id");
    assert!(provider.key_identifier().is_some());

    let dek = SecretKey::generate();
    let wrapped = provider.wrap_key(&dek).unwrap();
    assert_eq!(wrapped.len(), 12 + 32 + 16);

    let unwrapped = provider.unwrap_key(&wrapped).unwrap();
    assert_eq!(dek, unwrapped);

    // Verify wrong passphrase rejection
    let wrong = PassphraseProvider::new(
        "IncorrectPassword!",
        provider.salt,
        provider.memory_kib,
        provider.iterations,
        provider.parallelism,
    )
    .unwrap();

    assert!(wrong.unwrap_key(&wrapped).is_err());
}

#[test]
fn test_keyfile_provider_lifecycle() {
    let dir = tempdir().unwrap();
    let keyfile_path = dir.path().join("test_master.key");

    let provider = KeyfileProvider::generate(&keyfile_path).unwrap();
    assert!(keyfile_path.exists());
    assert_eq!(provider.provider_id(), "local-keyfile");

    let loaded = KeyfileProvider::load(&keyfile_path, false).unwrap();
    assert_eq!(
        provider.fingerprint().unwrap(),
        loaded.fingerprint().unwrap()
    );

    let dek = SecretKey::generate();
    let wrapped = provider.wrap_key(&dek).unwrap();
    let unwrapped = loaded.unwrap_key(&wrapped).unwrap();
    assert_eq!(dek, unwrapped);
}

#[test]
fn test_keystore_provider_lifecycle() {
    let mock_kms = MockKeystoreProvider::new();
    let provider1 = mock_kms.get_or_create("service-key-01");
    let provider2 = mock_kms.get_or_create("service-key-01");

    assert_eq!(provider1.provider_id(), "os-keystore");
    assert_eq!(
        provider1.fingerprint().unwrap(),
        provider2.fingerprint().unwrap()
    );

    let dek = SecretKey::generate();
    let wrapped = provider1.wrap_key(&dek).unwrap();
    let unwrapped = provider2.unwrap_key(&wrapped).unwrap();
    assert_eq!(dek, unwrapped);

    let other_key_provider = mock_kms.get_or_create("service-key-02");
    assert!(other_key_provider.unwrap_key(&wrapped).is_err());
}
