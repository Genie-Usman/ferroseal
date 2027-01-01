use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
use ferroseal_core::CipherSuite;
use ferroseal_local_kms::{
    ContainerRotator, KeyfileProvider, KmsProvider, MockKeystoreProvider, PassphraseProvider,
};
use std::io::Cursor;
use tempfile::tempdir;

#[test]
fn test_multi_stage_key_rotation_preserves_chunk_bytes() {
    let dir = tempdir().unwrap();
    let keyfile_path = dir.path().join("rotation.key");

    // Providers
    let pass_provider =
        PassphraseProvider::new_with_fresh_salt("InitialSecretPass", 1024, 1, 1).unwrap();
    let keyfile_provider = KeyfileProvider::generate(&keyfile_path).unwrap();
    let mock_kms = MockKeystoreProvider::new();
    let keystore_provider = mock_kms.get_or_create("rotated-keystore-key");

    // 1. Initial encryption under PassphraseProvider
    let dek = SecretKey::generate();
    let wrapped_dek = pass_provider.wrap_key(&dek).unwrap();

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        wrapped_dek,
        pass_provider.salt,
        1024,
        1,
        1,
    );

    let original_payload = vec![0x99u8; 128 * 1024 + 55]; // ~128 KB multi-chunk
    let mut initial_epkg = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(&original_payload),
        &mut initial_epkg,
        &dek,
        &mut header,
    )
    .unwrap();

    // 2. Rotate 1: PassphraseProvider -> KeyfileProvider
    let mut rotated_1 = Vec::new();
    ContainerRotator::rotate(
        &mut Cursor::new(&initial_epkg),
        &mut rotated_1,
        &pass_provider,
        &keyfile_provider,
    )
    .unwrap();

    // Verify decryption with KeyfileProvider
    let mut dec_1 = Vec::new();
    let (_, len1) = SyncDecryptor::decrypt(&mut Cursor::new(&rotated_1), &mut dec_1, &dek).unwrap();
    assert_eq!(len1, original_payload.len() as u64);
    assert_eq!(dec_1, original_payload);

    // 3. Rotate 2: KeyfileProvider -> KeystoreProvider
    let mut rotated_2 = Vec::new();
    ContainerRotator::rotate(
        &mut Cursor::new(&rotated_1),
        &mut rotated_2,
        &keyfile_provider,
        &keystore_provider,
    )
    .unwrap();

    // Verify decryption with KeystoreProvider
    let mut dec_2 = Vec::new();
    let (_, len2) = SyncDecryptor::decrypt(&mut Cursor::new(&rotated_2), &mut dec_2, &dek).unwrap();
    assert_eq!(len2, original_payload.len() as u64);
    assert_eq!(dec_2, original_payload);
}

#[test]
fn test_rotation_failure_injection() {
    let pass_provider_1 = PassphraseProvider::new_with_fresh_salt("Pass1", 1024, 1, 1).unwrap();
    let pass_provider_2 = PassphraseProvider::new_with_fresh_salt("Pass2", 1024, 1, 1).unwrap();
    let wrong_pass_provider =
        PassphraseProvider::new_with_fresh_salt("WrongPass", 1024, 1, 1).unwrap();

    let dek = SecretKey::generate();
    let wrapped_dek = pass_provider_1.wrap_key(&dek).unwrap();

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        wrapped_dek,
        pass_provider_1.salt,
        1024,
        1,
        1,
    );

    let mut epkg_data = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(b"Secret payload"),
        &mut epkg_data,
        &dek,
        &mut header,
    )
    .unwrap();

    // Attempting rotation with incorrect old provider must fail
    let mut output = Vec::new();
    let err = ContainerRotator::rotate(
        &mut Cursor::new(&epkg_data),
        &mut output,
        &wrong_pass_provider,
        &pass_provider_2,
    );
    assert!(err.is_err());
}
