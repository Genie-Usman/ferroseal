use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
use ferroseal_core::CipherSuite;
use ferroseal_kms_vault::{MockVaultTransit, VaultKmsProvider};
use ferroseal_local_kms::KmsProvider;
use std::io::Cursor;

#[test]
fn test_vault_kms_stream_encryption_roundtrip() {
    let mock_server = MockVaultTransit::new();
    let provider = VaultKmsProvider::mock("epkg-master-key", mock_server);

    let dek = SecretKey::generate();
    let wrapped_dek = provider.wrap_key(&dek).unwrap();
    assert!(wrapped_dek.starts_with(b"vault:v1:"));

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        wrapped_dek,
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );
    header.set_key_identifier(provider.key_identifier().unwrap());

    let plaintext = b"Confidential financial payload wrapped by HashiCorp Vault Transit!";
    let mut encrypted_container = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(plaintext),
        &mut encrypted_container,
        &dek,
        &mut header,
    )
    .unwrap();

    // Decrypt container
    let mut peek_buf = Cursor::new(&encrypted_container);
    let read_header = ContainerHeader::read_from(&mut peek_buf, None).unwrap();

    let recovered_dek = provider.unwrap_key(&read_header.wrapped_dek).unwrap();
    assert_eq!(dek, recovered_dek);

    let mut decrypted = Vec::new();
    let (_, dec_len) = SyncDecryptor::decrypt(
        &mut Cursor::new(&encrypted_container),
        &mut decrypted,
        &recovered_dek,
    )
    .unwrap();

    assert_eq!(dec_len, plaintext.len() as u64);
    assert_eq!(&decrypted, plaintext);
}
