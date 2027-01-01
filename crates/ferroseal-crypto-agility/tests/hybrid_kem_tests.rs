use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
use ferroseal_core::CipherSuite;
use ferroseal_crypto_agility::{
    HybridKem, HybridPqcProvider, KemScheme, HYBRID_CT_LEN, HYBRID_PK_LEN, HYBRID_SK_LEN,
};
use ferroseal_local_kms::KmsProvider;
use std::io::Cursor;

#[test]
fn test_hybrid_kem_raw_scheme_roundtrip() {
    let (pk, sk) = HybridKem::generate_keypair();
    let pk_bytes = pk.to_bytes();
    let sk_bytes = sk.to_bytes();

    assert_eq!(pk_bytes.len(), HYBRID_PK_LEN);
    assert_eq!(sk_bytes.len(), HYBRID_SK_LEN);

    let kem = HybridKem;
    assert_eq!(kem.algorithm_name(), "x25519-ml-kem-768-hybrid");

    let (ct, ss_enc) = kem.encapsulate(&pk_bytes).unwrap();
    assert_eq!(ct.len(), HYBRID_CT_LEN);

    let ss_dec = kem.decapsulate(&sk_bytes, &ct).unwrap();
    assert_eq!(ss_enc, ss_dec);
}

#[test]
fn test_hybrid_pqc_stream_encryption_and_decryption_roundtrip() {
    let (pk, sk) = HybridKem::generate_keypair();

    let enc_provider = HybridPqcProvider::for_encryption(pk.clone());
    let dec_provider = HybridPqcProvider::for_decryption(pk, sk);

    let dek = SecretKey::generate();
    let wrapped_dek = enc_provider.wrap_key(&dek).unwrap();

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        wrapped_dek,
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );
    header.set_key_identifier(enc_provider.key_identifier().unwrap());

    let plaintext = b"Confidential enterprise payload protected by Hybrid X25519 + ML-KEM-768!";
    let mut encrypted_container = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(plaintext),
        &mut encrypted_container,
        &dek,
        &mut header,
    )
    .unwrap();

    // Decrypt container: peek header, unwrap DEK using dec_provider, decrypt stream
    let mut peek_buf = Cursor::new(&encrypted_container);
    let read_header = ContainerHeader::read_from(&mut peek_buf, None).unwrap();

    let recovered_dek = dec_provider.unwrap_key(&read_header.wrapped_dek).unwrap();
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

#[test]
fn test_wrong_hybrid_private_key_fails() {
    let (pk, _sk1) = HybridKem::generate_keypair();
    let (_pk2, sk2) = HybridKem::generate_keypair();

    let enc_provider = HybridPqcProvider::for_encryption(pk.clone());
    let wrong_dec_provider = HybridPqcProvider::for_decryption(pk, sk2);

    let dek = SecretKey::generate();
    let wrapped = enc_provider.wrap_key(&dek).unwrap();

    assert!(wrong_dec_provider.unwrap_key(&wrapped).is_err());
}
