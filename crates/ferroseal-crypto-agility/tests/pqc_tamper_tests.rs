use ferroseal_core::memory::SecretKey;
use ferroseal_crypto_agility::{HybridCiphertext, HybridKem, HybridPqcProvider, HYBRID_CT_LEN};
use ferroseal_local_kms::KmsProvider;

#[test]
fn test_pqc_ciphertext_tampering_fails_auth() {
    let (pk, sk) = HybridKem::generate_keypair();
    let (ct, _ss) = HybridKem::encapsulate_hybrid(&pk).unwrap();

    let ct_bytes = ct.to_bytes();

    // 1. Bit flip in classical X25519 ephemeral public key (byte 0..32)
    let mut tampered_x25519 = ct_bytes.clone();
    tampered_x25519[0] ^= 0x01;
    let parsed_ct1 = HybridCiphertext::from_bytes(&tampered_x25519).unwrap();
    let res1 = HybridKem::decapsulate_hybrid(&sk, &parsed_ct1).unwrap();
    // Tampered ephemeral key derives different shared secret
    assert_ne!(res1, _ss);

    // 2. Bit flip in post-quantum ML-KEM-768 ciphertext (byte 32..1120)
    let mut tampered_pqc = ct_bytes.clone();
    tampered_pqc[32] ^= 0x01;
    let parsed_ct2 = HybridCiphertext::from_bytes(&tampered_pqc).unwrap();
    let res2 = HybridKem::decapsulate_hybrid(&sk, &parsed_ct2);
    // ML-KEM-768 implicit rejection or failure
    if let Ok(derived) = res2 {
        assert_ne!(derived, _ss);
    }

    // 3. Truncated hybrid ciphertext
    let truncated = &ct_bytes[..HYBRID_CT_LEN - 10];
    assert!(HybridCiphertext::from_bytes(truncated).is_err());
}

#[test]
fn test_hybrid_pqc_wrapped_dek_tampering() {
    let (pk, sk) = HybridKem::generate_keypair();
    let enc_provider = HybridPqcProvider::for_encryption(pk.clone());
    let dec_provider = HybridPqcProvider::for_decryption(pk, sk);

    let dek = SecretKey::generate();
    let mut wrapped = enc_provider.wrap_key(&dek).unwrap();

    // Tamper with the wrapped DEK tag at the end
    let last = wrapped.len() - 1;
    wrapped[last] ^= 0x80;

    assert!(dec_provider.unwrap_key(&wrapped).is_err());
}
