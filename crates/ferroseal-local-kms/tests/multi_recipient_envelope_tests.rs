//! Comprehensive Integration Tests for Multi-Recipient Envelope Encryption.

use ferroseal_core::crypto::{derive_header_mac_key, CipherSuite};
use ferroseal_core::format::{ContainerHeader, SlotType};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor, SyncVerifier};
use ferroseal_local_kms::{
    format_public_key, format_secret_key, parse_public_key, parse_secret_key,
    MultiRecipientEnvelope,
};
use std::io::Cursor;

#[test]
fn test_multi_recipient_keygen_formatting_roundtrip() {
    let (sk, pk) = MultiRecipientEnvelope::generate_x25519_keypair();
    let sk_str = format_secret_key(&sk);
    let pk_str = format_public_key(&pk);

    assert!(sk_str.starts_with("epkg-sec:"));
    assert!(pk_str.starts_with("epkg-pub:"));

    let parsed_sk = parse_secret_key(&sk_str).expect("Failed to parse secret key");
    let parsed_pk = parse_public_key(&pk_str).expect("Failed to parse public key");

    assert_eq!(sk, parsed_sk);
    assert_eq!(pk, parsed_pk);
}

#[test]
fn test_multi_recipient_end_to_end_stream_encryption() {
    let plaintext_data: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();

    // 1. Setup 3 Recipients: Alice (Passphrase), Bob (X25519), Carol (X25519)
    let alice_passphrase = "AliceEnterpriseSecurePassphrase!2026";
    let (bob_sk, bob_pk) = MultiRecipientEnvelope::generate_x25519_keypair();
    let (carol_sk, carol_pk) = MultiRecipientEnvelope::generate_x25519_keypair();

    // 2. Generate random payload DEK and wrap for all recipients
    let dek = SecretKey::generate();
    let alice_slot =
        MultiRecipientEnvelope::wrap_for_passphrase(&dek, alice_passphrase, 16 * 1024, 1, 1)
            .expect("Failed to wrap for Alice");
    let bob_slot =
        MultiRecipientEnvelope::wrap_for_x25519(&dek, &bob_pk).expect("Failed to wrap for Bob");
    let carol_slot =
        MultiRecipientEnvelope::wrap_for_x25519(&dek, &carol_pk).expect("Failed to wrap for Carol");

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        64 * 1024,
        alice_slot.wrapped_dek.clone(),
        alice_slot.kdf_salt,
        16 * 1024,
        1,
        1,
    );
    header.set_recipients(vec![alice_slot, bob_slot, carol_slot]);

    // 3. Encrypt payload stream
    let mut encrypted_container = Vec::new();
    let bytes_encrypted = SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext_data),
        &mut encrypted_container,
        &dek,
        &mut header,
    )
    .expect("Stream encryption failed");
    assert_eq!(bytes_encrypted as usize, plaintext_data.len());

    // 4. Test Alice Decryption (Passphrase)
    {
        let unverified_header =
            ContainerHeader::read_from(&mut Cursor::new(&encrypted_container), None)
                .expect("Failed to parse container header");
        assert_eq!(unverified_header.recipients.len(), 3);
        assert_eq!(
            unverified_header.recipients[0].slot_type,
            SlotType::Passphrase
        );
        assert_eq!(unverified_header.recipients[1].slot_type, SlotType::X25519);
        assert_eq!(unverified_header.recipients[2].slot_type, SlotType::X25519);

        let recovered_dek = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            Some(alice_passphrase),
            None,
            None,
        )
        .expect("Alice unwrap failed");
        assert_eq!(dek, recovered_dek);

        let mut decrypted_out = Vec::new();
        let (hdr, dec_bytes) = SyncDecryptor::decrypt(
            &mut Cursor::new(&encrypted_container),
            &mut decrypted_out,
            &recovered_dek,
        )
        .expect("Alice decryption failed");
        assert_eq!(dec_bytes as usize, plaintext_data.len());
        assert_eq!(decrypted_out, plaintext_data);
        assert_eq!(hdr.file_id, header.file_id);
    }

    // 5. Test Bob Decryption (X25519 Secret Key)
    {
        let unverified_header =
            ContainerHeader::read_from(&mut Cursor::new(&encrypted_container), None)
                .expect("Failed to parse container header");
        let recovered_dek = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            None,
            Some(&bob_sk),
            None,
        )
        .expect("Bob unwrap failed");
        assert_eq!(dek, recovered_dek);

        let mut decrypted_out = Vec::new();
        let (_hdr, dec_bytes) = SyncDecryptor::decrypt(
            &mut Cursor::new(&encrypted_container),
            &mut decrypted_out,
            &recovered_dek,
        )
        .expect("Bob decryption failed");
        assert_eq!(dec_bytes as usize, plaintext_data.len());
        assert_eq!(decrypted_out, plaintext_data);
    }

    // 6. Test Carol Decryption (X25519 Secret Key)
    {
        let unverified_header =
            ContainerHeader::read_from(&mut Cursor::new(&encrypted_container), None)
                .expect("Failed to parse container header");
        let recovered_dek = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            None,
            Some(&carol_sk),
            None,
        )
        .expect("Carol unwrap failed");
        assert_eq!(dek, recovered_dek);

        let mut decrypted_out = Vec::new();
        let (_hdr, dec_bytes) = SyncDecryptor::decrypt(
            &mut Cursor::new(&encrypted_container),
            &mut decrypted_out,
            &recovered_dek,
        )
        .expect("Carol decryption failed");
        assert_eq!(dec_bytes as usize, plaintext_data.len());
        assert_eq!(decrypted_out, plaintext_data);
    }

    // 7. Test Eve (Unauthorized Key / Incorrect Passphrase)
    {
        let (eve_sk, _) = MultiRecipientEnvelope::generate_x25519_keypair();
        let unverified_header =
            ContainerHeader::read_from(&mut Cursor::new(&encrypted_container), None)
                .expect("Failed to parse container header");

        let eve_err = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            None,
            Some(&eve_sk),
            None,
        );
        assert!(eve_err.is_err());

        let wrong_pass_err = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            Some("WrongPassword123!"),
            None,
            None,
        );
        assert!(wrong_pass_err.is_err());
    }

    // 8. Test Non-Decrypting Verification with Each Recipient Key
    {
        let unverified_header =
            ContainerHeader::read_from(&mut Cursor::new(&encrypted_container), None)
                .expect("Failed to parse container header");

        let alice_dek = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            Some(alice_passphrase),
            None,
            None,
        )
        .unwrap();
        let report_alice = SyncVerifier::verify(&mut Cursor::new(&encrypted_container), &alice_dek)
            .expect("Alice verification failed");
        assert!(report_alice.valid);

        let bob_dek = MultiRecipientEnvelope::unwrap_from_header(
            &unverified_header,
            None,
            Some(&bob_sk),
            None,
        )
        .unwrap();
        let report_bob = SyncVerifier::verify(&mut Cursor::new(&encrypted_container), &bob_dek)
            .expect("Bob verification failed");
        assert!(report_bob.valid);
    }
}

#[test]
fn test_multi_recipient_header_mac_tampering_protection() {
    let dek = SecretKey::generate();
    let mac_key = derive_header_mac_key(&dek);

    let (_bob_sk, bob_pk) = MultiRecipientEnvelope::generate_x25519_keypair();
    let slot = MultiRecipientEnvelope::wrap_for_x25519(&dek, &bob_pk).unwrap();

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        64 * 1024,
        slot.wrapped_dek.clone(),
        slot.kdf_salt,
        1024,
        1,
        1,
    );
    header.set_recipients(vec![slot]);

    let serialized = header.serialize(&mac_key).expect("Serialization failed");

    // 1. Clean parse and MAC verification succeeds
    let valid_header =
        ContainerHeader::read_from(&mut Cursor::new(&serialized), Some(&mac_key)).unwrap();
    assert_eq!(valid_header.recipients.len(), 1);

    // 2. Tamper bit-flip inside recipient slot payload
    let mut tampered = serialized.clone();
    let last_byte = tampered.len() - 5;
    tampered[last_byte] ^= 0x01;

    let tamper_res = ContainerHeader::read_from(&mut Cursor::new(&tampered), Some(&mac_key));
    assert!(
        tamper_res.is_err(),
        "Tampered recipient slot must fail Header-MAC verification!"
    );
}
