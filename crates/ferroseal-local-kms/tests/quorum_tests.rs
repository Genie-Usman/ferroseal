//! Comprehensive Integration Tests for Shamir's Secret Sharing ($M$-of-$N$ Quorum) and Break-Glass Recovery.

use ferroseal_core::crypto::{derive_header_mac_key, CipherSuite};
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor, SyncVerifier};
use ferroseal_local_kms::quorum::{
    reconstruct_secret, split_secret, unwrap_from_header_with_shares, unwrap_from_quorum_slot,
    wrap_for_quorum, RecoveryShare,
};
use std::io::Cursor;

#[test]
fn test_quorum_all_m_combinations_succeed_and_m_minus_1_fail() {
    let secret = [0x5Au8; 32];
    let slot_id = [0x7Eu8; 16];
    let m = 3;
    let n = 5;

    let shares = split_secret(&secret, slot_id, m, n).expect("Splitting secret failed");
    assert_eq!(shares.len(), 5);

    // Test all 10 combinations of 3 shares (5 choose 3 = 10)
    let combinations_3 = [
        [0, 1, 2],
        [0, 1, 3],
        [0, 1, 4],
        [0, 2, 3],
        [0, 2, 4],
        [0, 3, 4],
        [1, 2, 3],
        [1, 2, 4],
        [1, 3, 4],
        [2, 3, 4],
    ];

    for idxs in &combinations_3 {
        let subset = vec![
            shares[idxs[0]].clone(),
            shares[idxs[1]].clone(),
            shares[idxs[2]].clone(),
        ];
        let reconstructed =
            reconstruct_secret(&subset, Some(m)).expect("Reconstruction of 3-of-5 failed");
        assert_eq!(
            reconstructed, secret,
            "Reconstructed secret mismatch for combination {:?}",
            idxs
        );
    }

    // Test all 10 combinations of 2 shares (5 choose 2 = 10) -> ALL must fail
    let combinations_2 = [
        [0, 1],
        [0, 2],
        [0, 3],
        [0, 4],
        [1, 2],
        [1, 3],
        [1, 4],
        [2, 3],
        [2, 4],
        [3, 4],
    ];

    for idxs in &combinations_2 {
        let subset = vec![shares[idxs[0]].clone(), shares[idxs[1]].clone()];
        let res = reconstruct_secret(&subset, Some(m));
        assert!(
            res.is_err(),
            "2 shares must fail threshold requirement of 3, but succeeded for {:?}",
            idxs
        );
    }
}

#[test]
fn test_quorum_duplicate_shares_rejected() {
    let secret = [0x42u8; 32];
    let slot_id = [0x11u8; 16];
    let shares = split_secret(&secret, slot_id, 3, 5).unwrap();

    // Pass share #0 twice + share #1 (total 3 items, but only 2 distinct coordinates)
    let duplicates = vec![shares[0].clone(), shares[0].clone(), shares[1].clone()];
    let res = reconstruct_secret(&duplicates, Some(3));
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("Duplicate"));
}

#[test]
fn test_quorum_corrupted_share_detected_by_checksum() {
    let secret = [0xFEu8; 32];
    let slot_id = [0x22u8; 16];
    let shares = split_secret(&secret, slot_id, 3, 5).unwrap();

    let armored = shares[0].to_armored_string();
    assert!(armored.starts_with("epkg-share1-"));

    // Corrupt one character in the payload
    let mut chars: Vec<char> = armored.chars().collect();
    let target = chars.len() - 15;
    chars[target] = if chars[target] == 'a' { 'b' } else { 'a' };
    let corrupted_armored: String = chars.into_iter().collect();

    let parse_res = RecoveryShare::parse_armored(&corrupted_armored);
    assert!(parse_res.is_err());
    assert!(parse_res
        .unwrap_err()
        .to_string()
        .contains("checksum mismatch"));
}

#[test]
fn test_quorum_end_to_end_container_break_glass_recovery() {
    let plaintext_data: Vec<u8> = (0..512 * 1024).map(|i| (i % 253) as u8).collect();

    // 1. Generate DEK and wrap for Quorum (3-of-5)
    let dek = SecretKey::generate();
    let (quorum_slot, shares) = wrap_for_quorum(&dek, 3, 5).expect("Quorum wrapping failed");
    assert_eq!(shares.len(), 5);

    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        64 * 1024,
        quorum_slot.wrapped_dek.clone(),
        [0x99; 16],
        1024,
        1,
        1,
    );
    header.add_quorum_slot(quorum_slot.clone());

    // 2. Encrypt streaming container
    let mut encrypted_container = Vec::new();
    let bytes_enc = SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext_data),
        &mut encrypted_container,
        &dek,
        &mut header,
    )
    .expect("Stream encryption failed");
    assert_eq!(bytes_enc as usize, plaintext_data.len());

    // 3. Read container header and perform Break-Glass Recovery using shares #1, #3, #5
    let unverified_header =
        ContainerHeader::read_from(&mut Cursor::new(&encrypted_container), None)
            .expect("Failed to read header");
    assert_eq!(unverified_header.quorum_slots.len(), 1);
    assert_eq!(unverified_header.quorum_slots[0].threshold_m, 3);
    assert_eq!(unverified_header.quorum_slots[0].total_shares_n, 5);

    let break_glass_shares = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];

    let recovered_dek = unwrap_from_header_with_shares(&unverified_header, &break_glass_shares)
        .expect("Break-glass DEK unwrap failed");
    assert_eq!(dek, recovered_dek);

    // 4. Decrypt payload with recovered DEK
    let mut decrypted = Vec::new();
    let (_, dec_bytes) = SyncDecryptor::decrypt(
        &mut Cursor::new(&encrypted_container),
        &mut decrypted,
        &recovered_dek,
    )
    .expect("Decryption failed");
    assert_eq!(dec_bytes as usize, plaintext_data.len());
    assert_eq!(decrypted, plaintext_data);

    // 5. Verify container without decrypting output
    let report = SyncVerifier::verify(&mut Cursor::new(&encrypted_container), &recovered_dek)
        .expect("Verification failed");
    assert!(report.valid);
    assert_eq!(report.total_chunks, 8); // 512 KB / 64 KB = 8 chunks

    // 6. Test with only 2 shares -> must fail
    let insufficient_shares = vec![shares[0].clone(), shares[1].clone()];
    let fail_res = unwrap_from_header_with_shares(&unverified_header, &insufficient_shares);
    assert!(fail_res.is_err());

    // 7. Test direct unwrap_from_quorum_slot
    let direct_dek =
        unwrap_from_quorum_slot(&unverified_header.quorum_slots[0], &break_glass_shares).unwrap();
    assert_eq!(dek, direct_dek);
}

#[test]
fn test_quorum_header_mac_tampering_protection() {
    let dek = SecretKey::generate();
    let mac_key = derive_header_mac_key(&dek);

    let (quorum_slot, _) = wrap_for_quorum(&dek, 2, 3).unwrap();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        64 * 1024,
        quorum_slot.wrapped_dek.clone(),
        [0x11; 16],
        1024,
        1,
        1,
    );
    header.add_quorum_slot(quorum_slot);

    let serialized = header.serialize(&mac_key).unwrap();

    // Tamper single bit in quorum slot within the header
    let mut tampered = serialized.clone();
    let target = tampered.len() - 8;
    tampered[target] ^= 0x01;

    let res = ContainerHeader::read_from(&mut Cursor::new(&tampered), Some(&mac_key));
    assert!(
        res.is_err(),
        "Tampered quorum slot must cause Header-MAC verification to fail!"
    );
}
