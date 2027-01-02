//! Quorum Secret Sharing Engine, DEK wrapping, and break-glass recovery resolver.

use super::shamir::{interpolate_at_zero, Polynomial};
use super::share::RecoveryShare;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::format::{ContainerHeader, QuorumRecoverySlot};
use ferroseal_core::memory::SecretKey;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

const QUORUM_SLOT_NONCE: [u8; 12] = [0xBB; 12];
const QUORUM_SLOT_AAD: &[u8] = b"epkg-slot-quorum-v3";
const QUORUM_SLOT_INFO: &[u8] = b"epkg-quorum-slot-kek-v1";

/// Split a 32-byte secret into $N$ shares requiring any $M$ shares to reconstruct.
///
/// # Errors
/// Returns `CoreError::CryptoError` if $M < 2$, $N < M$, or $N > 255$.
pub fn split_secret(
    secret: &[u8; 32],
    slot_id: [u8; 16],
    threshold_m: u8,
    total_shares_n: u8,
) -> Result<Vec<RecoveryShare>> {
    if threshold_m < 2 {
        return Err(CoreError::CryptoError(
            "Threshold M must be at least 2 for Shamir secret sharing".into(),
        ));
    }
    if total_shares_n < threshold_m {
        return Err(CoreError::CryptoError(
            "Total shares N cannot be less than threshold M".into(),
        ));
    }

    let degree = (threshold_m - 1) as usize;
    let mut polynomials = Vec::with_capacity(32);
    let mut rng = OsRng;

    for &byte in secret {
        polynomials.push(Polynomial::random(degree, byte, &mut rng));
    }

    let mut shares = Vec::with_capacity(total_shares_n as usize);
    for x in 1..=total_shares_n {
        let mut payload = [0u8; 32];
        for (j, poly) in polynomials.iter().enumerate() {
            payload[j] = poly.eval(x);
        }

        shares.push(RecoveryShare {
            slot_id,
            index: x,
            threshold_m,
            total_shares_n,
            payload,
        });
    }

    Ok(shares)
}

/// Reconstruct a 32-byte secret from at least $M$ valid shares.
///
/// # Errors
/// Returns `CoreError::CryptoError` on insufficient shares, mismatched slot IDs, duplicate indices, or corrupted evaluation points.
pub fn reconstruct_secret(
    shares: &[RecoveryShare],
    expected_threshold: Option<u8>,
) -> Result<[u8; 32]> {
    if shares.is_empty() {
        return Err(CoreError::CryptoError(
            "No shares provided for secret reconstruction".into(),
        ));
    }

    let first_share = &shares[0];
    let slot_id = first_share.slot_id;
    let threshold_m = first_share.threshold_m;
    let total_shares_n = first_share.total_shares_n;

    if threshold_m < 2 || total_shares_n < threshold_m {
        return Err(CoreError::CryptoError(format!(
            "Invalid Shamir threshold parameters: M = {threshold_m}, N = {total_shares_n} (require 2 <= M <= N)"
        )));
    }

    if let Some(exp) = expected_threshold {
        if threshold_m != exp {
            return Err(CoreError::CryptoError(format!(
                "Share threshold mismatch: shares expect M = {threshold_m}, but container requires M = {exp}"
            )));
        }
    }

    if shares.len() < threshold_m as usize {
        return Err(CoreError::CryptoError(format!(
            "Insufficient shares for quorum: provided {} share(s), but threshold requires M = {}",
            shares.len(),
            threshold_m
        )));
    }

    // Validate EVERY provided share (including trailing shares beyond M): same pool,
    // valid index in 1..=N, and strictly distinct x-coordinates (never silently drop duplicates).
    let mut seen_indices = HashSet::with_capacity(shares.len());
    for s in shares {
        if s.slot_id != slot_id {
            return Err(CoreError::CryptoError(
                "Shares belong to different quorum slot IDs and cannot be combined".into(),
            ));
        }
        if s.threshold_m != threshold_m || s.total_shares_n != total_shares_n {
            return Err(CoreError::CryptoError(
                "Inconsistent threshold parameters across provided shares".into(),
            ));
        }
        if s.index == 0 || s.index > total_shares_n {
            return Err(CoreError::CryptoError(format!(
                "Share index {} out of valid range 1..={total_shares_n}",
                s.index
            )));
        }
        if !seen_indices.insert(s.index) {
            return Err(CoreError::CryptoError(format!(
                "Duplicate share index {} detected in quorum input",
                s.index
            )));
        }
    }

    let m = threshold_m as usize;
    let reconstruct_from = |subset: &[&RecoveryShare]| -> Result<Zeroizing<[u8; 32]>> {
        let mut secret = Zeroizing::new([0u8; 32]);
        let mut points = Zeroizing::new(Vec::with_capacity(subset.len()));
        for (byte_idx, out_byte) in secret.iter_mut().enumerate() {
            points.clear();
            for s in subset {
                points.push((s.index, s.payload[byte_idx]));
            }
            *out_byte = interpolate_at_zero(&points)?;
        }
        Ok(secret)
    };

    let primary_subset: Vec<&RecoveryShare> = shares[..m].iter().collect();
    let secret = reconstruct_from(&primary_subset)?;

    // Verify consistency of any extra shares beyond M so corrupted trailing shares cannot hide.
    for extra in &shares[m..] {
        let mut check_subset: Vec<&RecoveryShare> = shares[..m - 1].iter().collect();
        check_subset.push(extra);
        let alt_secret = reconstruct_from(&check_subset)?;
        if !bool::from(secret.as_slice().ct_eq(alt_secret.as_slice())) {
            return Err(CoreError::CryptoError(
                "Inconsistent or corrupted extra share detected during quorum reconstruction"
                    .into(),
            ));
        }
    }

    Ok(*secret)
}

/// Wrap a container DEK into a `QuorumRecoverySlot` using Shamir's Secret Sharing ($M$-of-$N$).
///
/// Returns the generated `QuorumRecoverySlot` and the $N$ distributed `RecoveryShare` items.
///
/// # Errors
/// Returns `CoreError::CryptoError` on encryption or HKDF derivation failure.
pub fn wrap_for_quorum(
    dek: &SecretKey,
    threshold_m: u8,
    total_shares_n: u8,
) -> Result<(QuorumRecoverySlot, Vec<RecoveryShare>)> {
    let mut slot_id = [0u8; 16];
    let mut ephemeral_salt = [0u8; 32];
    OsRng.fill_bytes(&mut slot_id);
    OsRng.fill_bytes(&mut ephemeral_salt);

    let mrk = SecretKey::generate();

    // Compute commitment hash = SHA256(MRK || slot_id)
    let mut hasher = Sha256::new();
    hasher.update(b"epkg-mrk-commitment-v1:");
    hasher.update(slot_id);
    hasher.update(mrk.as_bytes());
    let mut commitment_hash = [0u8; 32];
    commitment_hash.copy_from_slice(&hasher.finalize());

    // Derive KEK from MRK + ephemeral_salt
    let kek = derive_hkdf_kek(mrk.as_bytes(), &ephemeral_salt, QUORUM_SLOT_INFO)?;

    // Encrypt DEK under KEK
    let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
    let mut wrapped_dek = dek.as_bytes().to_vec();
    cipher.encrypt(&QUORUM_SLOT_NONCE, QUORUM_SLOT_AAD, &mut wrapped_dek)?;

    // Split MRK into N shares
    let shares = split_secret(mrk.as_bytes(), slot_id, threshold_m, total_shares_n)?;

    let slot = QuorumRecoverySlot {
        slot_id: slot_id.to_vec(),
        threshold_m: u32::from(threshold_m),
        total_shares_n: u32::from(total_shares_n),
        ephemeral_salt,
        wrapped_dek,
        commitment_hash,
    };

    Ok((slot, shares))
}

/// Reconstruct the MRK from shares, verify the commitment hash, and decrypt the DEK.
///
/// # Errors
/// Returns `CoreError::AuthFailure` on incorrect shares, corrupted slot, or commitment hash mismatch.
pub fn unwrap_from_quorum_slot(
    slot: &QuorumRecoverySlot,
    shares: &[RecoveryShare],
) -> Result<SecretKey> {
    let threshold_m = u8::try_from(slot.threshold_m).map_err(|_| CoreError::AuthFailure)?;
    let mut mrk_bytes =
        reconstruct_secret(shares, Some(threshold_m)).map_err(|_| CoreError::AuthFailure)?;

    // Verify commitment hash in constant time
    let mut hasher = Sha256::new();
    hasher.update(b"epkg-mrk-commitment-v1:");
    hasher.update(&slot.slot_id);
    hasher.update(mrk_bytes);
    let calculated_hash = hasher.finalize();

    if !bool::from(
        calculated_hash
            .as_slice()
            .ct_eq(slot.commitment_hash.as_slice()),
    ) {
        mrk_bytes.zeroize();
        return Err(CoreError::AuthFailure);
    }

    // Derive KEK
    let kek_result = derive_hkdf_kek(&mrk_bytes, &slot.ephemeral_salt, QUORUM_SLOT_INFO);
    mrk_bytes.zeroize();
    let kek = kek_result?;

    // Decrypt DEK
    let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
    let mut buffer = Zeroizing::new(slot.wrapped_dek.clone());
    cipher
        .decrypt(&QUORUM_SLOT_NONCE, QUORUM_SLOT_AAD, &mut buffer)
        .map_err(|_| CoreError::AuthFailure)?;

    if buffer.len() != 32 {
        return Err(CoreError::AuthFailure);
    }

    let mut dek_arr = Zeroizing::new([0u8; 32]);
    dek_arr.copy_from_slice(&buffer);
    Ok(SecretKey::new(*dek_arr))
}

/// Automatically find a matching `QuorumRecoverySlot` in a container header and unwrap the DEK using the provided shares.
///
/// # Errors
/// Returns `CoreError::AuthFailure` if no quorum slot matches or shares are invalid.
pub fn unwrap_from_header_with_shares(
    header: &ContainerHeader,
    shares: &[RecoveryShare],
) -> Result<SecretKey> {
    if shares.is_empty() || header.quorum_slots.is_empty() {
        return Err(CoreError::AuthFailure);
    }

    let share_slot_id = shares[0].slot_id;

    // 1. Try slot matching slot_id directly
    for slot in &header.quorum_slots {
        if slot.slot_id.as_slice() == share_slot_id.as_slice() {
            if let Ok(dek) = unwrap_from_quorum_slot(slot, shares) {
                return Ok(dek);
            }
        }
    }

    // 2. Fallback: try all quorum slots
    for slot in &header.quorum_slots {
        if let Ok(dek) = unwrap_from_quorum_slot(slot, shares) {
            return Ok(dek);
        }
    }

    Err(CoreError::AuthFailure)
}

fn derive_hkdf_kek(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey> {
    let mut prk_mac = HmacSha256::new_from_slice(salt)
        .map_err(|e| CoreError::CryptoError(format!("HKDF salt error: {e}")))?;
    prk_mac.update(ikm);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&prk_mac.finalize().into_bytes());

    let mut okm_mac = HmacSha256::new_from_slice(&*prk)
        .map_err(|e| CoreError::CryptoError(format!("HKDF expand error: {e}")))?;
    okm_mac.update(info);
    okm_mac.update(&[0x01]);
    let mut okm = Zeroizing::new([0u8; 32]);
    okm.copy_from_slice(&okm_mac.finalize().into_bytes());

    Ok(SecretKey::new(*okm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quorum_split_and_reconstruction_3_of_5() {
        let secret = [0x42u8; 32];
        let slot_id = [0x99u8; 16];
        let threshold = 3;
        let total = 5;

        let shares = split_secret(&secret, slot_id, threshold, total).unwrap();
        assert_eq!(shares.len(), 5);

        // Any 3 shares reconstruct
        let s_123 = vec![shares[0].clone(), shares[1].clone(), shares[2].clone()];
        assert_eq!(reconstruct_secret(&s_123, Some(3)).unwrap(), secret);

        let s_135 = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        assert_eq!(reconstruct_secret(&s_135, Some(3)).unwrap(), secret);

        let s_345 = vec![shares[2].clone(), shares[3].clone(), shares[4].clone()];
        assert_eq!(reconstruct_secret(&s_345, Some(3)).unwrap(), secret);

        // Any 2 shares fail
        let s_12 = vec![shares[0].clone(), shares[1].clone()];
        assert!(reconstruct_secret(&s_12, Some(3)).is_err());
    }

    #[test]
    fn test_quorum_wrap_and_unwrap_lifecycle() {
        let dek = SecretKey::generate();
        let (slot, shares) = wrap_for_quorum(&dek, 3, 5).unwrap();

        assert_eq!(slot.threshold_m, 3);
        assert_eq!(slot.total_shares_n, 5);
        assert_eq!(shares.len(), 5);

        // Reconstruct with shares 1, 3, 4
        let chosen_shares = vec![shares[0].clone(), shares[2].clone(), shares[3].clone()];
        let recovered_dek = unwrap_from_quorum_slot(&slot, &chosen_shares).unwrap();
        assert_eq!(dek, recovered_dek);

        // Insufficient shares (2 shares) fail
        let insufficient = vec![shares[0].clone(), shares[1].clone()];
        assert!(unwrap_from_quorum_slot(&slot, &insufficient).is_err());
    }

    #[test]
    fn test_reconstruct_rejects_degenerate_duplicate_and_corrupted_extra_shares() {
        let secret = [0x77u8; 32];
        let slot_id = [0x12u8; 16];
        let shares = split_secret(&secret, slot_id, 3, 5).unwrap();

        // Degenerate M=0 / M=1 / M>N
        let mut bad_m1 = shares[0].clone();
        bad_m1.threshold_m = 1;
        assert!(reconstruct_secret(&[bad_m1], None).is_err());

        let mut over_threshold = shares[0].clone();
        over_threshold.threshold_m = 4;
        over_threshold.total_shares_n = 3;
        assert!(reconstruct_secret(&[over_threshold], None).is_err());

        // Duplicate index even when >= M unique shares also exist must be rejected
        let dup_set = vec![
            shares[0].clone(),
            shares[1].clone(),
            shares[2].clone(),
            shares[0].clone(),
        ];
        assert!(reconstruct_secret(&dup_set, Some(3)).is_err());

        // Corrupted 4th trailing share beyond M=3 must be rejected
        let mut bad_extra = shares[3].clone();
        bad_extra.payload[0] ^= 0xFF;
        let bad_set = vec![
            shares[0].clone(),
            shares[1].clone(),
            shares[2].clone(),
            bad_extra,
        ];
        assert!(reconstruct_secret(&bad_set, Some(3)).is_err());

        // Valid 4-share overspecified set succeeds
        let good_set = vec![
            shares[0].clone(),
            shares[1].clone(),
            shares[2].clone(),
            shares[3].clone(),
        ];
        assert_eq!(reconstruct_secret(&good_set, Some(3)).unwrap(), secret);
    }
}
