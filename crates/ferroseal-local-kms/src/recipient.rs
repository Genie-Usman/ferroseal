//! Multi-Recipient envelope encryption and slot management.
//!
//! Supports encrypting a single ephemeral DEK for multiple recipients across
//! Passphrase (Argon2id) and Asymmetric Public Key (X25519) slots.

use crate::argon::PassphraseProvider;
use crate::provider::KmsProvider;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::format::{ContainerHeader, RecipientSlot, SlotType};
use ferroseal_core::memory::SecretKey;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const X25519_SLOT_NONCE: [u8; 12] = [0xCC; 12];
const X25519_SLOT_AAD: &[u8] = b"epkg-slot-x25519-v3";
const X25519_SLOT_INFO: &[u8] = b"epkg-x25519-slot-kek-v1";

/// Legacy v0.1/v0.2 static nonce retained exclusively for backward-compatible unwrapping of 48-byte slots.
pub(crate) const LEGACY_PASSPHRASE_SLOT_NONCE: [u8; 12] = [0xAA; 12];
pub(crate) const PASSPHRASE_SLOT_AAD: &[u8] = b"epkg-slot-passphrase-v3";

/// Maximum number of passphrase recipient slots attempted per decrypt call (anti-DoS cap).
const MAX_PASSPHRASE_SLOTS_PER_HEADER: usize = 8;
/// Maximum cumulative Argon2id work (`sum(memory_kib * iterations)`) across all slots in one decrypt attempt.
const MAX_CUMULATIVE_ARGON2_WORK: u64 =
    (crate::argon::MAX_SECURITY_MEMORY_KIB as u64) * (crate::argon::MAX_SECURITY_ITERATIONS as u64);

/// Encode an X25519 public key as a formatted string `epkg-pub:<hex>`.
#[must_use]
pub fn format_public_key(pk: &[u8; 32]) -> String {
    format!("epkg-pub:{}", hex::encode(pk))
}

/// Encode an X25519 private secret key as a formatted string `epkg-sec:<hex>`.
#[must_use]
pub fn format_secret_key(sk: &[u8; 32]) -> String {
    format!("epkg-sec:{}", hex::encode(sk))
}

/// Parse an X25519 public key from a string (supports `epkg-pub:<hex>`, raw hex, or base64).
///
/// # Errors
/// Returns `CoreError::CryptoError` on invalid format or byte length.
pub fn parse_public_key(input: &str) -> Result<[u8; 32]> {
    let trimmed = input.trim();
    let hex_part = if let Some(stripped) = trimmed.strip_prefix("epkg-pub:") {
        stripped
    } else {
        trimmed
    };

    if let Ok(bytes) = hex::decode(hex_part) {
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }

    Err(CoreError::CryptoError(format!(
        "Invalid X25519 public key format: expected 32-byte hex string or 'epkg-pub:<hex>', got '{input}'"
    )))
}

/// Parse an X25519 secret key from a string (supports `epkg-sec:<hex>`, raw hex, or identity file).
///
/// # Errors
/// Returns `CoreError::CryptoError` on invalid format or byte length.
pub fn parse_secret_key(input: &str) -> Result<[u8; 32]> {
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let hex_part = if let Some(stripped) = trimmed.strip_prefix("epkg-sec:") {
            stripped
        } else {
            trimmed
        };

        if let Ok(bytes) = hex::decode(hex_part) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return Ok(arr);
            }
        }
    }

    Err(CoreError::CryptoError(
        "Invalid X25519 secret key format: expected 32-byte hex string or 'epkg-sec:<hex>'".into(),
    ))
}

/// Multi-recipient envelope builder and resolver.
pub struct MultiRecipientEnvelope;

impl MultiRecipientEnvelope {
    /// Generate a fresh X25519 keypair for recipient encryption.
    #[must_use]
    pub fn generate_x25519_keypair() -> ([u8; 32], [u8; 32]) {
        let sk = X25519StaticSecret::random_from_rng(OsRng);
        let pk = X25519PublicKey::from(&sk);
        (sk.to_bytes(), *pk.as_bytes())
    }

    /// Wrap a single DEK into a `RecipientSlot` for an asymmetric X25519 public key.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on encryption failure.
    #[allow(clippy::similar_names)]
    pub fn wrap_for_x25519(
        dek: &SecretKey,
        recipient_pk_bytes: &[u8; 32],
    ) -> Result<RecipientSlot> {
        let eph_sk = X25519StaticSecret::random_from_rng(OsRng);
        let eph_pk = X25519PublicKey::from(&eph_sk);

        let recipient_pk = X25519PublicKey::from(*recipient_pk_bytes);
        let ss = eph_sk.diffie_hellman(&recipient_pk);
        if !ss.was_contributory() {
            return Err(CoreError::CryptoError(
                "Rejecting non-contributory (low-order) X25519 recipient public key".into(),
            ));
        }

        // Derive KEK via HKDF-SHA256
        let mut salt = Vec::with_capacity(64);
        salt.extend_from_slice(eph_pk.as_bytes());
        salt.extend_from_slice(recipient_pk.as_bytes());

        let kek = Self::derive_hkdf_kek(ss.as_bytes(), &salt, X25519_SLOT_INFO)?;

        let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
        let mut wrapped_dek = dek.as_bytes().to_vec();
        cipher.encrypt(&X25519_SLOT_NONCE, X25519_SLOT_AAD, &mut wrapped_dek)?;

        // Compute recipient fingerprint
        let mut hasher = Sha256::new();
        hasher.update(b"x25519-recipient:");
        hasher.update(recipient_pk_bytes);
        let recipient_id = hasher.finalize()[..16].to_vec();

        Ok(RecipientSlot {
            recipient_id,
            slot_type: SlotType::X25519,
            ephemeral_pubkey: eph_pk.as_bytes().to_vec(),
            kdf_salt: [0u8; 16],
            wrapped_dek,
            extra_params: Vec::new(),
        })
    }

    /// Unwrap an asymmetric X25519 `RecipientSlot` using a recipient static secret key.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if secret key is incorrect or slot is corrupted.
    #[allow(clippy::similar_names)]
    pub fn unwrap_x25519(slot: &RecipientSlot, sk_bytes: &[u8; 32]) -> Result<SecretKey> {
        if slot.slot_type != SlotType::X25519 {
            return Err(CoreError::AuthFailure);
        }

        if slot.ephemeral_pubkey.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut eph_pk_arr = [0u8; 32];
        eph_pk_arr.copy_from_slice(&slot.ephemeral_pubkey);
        let eph_pk = X25519PublicKey::from(eph_pk_arr);

        let my_sk = X25519StaticSecret::from(*sk_bytes);
        let my_pk = X25519PublicKey::from(&my_sk);
        let ss = my_sk.diffie_hellman(&eph_pk);
        if !ss.was_contributory() {
            return Err(CoreError::AuthFailure);
        }

        let mut salt = Vec::with_capacity(64);
        salt.extend_from_slice(eph_pk.as_bytes());
        salt.extend_from_slice(my_pk.as_bytes());

        let kek = Self::derive_hkdf_kek(ss.as_bytes(), &salt, X25519_SLOT_INFO)?;

        let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
        let mut buffer = Zeroizing::new(slot.wrapped_dek.clone());
        cipher.decrypt(&X25519_SLOT_NONCE, X25519_SLOT_AAD, &mut buffer)?;

        if buffer.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&buffer);
        Ok(SecretKey::new(*key))
    }

    /// Wrap a single DEK into a `RecipientSlot` for a passphrase using Argon2id.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on Argon2id failure.
    pub fn wrap_for_passphrase(
        dek: &SecretKey,
        passphrase: &str,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<RecipientSlot> {
        let mut kdf_salt = [0u8; 16];
        OsRng.fill_bytes(&mut kdf_salt);

        let kek = PassphraseProvider::derive_kek(
            passphrase,
            &kdf_salt,
            memory_kib,
            iterations,
            parallelism,
        )?;

        let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);

        let mut ct = Zeroizing::new(dek.as_bytes().to_vec());
        cipher.encrypt(&nonce, PASSPHRASE_SLOT_AAD, &mut ct)?;

        let mut wrapped_dek = Vec::with_capacity(12 + ct.len());
        wrapped_dek.extend_from_slice(&nonce);
        wrapped_dek.extend_from_slice(&ct);

        let mut hasher = Sha256::new();
        hasher.update(b"passphrase-recipient:");
        hasher.update(kdf_salt);
        let recipient_id = hasher.finalize()[..16].to_vec();

        let mut extra_params = Vec::with_capacity(12);
        extra_params.extend_from_slice(&memory_kib.to_le_bytes());
        extra_params.extend_from_slice(&iterations.to_le_bytes());
        extra_params.extend_from_slice(&parallelism.to_le_bytes());

        Ok(RecipientSlot {
            recipient_id,
            slot_type: SlotType::Passphrase,
            ephemeral_pubkey: Vec::new(),
            kdf_salt,
            wrapped_dek,
            extra_params,
        })
    }

    fn extract_slot_kdf_params(slot: &RecipientSlot) -> (u32, u32, u32) {
        if slot.extra_params.len() >= 12 {
            let mut m_bytes = [0u8; 4];
            let mut i_bytes = [0u8; 4];
            let mut p_bytes = [0u8; 4];
            m_bytes.copy_from_slice(&slot.extra_params[0..4]);
            i_bytes.copy_from_slice(&slot.extra_params[4..8]);
            p_bytes.copy_from_slice(&slot.extra_params[8..12]);
            (
                u32::from_le_bytes(m_bytes),
                u32::from_le_bytes(i_bytes),
                u32::from_le_bytes(p_bytes),
            )
        } else {
            (64 * 1024, 3, 4)
        }
    }

    /// Unwrap a passphrase `RecipientSlot` using Argon2id.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` on incorrect passphrase or slot tampering.
    pub fn unwrap_passphrase(slot: &RecipientSlot, passphrase: &str) -> Result<SecretKey> {
        if slot.slot_type != SlotType::Passphrase {
            return Err(CoreError::AuthFailure);
        }

        let (memory_kib, iterations, parallelism) = Self::extract_slot_kdf_params(slot);

        let kek = PassphraseProvider::derive_kek(
            passphrase,
            &slot.kdf_salt,
            memory_kib,
            iterations,
            parallelism,
        )?;

        // Reuse the derived KEK across current (60B nonce-prefixed) and legacy (48B) formats
        // without running Argon2id a second time on wrong passphrases.
        PassphraseProvider::unwrap_with_kek(&kek, &slot.wrapped_dek)
    }

    /// Automatically search all slots in a container header and unwrap the DEK using the first matching key material.
    ///
    /// Enforces a strict cap on passphrase slots and cumulative Argon2id work per attempt to
    /// defend against multi-slot Argon2id CPU/memory amplification `DoS` before Header-MAC verification.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if no slot could be unlocked or KDF budget is exceeded.
    pub fn unwrap_from_header(
        header: &ContainerHeader,
        passphrase: Option<&str>,
        secret_key: Option<&[u8; 32]>,
        shares: Option<&[crate::quorum::RecoveryShare]>,
    ) -> Result<SecretKey> {
        // 1. Try Asymmetric Private Key across all X25519 slots
        if let Some(sk) = secret_key {
            for slot in &header.recipients {
                if slot.slot_type == SlotType::X25519 {
                    if let Ok(dek) = Self::unwrap_x25519(slot, sk) {
                        return Ok(dek);
                    }
                }
            }
        }

        // 2. Try Quorum Recovery Shares across Quorum Recovery slots
        if let Some(sh) = shares {
            if let Ok(dek) = crate::quorum::unwrap_from_header_with_shares(header, sh) {
                return Ok(dek);
            }
        }

        // 3. Try Passphrase across Passphrase slots (bounded by slot count & cumulative KDF work budget)
        if let Some(pass) = passphrase {
            let mut tried_legacy_pair = false;
            let mut attempted_slots = 0usize;
            let mut cumulative_work: u64 = 0;

            for slot in &header.recipients {
                if slot.slot_type == SlotType::Passphrase {
                    if attempted_slots >= MAX_PASSPHRASE_SLOTS_PER_HEADER {
                        return Err(CoreError::AuthFailure);
                    }
                    let (mem, iter, par) = Self::extract_slot_kdf_params(slot);
                    if PassphraseProvider::validate_kdf_params(mem, iter, par).is_err() {
                        continue;
                    }
                    let slot_work = u64::from(mem).saturating_mul(u64::from(iter));
                    cumulative_work = cumulative_work.saturating_add(slot_work);
                    if cumulative_work > MAX_CUMULATIVE_ARGON2_WORK {
                        return Err(CoreError::AuthFailure);
                    }
                    attempted_slots += 1;

                    if slot.kdf_salt == header.kdf_salt && slot.wrapped_dek == header.wrapped_dek {
                        tried_legacy_pair = true;
                    }
                    if let Ok(dek) = Self::unwrap_passphrase(slot, pass) {
                        return Ok(dek);
                    }
                }
            }

            // Fallback for legacy single-slot container (skip if empty, already attempted, or over budget)
            if !header.wrapped_dek.is_empty()
                && !tried_legacy_pair
                && attempted_slots < MAX_PASSPHRASE_SLOTS_PER_HEADER
                && PassphraseProvider::validate_kdf_params(
                    header.kdf_memory_kib,
                    header.kdf_iterations,
                    header.kdf_parallelism,
                )
                .is_ok()
            {
                let legacy_work = u64::from(header.kdf_memory_kib)
                    .saturating_mul(u64::from(header.kdf_iterations));
                if cumulative_work.saturating_add(legacy_work) <= MAX_CUMULATIVE_ARGON2_WORK {
                    if let Ok(legacy_provider) = crate::argon::PassphraseProvider::new(
                        pass,
                        header.kdf_salt,
                        header.kdf_memory_kib,
                        header.kdf_iterations,
                        header.kdf_parallelism,
                    ) {
                        if let Ok(dek) = legacy_provider.unwrap_key(&header.wrapped_dek) {
                            return Ok(dek);
                        }
                    }
                }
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_key_formatting_roundtrip() {
        let (sk, pk) = MultiRecipientEnvelope::generate_x25519_keypair();
        let pk_str = format_public_key(&pk);
        let sk_str = format_secret_key(&sk);

        assert!(pk_str.starts_with("epkg-pub:"));
        assert!(sk_str.starts_with("epkg-sec:"));

        let parsed_pk = parse_public_key(&pk_str).unwrap();
        let parsed_sk = parse_secret_key(&sk_str).unwrap();

        assert_eq!(pk, parsed_pk);
        assert_eq!(sk, parsed_sk);
    }

    #[test]
    #[allow(clippy::similar_names)]
    fn test_multi_recipient_envelope_roundtrip() {
        let dek = SecretKey::generate();

        // 3 Recipients: Alice (Passphrase), Bob (X25519 Key), Carol (X25519 Key)
        let alice_pass = "AliceSecretPassphrase123!";
        let (bob_sk, bob_pk) = MultiRecipientEnvelope::generate_x25519_keypair();
        let (carol_sk, carol_pk) = MultiRecipientEnvelope::generate_x25519_keypair();

        let alice_slot =
            MultiRecipientEnvelope::wrap_for_passphrase(&dek, alice_pass, 1024, 1, 1).unwrap();
        let bob_slot = MultiRecipientEnvelope::wrap_for_x25519(&dek, &bob_pk).unwrap();
        let carol_slot = MultiRecipientEnvelope::wrap_for_x25519(&dek, &carol_pk).unwrap();

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            64 * 1024,
            alice_slot.wrapped_dek.clone(),
            alice_slot.kdf_salt,
            1024,
            1,
            1,
        );
        header.set_recipients(vec![alice_slot, bob_slot, carol_slot]);

        // Assert Alice can unwrap
        let recovered_alice =
            MultiRecipientEnvelope::unwrap_from_header(&header, Some(alice_pass), None, None)
                .unwrap();
        assert_eq!(dek, recovered_alice);

        // Assert Bob can unwrap
        let recovered_bob =
            MultiRecipientEnvelope::unwrap_from_header(&header, None, Some(&bob_sk), None).unwrap();
        assert_eq!(dek, recovered_bob);

        // Assert Carol can unwrap
        let recovered_carol =
            MultiRecipientEnvelope::unwrap_from_header(&header, None, Some(&carol_sk), None)
                .unwrap();
        assert_eq!(dek, recovered_carol);

        // Assert an unrelated key fails
        let (eve_sk, _) = MultiRecipientEnvelope::generate_x25519_keypair();
        let eve_err =
            MultiRecipientEnvelope::unwrap_from_header(&header, None, Some(&eve_sk), None);
        assert!(eve_err.is_err());
    }

    #[test]
    fn test_passphrase_slot_cap_limits_argon2_amplification() {
        let dek = SecretKey::generate();
        let mut slots = Vec::new();
        // 8 decoy slots with wrong passphrases followed by 1 valid slot at index 8 (9th slot)
        for i in 0..MAX_PASSPHRASE_SLOTS_PER_HEADER {
            slots.push(
                MultiRecipientEnvelope::wrap_for_passphrase(&dek, &format!("decoy-{i}"), 64, 1, 1)
                    .unwrap(),
            );
        }
        slots.push(
            MultiRecipientEnvelope::wrap_for_passphrase(&dek, "real-pass", 64, 1, 1).unwrap(),
        );

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            64 * 1024,
            Vec::new(),
            [0u8; 16],
            64,
            1,
            1,
        );
        header.set_recipients(slots);

        // 9th slot must not be evaluated once MAX_PASSPHRASE_SLOTS_PER_HEADER is reached
        assert!(
            MultiRecipientEnvelope::unwrap_from_header(&header, Some("real-pass"), None, None)
                .is_err()
        );
    }
}
