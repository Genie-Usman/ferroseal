//! Offline Hybrid Post-Quantum Key Encapsulation (X25519 + ML-KEM-768 / FIPS 203).
//!
//! Provides defense-in-depth against both classical and quantum computing adversaries by
//! combining elliptic-curve Diffie-Hellman (X25519) with lattice-based cryptography (ML-KEM-768)
//! via HKDF-SHA256.

use super::traits::KemScheme;
use ferroseal_core::crypto::{create_cipher, CipherSuite};
use ferroseal_core::error::{CoreError, Result};
use ferroseal_core::format::{ContainerHeader, RecipientSlot, SlotType};
use ferroseal_core::memory::SecretKey;
use ferroseal_local_kms::KmsProvider;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

const HYBRID_KEM_INFO: &[u8] = b"epkg-hybrid-pqc-kem-v1";
const HYBRID_DEK_WRAP_AAD: &[u8] = b"epkg-hybrid-dek-wrap-v3";
const HYBRID_DEK_WRAP_NONCE: [u8; 12] = [0xBB; 12];

/// ML-KEM-768 public key size in bytes.
pub const ML_KEM_768_PK_LEN: usize = 1184;
/// ML-KEM-768 secret key size in bytes.
pub const ML_KEM_768_SK_LEN: usize = 2400;
/// ML-KEM-768 ciphertext size in bytes.
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// Total hybrid public key length (32 + 1184 = 1216 bytes).
pub const HYBRID_PK_LEN: usize = 32 + ML_KEM_768_PK_LEN;
/// Total hybrid secret key length (32 + 2400 = 2432 bytes).
pub const HYBRID_SK_LEN: usize = 32 + ML_KEM_768_SK_LEN;
/// Total hybrid ciphertext length (32 + 1088 = 1120 bytes).
pub const HYBRID_CT_LEN: usize = 32 + ML_KEM_768_CT_LEN;

/// ML-KEM modulus $q = 3329$ (FIPS 203).
const ML_KEM_MODULUS_Q: u16 = 3329;
/// Byte length of the encoded polynomial vector $\hat{t}$ in an ML-KEM-768 encapsulation key ($384 \times 3 = 1152$).
const ML_KEM_768_T_HAT_LEN: usize = 384 * 3;

/// Enforce the FIPS 203 §7.2 encapsulation key modulus check.
///
/// Rejects any ML-KEM-768 public key whose length is not 1184 bytes or whose
/// 12-bit encoded coefficients in $\hat{t}$ are $\ge 3329$. This defends against
/// `ml-kem 0.2.3`'s silent `% 3329` reduction during decoding, preventing key-aliasing
/// attacks that break `MAL-BIND-K-PK`.
fn validate_ml_kem_768_ek(ek_bytes: &[u8]) -> Result<()> {
    if ek_bytes.len() != ML_KEM_768_PK_LEN {
        return Err(CoreError::CryptoError(format!(
            "Invalid ML-KEM-768 public key length: expected {ML_KEM_768_PK_LEN}, got {}",
            ek_bytes.len()
        )));
    }

    for chunk in ek_bytes[..ML_KEM_768_T_HAT_LEN].as_chunks::<3>().0 {
        let c0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
        let c1 = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        if c0 >= ML_KEM_MODULUS_Q || c1 >= ML_KEM_MODULUS_Q {
            return Err(CoreError::CryptoError(
                "Invalid ML-KEM-768 public key: coefficient >= 3329 (fails FIPS 203 §7.2 modulus check)"
                    .into(),
            ));
        }
    }

    Ok(())
}

/// Hybrid public key containing both X25519 and ML-KEM-768 components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    /// Classical X25519 public key (32 bytes).
    pub x25519_pk: [u8; 32],
    /// Post-quantum ML-KEM-768 public key (1184 bytes).
    pub ml_kem_pk: Vec<u8>,
}

impl HybridPublicKey {
    /// Serialize the hybrid public key to raw bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PK_LEN);
        out.extend_from_slice(&self.x25519_pk);
        out.extend_from_slice(&self.ml_kem_pk);
        out
    }

    /// Parse a hybrid public key from raw bytes.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if byte length is invalid.
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        if slice.len() != HYBRID_PK_LEN {
            return Err(CoreError::CryptoError(format!(
                "Invalid hybrid public key length: expected {HYBRID_PK_LEN}, got {}",
                slice.len()
            )));
        }

        let mut x25519_pk = [0u8; 32];
        x25519_pk.copy_from_slice(&slice[..32]);
        let ml_kem_pk = slice[32..].to_vec();
        validate_ml_kem_768_ek(&ml_kem_pk)?;

        Ok(Self {
            x25519_pk,
            ml_kem_pk,
        })
    }
}

/// Hybrid secret key containing both X25519 and ML-KEM-768 private keys.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridSecretKey {
    /// Classical X25519 static secret (32 bytes).
    pub x25519_sk: [u8; 32],
    /// Post-quantum ML-KEM-768 decapsulation key (2400 bytes).
    pub ml_kem_sk: Vec<u8>,
}

impl HybridSecretKey {
    /// Serialize the hybrid secret key to zeroizing raw bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(HYBRID_SK_LEN));
        out.extend_from_slice(&self.x25519_sk);
        out.extend_from_slice(&self.ml_kem_sk);
        out
    }

    /// Parse a hybrid secret key from raw bytes.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if byte length is invalid.
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        if slice.len() != HYBRID_SK_LEN {
            return Err(CoreError::CryptoError(format!(
                "Invalid hybrid secret key length: expected {HYBRID_SK_LEN}, got {}",
                slice.len()
            )));
        }

        let mut x25519_sk = [0u8; 32];
        x25519_sk.copy_from_slice(&slice[..32]);
        let ml_kem_sk = slice[32..].to_vec();

        Ok(Self {
            x25519_sk,
            ml_kem_sk,
        })
    }
}

/// Hybrid ciphertext containing both ephemeral X25519 public key and ML-KEM-768 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridCiphertext {
    /// Ephemeral X25519 public key (32 bytes).
    pub x25519_ephemeral_pk: [u8; 32],
    /// ML-KEM-768 ciphertext (1088 bytes).
    pub ml_kem_ciphertext: Vec<u8>,
}

impl HybridCiphertext {
    /// Serialize the hybrid ciphertext to raw bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_CT_LEN);
        out.extend_from_slice(&self.x25519_ephemeral_pk);
        out.extend_from_slice(&self.ml_kem_ciphertext);
        out
    }

    /// Parse hybrid ciphertext from raw bytes.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` if byte length is invalid.
    pub fn from_bytes(slice: &[u8]) -> Result<Self> {
        if slice.len() != HYBRID_CT_LEN {
            return Err(CoreError::CryptoError(format!(
                "Invalid hybrid ciphertext length: expected {HYBRID_CT_LEN}, got {}",
                slice.len()
            )));
        }

        let mut x25519_ephemeral_pk = [0u8; 32];
        x25519_ephemeral_pk.copy_from_slice(&slice[..32]);
        let ml_kem_ciphertext = slice[32..].to_vec();

        Ok(Self {
            x25519_ephemeral_pk,
            ml_kem_ciphertext,
        })
    }
}

/// Hybrid Post-Quantum Key Encapsulation Mechanism combining X25519 and ML-KEM-768.
pub struct HybridKem;

impl HybridKem {
    /// Generate a fresh hybrid keypair (X25519 + ML-KEM-768).
    #[must_use]
    #[allow(clippy::similar_names)]
    pub fn generate_keypair() -> (HybridPublicKey, HybridSecretKey) {
        let mut rng = OsRng;

        // 1. Classical X25519 keypair
        let x25519_sk = X25519StaticSecret::random_from_rng(rng);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);

        // 2. Post-quantum ML-KEM-768 keypair
        let (ml_kem_dk, ml_kem_ek) = MlKem768::generate(&mut rng);

        let pk = HybridPublicKey {
            x25519_pk: *x25519_pk.as_bytes(),
            ml_kem_pk: ml_kem_ek.as_bytes().to_vec(),
        };

        let sk = HybridSecretKey {
            x25519_sk: x25519_sk.to_bytes(),
            ml_kem_sk: ml_kem_dk.as_bytes().to_vec(),
        };

        (pk, sk)
    }

    /// Encapsulate a shared secret against a recipient's hybrid public key.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on invalid recipient key or encapsulation failure.
    #[allow(clippy::similar_names)]
    pub fn encapsulate_hybrid(
        recipient_pk: &HybridPublicKey,
    ) -> Result<(HybridCiphertext, SecretKey)> {
        let mut rng = OsRng;

        // 1. Classical X25519 Ephemeral Key Exchange
        let eph_sk = X25519StaticSecret::random_from_rng(rng);
        let eph_pk = X25519PublicKey::from(&eph_sk);
        let recipient_x25519_pk = X25519PublicKey::from(recipient_pk.x25519_pk);
        let ss_classical = eph_sk.diffie_hellman(&recipient_x25519_pk);
        if !ss_classical.was_contributory() {
            return Err(CoreError::CryptoError(
                "Rejecting non-contributory (low-order) X25519 recipient public key".into(),
            ));
        }

        // 2. Post-quantum ML-KEM-768 Encapsulation (with strict FIPS 203 §7.2 modulus check)
        validate_ml_kem_768_ek(&recipient_pk.ml_kem_pk)?;
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(
            recipient_pk.ml_kem_pk.as_slice().try_into().map_err(|_| {
                CoreError::CryptoError("Invalid ML-KEM-768 public key length".into())
            })?,
        );

        let (ct_pqc, ss_pqc) = ek
            .encapsulate(&mut rng)
            .map_err(|()| CoreError::CryptoError("ML-KEM-768 encapsulation failed".into()))?;

        let hybrid_ct = HybridCiphertext {
            x25519_ephemeral_pk: *eph_pk.as_bytes(),
            ml_kem_ciphertext: ct_pqc.as_slice().to_vec(),
        };

        // 3. HKDF-SHA256 Shared Secret Combination (binds ciphertext + recipient static X25519 PK + ML-KEM-768 PK)
        let mut salt = Vec::with_capacity(HYBRID_CT_LEN + HYBRID_PK_LEN);
        salt.extend_from_slice(&hybrid_ct.to_bytes());
        salt.extend_from_slice(&recipient_pk.x25519_pk);
        salt.extend_from_slice(&recipient_pk.ml_kem_pk);
        let shared_kek = Self::combine_secrets(ss_classical.as_bytes(), ss_pqc.as_slice(), &salt)?;

        Ok((hybrid_ct, shared_kek))
    }

    /// Decapsulate a shared secret using the recipient's hybrid secret key.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` or `CoreError::CryptoError` on decapsulation failure.
    #[allow(clippy::similar_names)]
    pub fn decapsulate_hybrid(
        recipient_sk: &HybridSecretKey,
        ciphertext: &HybridCiphertext,
    ) -> Result<SecretKey> {
        // 1. Classical X25519 Diffie-Hellman
        let sk_classical = X25519StaticSecret::from(recipient_sk.x25519_sk);
        let pk_classical = X25519PublicKey::from(&sk_classical);
        let eph_pk = X25519PublicKey::from(ciphertext.x25519_ephemeral_pk);
        let ss_classical = sk_classical.diffie_hellman(&eph_pk);
        if !ss_classical.was_contributory() {
            return Err(CoreError::AuthFailure);
        }

        // 2. Post-quantum ML-KEM-768 Decapsulation
        if recipient_sk.ml_kem_sk.len() != ML_KEM_768_SK_LEN {
            return Err(CoreError::CryptoError(
                "Invalid ML-KEM-768 secret key length".into(),
            ));
        }
        // FIPS 203 decapsulation key layout: dk_PKE (1152) || ek (1184) || H(ek) (32) || z (32)
        let embedded_ek =
            &recipient_sk.ml_kem_sk[ML_KEM_768_T_HAT_LEN..ML_KEM_768_T_HAT_LEN + ML_KEM_768_PK_LEN];
        validate_ml_kem_768_ek(embedded_ek)?;

        let dk = DecapsulationKey::<MlKem768Params>::from_bytes(
            recipient_sk.ml_kem_sk.as_slice().try_into().map_err(|_| {
                CoreError::CryptoError("Invalid ML-KEM-768 secret key length".into())
            })?,
        );

        let ct_arr = ciphertext
            .ml_kem_ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::CryptoError("Invalid ML-KEM-768 ciphertext length".into()))?;

        let ss_pqc = dk
            .decapsulate(ct_arr)
            .map_err(|()| CoreError::AuthFailure)?;

        // 3. HKDF-SHA256 Combination (binds ciphertext + recipient static X25519 PK + ML-KEM-768 PK)
        let ek_bytes = dk.encapsulation_key().as_bytes();
        let mut salt = Vec::with_capacity(HYBRID_CT_LEN + HYBRID_PK_LEN);
        salt.extend_from_slice(&ciphertext.to_bytes());
        salt.extend_from_slice(pk_classical.as_bytes());
        salt.extend_from_slice(ek_bytes.as_slice());
        Self::combine_secrets(ss_classical.as_bytes(), ss_pqc.as_slice(), &salt)
    }

    /// Combine classical and post-quantum shared secrets via HKDF-SHA256.
    fn combine_secrets(ss_classical: &[u8], ss_pqc: &[u8], salt: &[u8]) -> Result<SecretKey> {
        // IKM = ss_classical || ss_pqc
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(ss_classical);
        ikm.extend_from_slice(ss_pqc);

        // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
        let mut mac = HmacSha256::new_from_slice(salt)
            .map_err(|e| CoreError::CryptoError(format!("HKDF initialization error: {e}")))?;
        mac.update(&ikm);
        let mut prk = Zeroizing::new([0u8; 32]);
        prk.copy_from_slice(&mac.finalize().into_bytes());

        // HKDF-Expand: OKM = HMAC-SHA256(PRK, info || 0x01)
        let mut expand_mac = HmacSha256::new_from_slice(&*prk)
            .map_err(|e| CoreError::CryptoError(format!("HKDF expand error: {e}")))?;
        expand_mac.update(HYBRID_KEM_INFO);
        expand_mac.update(&[0x01]);
        let mut okm = Zeroizing::new([0u8; 32]);
        okm.copy_from_slice(&expand_mac.finalize().into_bytes());

        Ok(SecretKey::new(*okm))
    }
}

impl KemScheme for HybridKem {
    fn algorithm_name(&self) -> &'static str {
        "x25519-ml-kem-768-hybrid"
    }

    fn encapsulate(&self, recipient_public_key: &[u8]) -> Result<(Vec<u8>, SecretKey)> {
        let pk = HybridPublicKey::from_bytes(recipient_public_key)?;
        let (ct, ss) = Self::encapsulate_hybrid(&pk)?;
        Ok((ct.to_bytes(), ss))
    }

    fn decapsulate(&self, recipient_private_key: &[u8], ciphertext: &[u8]) -> Result<SecretKey> {
        let sk = HybridSecretKey::from_bytes(recipient_private_key)?;
        let ct = HybridCiphertext::from_bytes(ciphertext)?;
        Self::decapsulate_hybrid(&sk, &ct)
    }
}

/// KMS Provider backed by offline Hybrid Post-Quantum Key Encapsulation.
pub struct HybridPqcProvider {
    pk: HybridPublicKey,
    sk: Option<HybridSecretKey>,
}

impl HybridPqcProvider {
    /// Create a provider from a recipient public key (encryption mode).
    #[must_use]
    pub fn for_encryption(pk: HybridPublicKey) -> Self {
        Self { pk, sk: None }
    }

    /// Create a provider from a recipient public & private key pair (decryption mode).
    #[must_use]
    pub fn for_decryption(pk: HybridPublicKey, sk: HybridSecretKey) -> Self {
        Self { pk, sk: Some(sk) }
    }
}

impl KmsProvider for HybridPqcProvider {
    fn provider_id(&self) -> &'static str {
        "hybrid-pqc-ml-kem-768"
    }

    fn key_identifier(&self) -> Option<String> {
        self.fingerprint().ok()
    }

    fn wrap_key(&self, dek: &SecretKey) -> Result<Vec<u8>> {
        let (ct, kek) = HybridKem::encapsulate_hybrid(&self.pk)?;
        let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);

        let mut wrapped_dek = dek.as_bytes().to_vec();
        cipher.encrypt(
            &HYBRID_DEK_WRAP_NONCE,
            HYBRID_DEK_WRAP_AAD,
            &mut wrapped_dek,
        )?;

        let mut out = Vec::with_capacity(HYBRID_CT_LEN + wrapped_dek.len());
        out.extend_from_slice(&ct.to_bytes());
        out.extend_from_slice(&wrapped_dek);
        Ok(out)
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<SecretKey> {
        let sk = self.sk.as_ref().ok_or_else(|| {
            CoreError::CryptoError("Private key required for PQC unwrapping".into())
        })?;

        if wrapped.len() < HYBRID_CT_LEN + 32 + 16 {
            return Err(CoreError::AuthFailure);
        }

        let ct_bytes = &wrapped[..HYBRID_CT_LEN];
        let encrypted_dek_bytes = &wrapped[HYBRID_CT_LEN..];

        let ct = HybridCiphertext::from_bytes(ct_bytes)?;
        let kek = HybridKem::decapsulate_hybrid(sk, &ct)?;

        let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
        let mut buffer = Zeroizing::new(encrypted_dek_bytes.to_vec());
        cipher.decrypt(&HYBRID_DEK_WRAP_NONCE, HYBRID_DEK_WRAP_AAD, &mut buffer)?;

        if buffer.len() != 32 {
            return Err(CoreError::AuthFailure);
        }

        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&buffer);
        Ok(SecretKey::new(*key))
    }

    fn fingerprint(&self) -> Result<String> {
        let mut hasher = Sha256::new();
        hasher.update(b"hybrid-pqc-fingerprint:");
        hasher.update(self.pk.to_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Format a hybrid post-quantum public key as `epkg-pq-pub:<hex>`.
#[must_use]
pub fn format_hybrid_public_key(pk: &HybridPublicKey) -> String {
    format!("epkg-pq-pub:{}", hex::encode(pk.to_bytes()))
}

/// Format a hybrid post-quantum secret key as `epkg-pq-sec:<hex>`.
#[must_use]
pub fn format_hybrid_secret_key(sk: &HybridSecretKey) -> Zeroizing<String> {
    let raw = sk.to_bytes();
    Zeroizing::new(format!("epkg-pq-sec:{}", hex::encode(raw.as_slice())))
}

/// Parse a hybrid post-quantum public key from a string or multi-line key file.
///
/// Accepts lines prefixed with `epkg-pq-pub:<hex>` (skipping blank lines and `#` comments).
///
/// # Errors
/// Returns `CoreError::CryptoError` if no valid hybrid public key is found.
pub fn parse_hybrid_public_key(input: &str) -> Result<HybridPublicKey> {
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(hex_part) = trimmed.strip_prefix("epkg-pq-pub:") {
            let bytes = hex::decode(hex_part).map_err(|_| {
                CoreError::CryptoError("Invalid hex encoding in hybrid public key".into())
            })?;
            return HybridPublicKey::from_bytes(&bytes);
        }
    }

    Err(CoreError::CryptoError(
        "Invalid hybrid post-quantum public key: expected 'epkg-pq-pub:<hex>'".into(),
    ))
}

/// Parse a hybrid post-quantum secret key from a string or identity file.
///
/// Accepts lines prefixed with `epkg-pq-sec:<hex>` (skipping blank lines and `#` comments).
///
/// # Errors
/// Returns `CoreError::CryptoError` if no valid hybrid secret key is found.
pub fn parse_hybrid_secret_key(input: &str) -> Result<HybridSecretKey> {
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(hex_part) = trimmed.strip_prefix("epkg-pq-sec:") {
            let bytes = Zeroizing::new(hex::decode(hex_part).map_err(|_| {
                CoreError::CryptoError("Invalid hex encoding in hybrid secret key".into())
            })?);
            return HybridSecretKey::from_bytes(&bytes);
        }
    }

    Err(CoreError::CryptoError(
        "Invalid hybrid post-quantum secret key: expected 'epkg-pq-sec:<hex>'".into(),
    ))
}

/// Wrap a container DEK into a `SlotType::HybridPqc` recipient slot for an `X25519 + ML-KEM-768` public key.
///
/// # Errors
/// Returns `CoreError::CryptoError` on encapsulation or AEAD wrapping failure.
pub fn wrap_dek_for_hybrid_slot(
    dek: &SecretKey,
    recipient_pk: &HybridPublicKey,
) -> Result<RecipientSlot> {
    let (ct, kek) = HybridKem::encapsulate_hybrid(recipient_pk)?;
    let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);

    let mut wrapped_dek = dek.as_bytes().to_vec();
    cipher.encrypt(
        &HYBRID_DEK_WRAP_NONCE,
        HYBRID_DEK_WRAP_AAD,
        &mut wrapped_dek,
    )?;

    let mut hasher = Sha256::new();
    hasher.update(b"hybrid-pqc-recipient:");
    hasher.update(recipient_pk.to_bytes());
    let recipient_id = hasher.finalize()[..16].to_vec();

    Ok(RecipientSlot {
        recipient_id,
        slot_type: SlotType::HybridPqc,
        ephemeral_pubkey: ct.to_bytes(),
        kdf_salt: [0u8; 16],
        wrapped_dek,
        extra_params: Vec::new(),
    })
}

/// Unwrap a DEK from a `SlotType::HybridPqc` recipient slot using a recipient's hybrid secret key.
///
/// # Errors
/// Returns `CoreError::AuthFailure` if the key does not match or the slot is corrupted.
pub fn unwrap_dek_from_hybrid_slot(
    slot: &RecipientSlot,
    sk: &HybridSecretKey,
) -> Result<SecretKey> {
    if slot.slot_type != SlotType::HybridPqc {
        return Err(CoreError::AuthFailure);
    }

    let ct = HybridCiphertext::from_bytes(&slot.ephemeral_pubkey)?;
    let kek = HybridKem::decapsulate_hybrid(sk, &ct)?;

    let cipher = create_cipher(CipherSuite::Aes256Gcm, &kek);
    let mut buffer = Zeroizing::new(slot.wrapped_dek.clone());
    cipher.decrypt(&HYBRID_DEK_WRAP_NONCE, HYBRID_DEK_WRAP_AAD, &mut buffer)?;

    if buffer.len() != 32 {
        return Err(CoreError::AuthFailure);
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&buffer);
    Ok(SecretKey::new(*key))
}

/// Search all `SlotType::HybridPqc` slots in a container header and unwrap the DEK.
///
/// # Errors
/// Returns `CoreError::AuthFailure` if no hybrid slot can be unlocked with `sk`.
pub fn unwrap_from_header_with_hybrid(
    header: &ContainerHeader,
    sk: &HybridSecretKey,
) -> Result<SecretKey> {
    for slot in &header.recipients {
        if slot.slot_type == SlotType::HybridPqc {
            if let Ok(dek) = unwrap_dek_from_hybrid_slot(slot, sk) {
                return Ok(dek);
            }
        }
    }
    Err(CoreError::AuthFailure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_kem_encapsulate_decapsulate_roundtrip() {
        let (pk, sk) = HybridKem::generate_keypair();
        assert_eq!(pk.to_bytes().len(), HYBRID_PK_LEN);
        assert_eq!(sk.to_bytes().len(), HYBRID_SK_LEN);

        let (ct, ss_enc) = HybridKem::encapsulate_hybrid(&pk).unwrap();
        assert_eq!(ct.to_bytes().len(), HYBRID_CT_LEN);

        let ss_dec = HybridKem::decapsulate_hybrid(&sk, &ct).unwrap();
        assert_eq!(ss_enc, ss_dec);
    }

    #[test]
    fn test_hybrid_pqc_provider_wrap_unwrap() {
        let (pk, sk) = HybridKem::generate_keypair();
        let enc_provider = HybridPqcProvider::for_encryption(pk.clone());
        let dec_provider = HybridPqcProvider::for_decryption(pk, sk);

        let dek = SecretKey::generate();
        let wrapped = enc_provider.wrap_key(&dek).unwrap();
        let unwrapped = dec_provider.unwrap_key(&wrapped).unwrap();

        assert_eq!(dek, unwrapped);
    }

    #[test]
    fn test_hybrid_pqc_recipient_slot_and_formatting_roundtrip() {
        let (pk, sk) = HybridKem::generate_keypair();
        let pk_str = format_hybrid_public_key(&pk);
        let sk_str = format_hybrid_secret_key(&sk);

        assert!(pk_str.starts_with("epkg-pq-pub:"));
        assert!(sk_str.starts_with("epkg-pq-sec:"));

        let parsed_pk = parse_hybrid_public_key(&pk_str).unwrap();
        let parsed_sk = parse_hybrid_secret_key(&sk_str).unwrap();
        assert_eq!(parsed_pk, pk);

        let dek = SecretKey::generate();
        let slot = wrap_dek_for_hybrid_slot(&dek, &parsed_pk).unwrap();
        assert_eq!(slot.slot_type, SlotType::HybridPqc);
        assert_eq!(slot.ephemeral_pubkey.len(), HYBRID_CT_LEN);

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            64 * 1024,
            Vec::new(),
            [0u8; 16],
            1024,
            1,
            1,
        );
        header.set_recipients(vec![slot]);

        let recovered = unwrap_from_header_with_hybrid(&header, &parsed_sk).unwrap();
        assert_eq!(recovered, dek);

        // Unrelated hybrid key must fail
        let (_, wrong_sk) = HybridKem::generate_keypair();
        assert!(unwrap_from_header_with_hybrid(&header, &wrong_sk).is_err());
    }

    #[test]
    fn test_fips203_rejects_aliased_ml_kem_encapsulation_key() {
        let (pk, _sk) = HybridKem::generate_keypair();
        let mut aliased_bytes = pk.to_bytes();

        // Find a 3-byte pair in t_hat whose first 12-bit coefficient c0 < 4096 - 3329 (= 767)
        // so that c0 + 3329 fits in 12 bits and aliases to c0 modulo 3329.
        let mut forged = false;
        for chunk in aliased_bytes[32..32 + ML_KEM_768_T_HAT_LEN]
            .as_chunks_mut::<3>()
            .0
        {
            let c0 = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0F) << 8);
            if c0 < 4096 - ML_KEM_MODULUS_Q {
                let bad_c0 = c0 + ML_KEM_MODULUS_Q;
                chunk[0] = (bad_c0 & 0xFF) as u8;
                chunk[1] = (chunk[1] & 0xF0) | ((bad_c0 >> 8) as u8 & 0x0F);
                forged = true;
                break;
            }
        }
        assert!(forged, "Expected at least one coefficient < 767");

        // Must fail on parse
        assert!(HybridPublicKey::from_bytes(&aliased_bytes).is_err());

        // Must also fail if constructed manually and passed directly to encapsulate_hybrid
        let manual_bad_pk = HybridPublicKey {
            x25519_pk: pk.x25519_pk,
            ml_kem_pk: aliased_bytes[32..].to_vec(),
        };
        assert!(HybridKem::encapsulate_hybrid(&manual_bad_pk).is_err());
    }
}
