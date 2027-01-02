//! `ferroseal-wasm`: WebAssembly (`wasm32-unknown-unknown`) bindings for `FerroSeal` (`.epkg`).
//!
//! Enables 100% client-side, zero-backend authenticated streaming encryption, decryption
//! (including pure-Rust Zstd decompression of Desktop/CLI containers), non-decrypting header
//! inspection, integrity verification, Hybrid Post-Quantum (`X25519 + ML-KEM-768`) key
//! generation, and Shamir `M-of-N` quorum secret sharing directly in web browsers.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::missing_errors_doc)]

use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor, SyncVerifier};
use ferroseal_crypto_agility::{
    format_hybrid_public_key, format_hybrid_secret_key, parse_hybrid_public_key,
    parse_hybrid_secret_key, unwrap_from_header_with_hybrid, wrap_dek_for_hybrid_slot, HybridKem,
};
use ferroseal_local_kms::quorum::{reconstruct_secret, split_secret, RecoveryShare};
use ferroseal_local_kms::{
    format_public_key, format_secret_key, parse_public_key, parse_secret_key,
    MultiRecipientEnvelope,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use std::io::Cursor;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// Browser-safe default Argon2id memory cost (16 MiB) for responsive WASM execution.
/// Native CLI/Desktop defaults remain 64 MiB; callers can override via `kdf_memory_kib`.
pub const DEFAULT_WASM_KDF_MEMORY_KIB: u32 = 16 * 1024;
/// Default Argon2id iterations for WASM passphrase wrapping.
pub const DEFAULT_WASM_KDF_ITERATIONS: u32 = 3;
/// Default Argon2id parallelism (single-threaded WASM linear memory).
pub const DEFAULT_WASM_KDF_PARALLELISM: u32 = 1;

#[derive(Debug, Serialize)]
struct KeypairJson {
    algorithm: &'static str,
    public_key: String,
    secret_key: String,
}

#[derive(Debug, Serialize)]
struct RecipientSlotJson {
    slot_index: usize,
    slot_type: String,
    recipient_id: String,
    wrapped_dek_len: usize,
}

#[derive(Debug, Serialize)]
struct InspectJson {
    container_version: u16,
    file_id: String,
    cipher_suite: String,
    compression: String,
    chunk_size: u32,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    recipients: Vec<RecipientSlotJson>,
    quorum_slots_count: usize,
}

#[derive(Debug, Serialize)]
struct VerifyJson {
    valid: bool,
    container_version: u16,
    total_chunks: u64,
    ciphertext_bytes: u64,
    cipher_suite: String,
    compression: String,
    file_id: String,
}

#[derive(Debug, Serialize)]
struct QuorumSplitJson {
    threshold_m: u8,
    total_shares_n: u8,
    secret_hex: String,
    shares: Vec<String>,
}

#[derive(Debug, Serialize)]
struct QuorumReconstructJson {
    secret_hex: String,
    shares_used: usize,
}

fn parse_cipher_suite(cipher: Option<&str>) -> Result<CipherSuite, String> {
    match cipher
        .unwrap_or("aes256gcm")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "aes256gcm" | "aes-256-gcm" | "aes_256_gcm" | "aes" => Ok(CipherSuite::Aes256Gcm),
        "chacha20poly1305" | "chacha20-poly1305" | "chacha20_poly1305" | "chacha" => {
            Ok(CipherSuite::ChaCha20Poly1305)
        }
        other => Err(format!(
            "Unsupported cipher suite '{other}': expected 'aes256gcm' or 'chacha20poly1305'"
        )),
    }
}

fn parse_shares_list(raw_shares: &[String]) -> Result<Vec<RecoveryShare>, String> {
    let mut parsed = Vec::new();
    for raw in raw_shares {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            parsed.push(
                RecoveryShare::parse_armored(trimmed).map_err(|e| format!("Invalid share: {e}"))?,
            );
        }
    }
    Ok(parsed)
}

/// Core pure-Rust encryption helper callable from both WASM and native tests.
pub fn encrypt_bytes_core(
    plaintext: &[u8],
    passphrase: Option<&str>,
    recipient_pubkey: Option<&str>,
    cipher: Option<&str>,
    kdf_memory_kib: Option<u32>,
) -> Result<Vec<u8>, String> {
    let cipher_suite = parse_cipher_suite(cipher)?;
    let mem_kib = kdf_memory_kib.unwrap_or(DEFAULT_WASM_KDF_MEMORY_KIB);
    let dek = SecretKey::generate();
    let mut recipient_slots = Vec::new();

    let pass_clean = passphrase.filter(|s| !s.is_empty());
    let (legacy_wrapped, legacy_salt) = if let Some(pass) = pass_clean {
        let slot = MultiRecipientEnvelope::wrap_for_passphrase(
            &dek,
            pass,
            mem_kib,
            DEFAULT_WASM_KDF_ITERATIONS,
            DEFAULT_WASM_KDF_PARALLELISM,
        )
        .map_err(|e| format!("Passphrase wrapping failed: {e}"))?;
        let salt = slot.kdf_salt;
        let wrapped = slot.wrapped_dek.clone();
        recipient_slots.push(slot);
        (wrapped, salt)
    } else {
        (Vec::new(), [0u8; 16])
    };

    if let Some(pk_raw) = recipient_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        for part in pk_raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let slot = if trimmed.starts_with("epkg-pq-pub:") {
                let pq_pk = parse_hybrid_public_key(trimmed)
                    .map_err(|e| format!("Invalid Hybrid ML-KEM-768 public key: {e}"))?;
                wrap_dek_for_hybrid_slot(&dek, &pq_pk)
                    .map_err(|e| format!("Hybrid PQ encapsulation failed: {e}"))?
            } else {
                let pk = parse_public_key(trimmed)
                    .map_err(|e| format!("Invalid X25519 public key: {e}"))?;
                MultiRecipientEnvelope::wrap_for_x25519(&dek, &pk)
                    .map_err(|e| format!("X25519 wrapping failed: {e}"))?
            };
            recipient_slots.push(slot);
        }
    }

    if recipient_slots.is_empty() {
        return Err("Provide a passphrase or at least one recipient public key".into());
    }

    let mut header = ContainerHeader::new(
        cipher_suite,
        DEFAULT_CHUNK_SIZE,
        legacy_wrapped,
        legacy_salt,
        mem_kib,
        DEFAULT_WASM_KDF_ITERATIONS,
        DEFAULT_WASM_KDF_PARALLELISM,
    );
    header.set_recipients(recipient_slots);
    header.set_compression(CompressionAlgorithm::None, 0);

    let mut reader = Cursor::new(plaintext);
    let mut output = Vec::with_capacity(plaintext.len() + 256);
    SyncEncryptor::encrypt(&mut reader, &mut output, &dek, &mut header)
        .map_err(|e| format!("Encryption failed: {e}"))?;

    Ok(output)
}

fn unwrap_dek_for_container(
    header: &ContainerHeader,
    passphrase: Option<&str>,
    secret_key: Option<&str>,
    shares: Option<&[RecoveryShare]>,
) -> Result<SecretKey, String> {
    let pass_clean = passphrase.filter(|s| !s.is_empty());
    let sec_clean = secret_key.map(str::trim).filter(|s| !s.is_empty());

    if let Some(sec) = sec_clean {
        if sec.contains("epkg-pq-sec:") {
            let pq_sk = parse_hybrid_secret_key(sec)
                .map_err(|e| format!("Invalid Hybrid PQ secret key: {e}"))?;
            if let Ok(dek) = unwrap_from_header_with_hybrid(header, &pq_sk) {
                return Ok(dek);
            }
        } else {
            let sk = Zeroizing::new(
                parse_secret_key(sec).map_err(|e| format!("Invalid X25519 secret key: {e}"))?,
            );
            if let Ok(dek) =
                MultiRecipientEnvelope::unwrap_from_header(header, None, Some(&*sk), None)
            {
                return Ok(dek);
            }
        }
    }

    if let Some(sh) = shares.filter(|s| !s.is_empty()) {
        if let Ok(dek) = MultiRecipientEnvelope::unwrap_from_header(header, None, None, Some(sh)) {
            return Ok(dek);
        }
    }

    if let Some(pass) = pass_clean {
        if let Ok(dek) = MultiRecipientEnvelope::unwrap_from_header(header, Some(pass), None, None)
        {
            return Ok(dek);
        }
    }

    Err(
        "Authentication failed — incorrect passphrase/secret key/shares or corrupted container"
            .into(),
    )
}

/// Core pure-Rust decryption helper callable from both WASM and native tests.
pub fn decrypt_bytes_core(
    container: &[u8],
    passphrase: Option<&str>,
    secret_key: Option<&str>,
) -> Result<Vec<u8>, String> {
    decrypt_bytes_with_shares_core(container, passphrase, secret_key, None)
}

/// Core pure-Rust decryption helper supporting Passphrase, X25519, Hybrid PQ, and Shamir Quorum shares.
pub fn decrypt_bytes_with_shares_core(
    container: &[u8],
    passphrase: Option<&str>,
    secret_key: Option<&str>,
    shares: Option<&[String]>,
) -> Result<Vec<u8>, String> {
    let header = ContainerHeader::read_from(&mut Cursor::new(container), None)
        .map_err(|e| format!("Invalid .epkg container header: {e}"))?;
    let parsed_shares = match shares {
        Some(list) => Some(parse_shares_list(list)?),
        None => None,
    };
    let dek = unwrap_dek_for_container(&header, passphrase, secret_key, parsed_shares.as_deref())?;

    let mut output = Zeroizing::new(Vec::new());
    SyncDecryptor::decrypt(&mut Cursor::new(container), &mut *output, &dek)
        .map_err(|e| format!("Decryption failed: {e}"))?;

    Ok(std::mem::take(&mut *output))
}

/// Core pure-Rust non-decrypting inspection helper returning JSON.
pub fn inspect_bytes_core(container: &[u8]) -> Result<String, String> {
    let header = ContainerHeader::read_from(&mut Cursor::new(container), None)
        .map_err(|e| format!("Invalid .epkg container header: {e}"))?;

    let recipients = header
        .recipients
        .iter()
        .enumerate()
        .map(|(slot_index, s)| RecipientSlotJson {
            slot_index,
            slot_type: format!("{:?}", s.slot_type),
            recipient_id: hex::encode(&s.recipient_id),
            wrapped_dek_len: s.wrapped_dek.len(),
        })
        .collect();

    let report = InspectJson {
        container_version: header.version,
        file_id: hex::encode(header.file_id),
        cipher_suite: format!("{:?}", header.cipher_suite),
        compression: format!("{:?}", header.compression),
        chunk_size: header.chunk_size,
        kdf_memory_kib: header.kdf_memory_kib,
        kdf_iterations: header.kdf_iterations,
        kdf_parallelism: header.kdf_parallelism,
        recipients,
        quorum_slots_count: header.quorum_slots.len(),
    };

    serde_json::to_string(&report).map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Core pure-Rust zero-plaintext-output verification helper returning JSON.
pub fn verify_bytes_core(
    container: &[u8],
    passphrase: Option<&str>,
    secret_key: Option<&str>,
) -> Result<String, String> {
    verify_bytes_with_shares_core(container, passphrase, secret_key, None)
}

/// Core pure-Rust zero-plaintext-output verification helper supporting Shamir Quorum shares.
pub fn verify_bytes_with_shares_core(
    container: &[u8],
    passphrase: Option<&str>,
    secret_key: Option<&str>,
    shares: Option<&[String]>,
) -> Result<String, String> {
    let header = ContainerHeader::read_from(&mut Cursor::new(container), None)
        .map_err(|e| format!("Invalid .epkg container header: {e}"))?;
    let parsed_shares = match shares {
        Some(list) => Some(parse_shares_list(list)?),
        None => None,
    };
    let dek = unwrap_dek_for_container(&header, passphrase, secret_key, parsed_shares.as_deref())?;

    let report = SyncVerifier::verify(&mut Cursor::new(container), &dek)
        .map_err(|e| format!("Verification failed: {e}"))?;

    let out = VerifyJson {
        valid: report.valid,
        container_version: report.container_version,
        total_chunks: report.total_chunks,
        ciphertext_bytes: report.ciphertext_bytes,
        cipher_suite: format!("{:?}", report.cipher),
        compression: format!("{:?}", report.compression),
        file_id: report.file_id,
    };

    serde_json::to_string(&out).map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Core pure-Rust Shamir M-of-N split helper returning JSON.
pub fn quorum_split_core(
    threshold_m: u32,
    total_shares_n: u32,
    secret_hex: Option<&str>,
) -> Result<String, String> {
    if !(2..=255).contains(&threshold_m) {
        return Err(format!(
            "Threshold M must be between 2 and 255 (got {threshold_m})"
        ));
    }
    if !(threshold_m..=255).contains(&total_shares_n) {
        return Err(format!(
            "Total shares N must be between M ({threshold_m}) and 255 (got {total_shares_n})"
        ));
    }
    let m = u8::try_from(threshold_m).map_err(|_| "Threshold M out of u8 bounds".to_string())?;
    let n =
        u8::try_from(total_shares_n).map_err(|_| "Total shares N out of u8 bounds".to_string())?;

    let secret = if let Some(h) = secret_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = Zeroizing::new(hex::decode(h).map_err(|e| format!("Invalid hex secret: {e}"))?);
        if bytes.len() != 32 {
            return Err("Secret must be exactly 32 bytes (64 hex chars)".into());
        }
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&bytes);
        arr
    } else {
        Zeroizing::new(*SecretKey::generate().as_bytes())
    };

    let mut slot_id = [0u8; 16];
    OsRng.fill_bytes(&mut slot_id);

    let shares =
        split_secret(&secret, slot_id, m, n).map_err(|e| format!("Shamir split failed: {e}"))?;
    let armored = shares
        .iter()
        .map(RecoveryShare::to_armored_string)
        .collect();

    serde_json::to_string(&QuorumSplitJson {
        threshold_m: m,
        total_shares_n: n,
        secret_hex: hex::encode(secret.as_slice()),
        shares: armored,
    })
    .map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Core pure-Rust Shamir M-of-N reconstruction helper returning JSON.
pub fn quorum_reconstruct_core(shares: &[String]) -> Result<String, String> {
    let parsed = parse_shares_list(shares)?;
    if parsed.len() < 2 {
        return Err("At least 2 valid recovery shares are required".into());
    }

    let secret = Zeroizing::new(
        reconstruct_secret(&parsed, None)
            .map_err(|e| format!("Shamir reconstruction failed: {e}"))?,
    );

    serde_json::to_string(&QuorumReconstructJson {
        secret_hex: hex::encode(secret.as_slice()),
        shares_used: parsed.len(),
    })
    .map_err(|e| format!("JSON serialization failed: {e}"))
}

/// Return the `FerroSeal` WASM engine version.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Encrypt raw bytes into an authenticated `.epkg` container.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // `wasm_bindgen` ABI requires owned `Option<String>`
pub fn encrypt_bytes(
    plaintext: &[u8],
    passphrase: Option<String>,
    recipient_pubkey: Option<String>,
    cipher: Option<String>,
    kdf_memory_kib: Option<u32>,
) -> Result<Vec<u8>, JsValue> {
    encrypt_bytes_core(
        plaintext,
        passphrase.as_deref(),
        recipient_pubkey.as_deref(),
        cipher.as_deref(),
        kdf_memory_kib,
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Authenticate and decrypt an `.epkg` container back to plaintext bytes.
///
/// Supports Passphrase, X25519, Hybrid ML-KEM-768, and optional JSON array of Shamir quorum shares.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // `wasm_bindgen` ABI requires owned `Option<String>`
pub fn decrypt_bytes(
    container: &[u8],
    passphrase: Option<String>,
    secret_key: Option<String>,
    shares_json: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    let shares_vec: Option<Vec<String>> = match shares_json {
        Some(ref s) if !s.trim().is_empty() => Some(
            serde_json::from_str(s)
                .map_err(|e| JsValue::from_str(&format!("Invalid shares JSON array: {e}")))?,
        ),
        _ => None,
    };
    decrypt_bytes_with_shares_core(
        container,
        passphrase.as_deref(),
        secret_key.as_deref(),
        shares_vec.as_deref(),
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Inspect an `.epkg` container header without decrypting (returns JSON string).
#[wasm_bindgen]
pub fn inspect_bytes(container: &[u8]) -> Result<String, JsValue> {
    inspect_bytes_core(container).map_err(|e| JsValue::from_str(&e))
}

/// Verify Header-MAC and all AEAD chunk tags without returning plaintext (returns JSON string).
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // `wasm_bindgen` ABI requires owned `Option<String>`
pub fn verify_bytes(
    container: &[u8],
    passphrase: Option<String>,
    secret_key: Option<String>,
    shares_json: Option<String>,
) -> Result<String, JsValue> {
    let shares_vec: Option<Vec<String>> = match shares_json {
        Some(ref s) if !s.trim().is_empty() => Some(
            serde_json::from_str(s)
                .map_err(|e| JsValue::from_str(&format!("Invalid shares JSON array: {e}")))?,
        ),
        _ => None,
    };
    verify_bytes_with_shares_core(
        container,
        passphrase.as_deref(),
        secret_key.as_deref(),
        shares_vec.as_deref(),
    )
    .map_err(|e| JsValue::from_str(&e))
}

/// Generate a classical X25519 keypair (returns JSON string).
#[wasm_bindgen]
pub fn generate_x25519_keypair() -> Result<String, JsValue> {
    let (sk_raw, pk) = MultiRecipientEnvelope::generate_x25519_keypair();
    let sk = Zeroizing::new(sk_raw);
    let sk_str = Zeroizing::new(format_secret_key(&sk));
    serde_json::to_string(&KeypairJson {
        algorithm: "x25519",
        public_key: format_public_key(&pk),
        secret_key: sk_str.as_str().to_string(),
    })
    .map_err(|e| JsValue::from_str(&format!("JSON error: {e}")))
}

/// Generate a Hybrid Post-Quantum (`X25519 + ML-KEM-768`) keypair (returns JSON string).
#[wasm_bindgen]
pub fn generate_pq_keypair() -> Result<String, JsValue> {
    let (pk, sk) = HybridKem::generate_keypair();
    let sk_str = format_hybrid_secret_key(&sk);
    serde_json::to_string(&KeypairJson {
        algorithm: "x25519-ml-kem-768-hybrid",
        public_key: format_hybrid_public_key(&pk),
        secret_key: sk_str.as_str().to_string(),
    })
    .map_err(|e| JsValue::from_str(&format!("JSON error: {e}")))
}

/// Split a 32-byte secret into `M-of-N` Shamir recovery shares (returns JSON string).
///
/// Accepts `u32` so out-of-range JS integers (e.g. 258) return an explicit error instead
/// of silently wrapping modulo 256 across the WASM `u8` ABI.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // `wasm_bindgen` ABI requires owned `Option<String>`
pub fn quorum_split(
    threshold_m: u32,
    total_shares_n: u32,
    secret_hex: Option<String>,
) -> Result<String, JsValue> {
    quorum_split_core(threshold_m, total_shares_n, secret_hex.as_deref())
        .map_err(|e| JsValue::from_str(&e))
}

/// Reconstruct a 32-byte secret from a JSON array of armored Shamir shares (returns JSON string).
#[wasm_bindgen]
pub fn quorum_reconstruct(shares_json: &str) -> Result<String, JsValue> {
    let shares: Vec<String> = serde_json::from_str(shares_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid shares JSON array: {e}")))?;
    quorum_reconstruct_core(&shares).map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferroseal_local_kms::quorum::wrap_for_quorum;

    #[test]
    fn test_wasm_core_passphrase_roundtrip_inspect_and_verify() {
        let payload = b"FerroSeal WebAssembly client-side authenticated encryption test!";
        let sealed = encrypt_bytes_core(
            payload,
            Some("WasmSecretPass123!"),
            None,
            Some("aes256gcm"),
            Some(1024),
        )
        .expect("encrypt should succeed");

        let inspect_json: serde_json::Value =
            serde_json::from_str(&inspect_bytes_core(&sealed).unwrap()).unwrap();
        assert_eq!(inspect_json["container_version"], 3);
        assert_eq!(inspect_json["recipients"][0]["slot_type"], "Passphrase");

        let verify_json: serde_json::Value = serde_json::from_str(
            &verify_bytes_core(&sealed, Some("WasmSecretPass123!"), None).unwrap(),
        )
        .unwrap();
        assert_eq!(verify_json["valid"], true);

        let opened = decrypt_bytes_core(&sealed, Some("WasmSecretPass123!"), None).unwrap();
        assert_eq!(opened, payload);

        // Tamper detection
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(decrypt_bytes_core(&tampered, Some("WasmSecretPass123!"), None).is_err());
    }

    #[test]
    fn test_wasm_core_hybrid_pq_ml_kem_768_roundtrip_and_cipher_parsing() {
        let (pk, sk) = HybridKem::generate_keypair();
        let pk_str = format_hybrid_public_key(&pk);
        let sk_str = format_hybrid_secret_key(&sk);

        let payload = b"Post-quantum ML-KEM-768 encryption directly inside WebAssembly!";
        // Verify hyphenated `"chacha20-poly1305"` selects ChaCha20Poly1305 cleanly
        let sealed = encrypt_bytes_core(
            payload,
            None,
            Some(&pk_str),
            Some("chacha20-poly1305"),
            Some(1024),
        )
        .expect("PQ encrypt should succeed");

        let inspect_json: serde_json::Value =
            serde_json::from_str(&inspect_bytes_core(&sealed).unwrap()).unwrap();
        assert_eq!(inspect_json["cipher_suite"], "ChaCha20Poly1305");
        assert_eq!(inspect_json["recipients"][0]["slot_type"], "HybridPqc");

        let opened = decrypt_bytes_core(&sealed, None, Some(sk_str.as_str())).unwrap();
        assert_eq!(opened, payload);

        // Unknown cipher must fail explicitly instead of silently falling back
        assert!(
            encrypt_bytes_core(payload, Some("pw"), None, Some("aes-128-ecb"), Some(1024)).is_err()
        );
    }

    #[test]
    fn test_wasm_core_quorum_split_reconstruct_and_container_unlock() {
        // Out-of-range M/N must error rather than wrap modulo 256
        assert!(quorum_split_core(258, 300, None).is_err());

        let split_json: serde_json::Value =
            serde_json::from_str(&quorum_split_core(3, 5, None).unwrap()).unwrap();
        let shares: Vec<String> = split_json["shares"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(shares.len(), 5);

        let rec_json: serde_json::Value = serde_json::from_str(
            &quorum_reconstruct_core(&[shares[0].clone(), shares[2].clone(), shares[4].clone()])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rec_json["secret_hex"], split_json["secret_hex"]);
        assert_eq!(rec_json["shares_used"], 3);

        // End-to-end Quorum container decrypt & verify in WASM
        let dek = SecretKey::generate();
        let (slot, q_shares) = wrap_for_quorum(&dek, 2, 3).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            DEFAULT_CHUNK_SIZE,
            Vec::new(),
            [0x11; 16],
            1024,
            1,
            1,
        );
        header.set_recipients(Vec::new());
        header.add_quorum_slot(slot);
        let payload = b"Break-glass Shamir quorum container decrypted in WebAssembly!";
        let mut container = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(payload), &mut container, &dek, &mut header)
            .unwrap();

        let armored = vec![
            q_shares[0].to_armored_string(),
            q_shares[2].to_armored_string(),
        ];
        let verified: serde_json::Value = serde_json::from_str(
            &verify_bytes_with_shares_core(&container, None, None, Some(&armored)).unwrap(),
        )
        .unwrap();
        assert_eq!(verified["valid"], true);
        let opened =
            decrypt_bytes_with_shares_core(&container, None, None, Some(&armored)).unwrap();
        assert_eq!(opened, payload);
    }

    #[test]
    fn test_wasm_decrypts_native_golden_zstd_and_quorum_vectors() {
        let vectors_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("tests")
            .join("vectors");
        let manifest_raw = std::fs::read_to_string(vectors_dir.join("manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
        let vectors = manifest["vectors"].as_array().unwrap();

        // 1. Native Zstd + ChaCha20-Poly1305 golden container -> decrypted & verified in WASM
        let zstd_vec = vectors
            .iter()
            .find(|v| v["name"] == "v3_chacha20poly1305_zstd")
            .unwrap();
        let zstd_bytes =
            std::fs::read(vectors_dir.join(zstd_vec["file"].as_str().unwrap())).unwrap();
        let zstd_pass = zstd_vec["passphrase"].as_str().unwrap();
        let zstd_plain = decrypt_bytes_core(&zstd_bytes, Some(zstd_pass), None).unwrap();
        assert_eq!(
            zstd_plain.len(),
            usize::try_from(zstd_vec["plaintext_len"].as_u64().unwrap()).unwrap()
        );
        let zstd_verify: serde_json::Value =
            serde_json::from_str(&verify_bytes_core(&zstd_bytes, Some(zstd_pass), None).unwrap())
                .unwrap();
        assert_eq!(zstd_verify["valid"], true);

        // 2. Native Shamir 2-of-3 Quorum golden container -> unlocked in WASM with shares
        let q_vec = vectors
            .iter()
            .find(|v| v["name"] == "v3_quorum_2of3")
            .unwrap();
        let q_bytes = std::fs::read(vectors_dir.join(q_vec["file"].as_str().unwrap())).unwrap();
        let shares: Vec<String> = q_vec["quorum_shares"]
            .as_array()
            .unwrap()
            .iter()
            .take(2)
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        let q_plain = decrypt_bytes_with_shares_core(&q_bytes, None, None, Some(&shares)).unwrap();
        assert_eq!(
            q_plain.len(),
            usize::try_from(q_vec["plaintext_len"].as_u64().unwrap()).unwrap()
        );
    }
}
