//! Cross-version Golden Test Vectors for the FerroSeal (`.epkg` v3) container format.
//!
//! Verifies byte-for-byte backward compatibility across:
//! - AES-256-GCM + Argon2id passphrase (multi-chunk)
//! - ChaCha20-Poly1305 + Zstd compression + Argon2id passphrase
//! - Empty 0-byte payload edge case
//! - Hybrid Post-Quantum (`X25519 + ML-KEM-768`, FIPS 203)
//! - Shamir M-of-N (`2-of-3`) Break-Glass Quorum recovery
//! - Multi-file encrypted `PackageArchive` (Python module + static asset)
//!
//! To regenerate fixtures intentionally on a wire-format bump, run:
//! `cargo test -p ferroseal-crypto-agility --test golden_vectors_tests generate_golden_vectors -- --ignored --nocapture`

use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{ContainerHeader, SlotType};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::package::{PackageArchive, PackageBuilder};
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor, SyncVerifier};
use ferroseal_crypto_agility::{
    format_hybrid_secret_key, parse_hybrid_secret_key, unwrap_from_header_with_hybrid,
    wrap_dek_for_hybrid_slot, HybridKem,
};
use ferroseal_local_kms::quorum::{unwrap_from_quorum_slot, wrap_for_quorum, RecoveryShare};
use ferroseal_local_kms::{KmsProvider, MultiRecipientEnvelope, PassphraseProvider};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
struct GoldenManifest {
    format_version: u16,
    generator: String,
    vectors: Vec<GoldenVector>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GoldenVector {
    name: String,
    file: String,
    cipher: String,
    compression: String,
    chunk_size: u32,
    plaintext_len: usize,
    plaintext_sha256: String,
    container_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    passphrase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hybrid_secret_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quorum_threshold_m: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quorum_shares: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package_root: Option<String>,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn load_manifest() -> GoldenManifest {
    let path = vectors_dir().join("manifest.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Missing golden manifest at {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("Invalid golden manifest.json")
}

fn find_vector<'a>(manifest: &'a GoldenManifest, name: &str) -> &'a GoldenVector {
    manifest
        .vectors
        .iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("Golden vector '{name}' not found in manifest.json"))
}

fn load_vector_bytes(v: &GoldenVector) -> Vec<u8> {
    let path = vectors_dir().join(&v.file);
    let data = fs::read(&path)
        .unwrap_or_else(|e| panic!("Missing golden vector file {}: {e}", path.display()));
    assert_eq!(
        sha256_hex(&data),
        v.container_sha256,
        "Golden container '{}' SHA-256 drifted",
        v.file
    );
    data
}

#[test]
fn test_golden_v3_aes256gcm_passphrase() {
    let manifest = load_manifest();
    assert_eq!(manifest.format_version, 3);
    let v = find_vector(&manifest, "v3_aes256gcm_passphrase");
    let data = load_vector_bytes(v);

    let header = ContainerHeader::read_from(&mut Cursor::new(&data), None).unwrap();
    assert_eq!(header.version, 3);
    assert_eq!(header.cipher_suite, CipherSuite::Aes256Gcm);
    assert_eq!(header.compression, CompressionAlgorithm::None);
    assert_eq!(header.chunk_size, v.chunk_size);
    assert_eq!(
        header.custom_metadata.get("vector_id").map(String::as_str),
        Some("v3_aes256gcm_passphrase")
    );

    let pass = v.passphrase.as_deref().unwrap();
    let dek = MultiRecipientEnvelope::unwrap_from_header(&header, Some(pass), None, None).unwrap();

    let report = SyncVerifier::verify(&mut Cursor::new(&data), &dek).unwrap();
    assert!(report.valid);

    let mut plain = Vec::new();
    let (_, len) = SyncDecryptor::decrypt(&mut Cursor::new(&data), &mut plain, &dek).unwrap();
    assert_eq!(len as usize, v.plaintext_len);
    assert_eq!(sha256_hex(&plain), v.plaintext_sha256);

    // Flipping a ciphertext byte must fail authentication
    let mut tampered = data.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(SyncDecryptor::decrypt(&mut Cursor::new(&tampered), &mut Vec::new(), &dek).is_err());
}

#[test]
fn test_golden_v3_chacha20poly1305_zstd() {
    let manifest = load_manifest();
    let v = find_vector(&manifest, "v3_chacha20poly1305_zstd");
    let data = load_vector_bytes(v);

    let header = ContainerHeader::read_from(&mut Cursor::new(&data), None).unwrap();
    assert_eq!(header.cipher_suite, CipherSuite::ChaCha20Poly1305);
    assert_eq!(header.compression, CompressionAlgorithm::Zstd);

    let pass = v.passphrase.as_deref().unwrap();
    let dek = MultiRecipientEnvelope::unwrap_from_header(&header, Some(pass), None, None).unwrap();

    let report = SyncVerifier::verify(&mut Cursor::new(&data), &dek).unwrap();
    assert!(report.valid);

    let mut plain = Vec::new();
    let (_, len) = SyncDecryptor::decrypt(&mut Cursor::new(&data), &mut plain, &dek).unwrap();
    assert_eq!(len as usize, v.plaintext_len);
    assert_eq!(sha256_hex(&plain), v.plaintext_sha256);
    // Compressed container must be strictly smaller than plaintext
    assert!(data.len() < plain.len());
}

#[test]
fn test_golden_v3_aes256gcm_empty() {
    let manifest = load_manifest();
    let v = find_vector(&manifest, "v3_aes256gcm_empty");
    let data = load_vector_bytes(v);

    let header = ContainerHeader::read_from(&mut Cursor::new(&data), None).unwrap();
    let pass = v.passphrase.as_deref().unwrap();
    let dek = MultiRecipientEnvelope::unwrap_from_header(&header, Some(pass), None, None).unwrap();

    let report = SyncVerifier::verify(&mut Cursor::new(&data), &dek).unwrap();
    assert!(report.valid);
    assert_eq!(report.total_chunks, 1);

    let mut plain = Vec::new();
    let (_, len) = SyncDecryptor::decrypt(&mut Cursor::new(&data), &mut plain, &dek).unwrap();
    assert_eq!(len, 0);
    assert!(plain.is_empty());
    assert_eq!(sha256_hex(&plain), v.plaintext_sha256);
}

#[test]
fn test_golden_v3_hybrid_mlkem768_x25519() {
    let manifest = load_manifest();
    let v = find_vector(&manifest, "v3_hybrid_mlkem768_x25519");
    let data = load_vector_bytes(v);

    let header = ContainerHeader::read_from(&mut Cursor::new(&data), None).unwrap();
    assert!(header
        .recipients
        .iter()
        .any(|s| s.slot_type == SlotType::HybridPqc));

    let sk_str = v.hybrid_secret_key.as_deref().unwrap();
    let sk = parse_hybrid_secret_key(sk_str).unwrap();
    let dek = unwrap_from_header_with_hybrid(&header, &sk).unwrap();

    let report = SyncVerifier::verify(&mut Cursor::new(&data), &dek).unwrap();
    assert!(report.valid);

    let mut plain = Vec::new();
    let (_, len) = SyncDecryptor::decrypt(&mut Cursor::new(&data), &mut plain, &dek).unwrap();
    assert_eq!(len as usize, v.plaintext_len);
    assert_eq!(sha256_hex(&plain), v.plaintext_sha256);
}

#[test]
fn test_golden_v3_quorum_2of3() {
    let manifest = load_manifest();
    let v = find_vector(&manifest, "v3_quorum_2of3");
    let data = load_vector_bytes(v);

    let header = ContainerHeader::read_from(&mut Cursor::new(&data), None).unwrap();
    assert_eq!(header.quorum_slots.len(), 1);
    assert_eq!(header.quorum_slots[0].threshold_m, 2);
    assert_eq!(header.quorum_slots[0].total_shares_n, 3);

    let shares: Vec<RecoveryShare> = v
        .quorum_shares
        .as_ref()
        .unwrap()
        .iter()
        .map(|s| RecoveryShare::parse_armored(s).unwrap())
        .collect();
    assert_eq!(shares.len(), 3);

    // 1 share alone must fail
    assert!(
        unwrap_from_quorum_slot(&header.quorum_slots[0], std::slice::from_ref(&shares[0]),)
            .is_err()
    );

    // Every 2-of-3 pair must recover the identical DEK and decrypt identically
    for pair in [
        [shares[0].clone(), shares[1].clone()],
        [shares[0].clone(), shares[2].clone()],
        [shares[1].clone(), shares[2].clone()],
    ] {
        let dek = unwrap_from_quorum_slot(&header.quorum_slots[0], &pair)
            .expect("Any 2-of-3 golden share pair must unwrap DEK");
        let mut plain = Vec::new();
        let (_, len) = SyncDecryptor::decrypt(&mut Cursor::new(&data), &mut plain, &dek).unwrap();
        assert_eq!(len as usize, v.plaintext_len);
        assert_eq!(sha256_hex(&plain), v.plaintext_sha256);
    }
}

#[test]
fn test_golden_v3_package_archive() {
    let manifest = load_manifest();
    let v = find_vector(&manifest, "v3_package_archive");
    let data = load_vector_bytes(v);

    let header = ContainerHeader::read_from(&mut Cursor::new(&data), None).unwrap();
    let pass = v.passphrase.as_deref().unwrap();
    let dek = MultiRecipientEnvelope::unwrap_from_header(&header, Some(pass), None, None).unwrap();

    let mut plain = Vec::new();
    let (_, len) = SyncDecryptor::decrypt(&mut Cursor::new(&data), &mut plain, &dek).unwrap();
    assert_eq!(len as usize, v.plaintext_len);
    assert_eq!(sha256_hex(&plain), v.plaintext_sha256);

    let archive = PackageArchive::parse(plain).unwrap();
    assert_eq!(
        archive.manifest().root_name,
        v.package_root.as_deref().unwrap()
    );
    let (entry, is_pkg, init_src) = archive.read_python_module("demo_pkg").unwrap();
    assert!(is_pkg);
    assert_eq!(entry.path, "demo_pkg/__init__.py");
    assert_eq!(init_src, b"VERSION = \"v3-golden\"\n");
    assert_eq!(
        archive.read_entry("demo_pkg/data.txt").unwrap(),
        b"FerroSeal golden package asset\n"
    );
}

#[test]
#[ignore = "Run manually to regenerate committed golden test vectors"]
fn generate_golden_vectors() {
    let out_dir = vectors_dir();
    fs::create_dir_all(&out_dir).unwrap();

    let mut vectors = Vec::new();

    // 1. AES-256-GCM + Argon2id passphrase (multi-chunk 4 KiB)
    {
        let pass = "ferroseal-golden-passphrase-v3";
        let plaintext =
            b"FerroSeal Golden Vector #1 (AES-256-GCM multi-chunk) - 0123456789abcdef\n"
                .repeat(120);
        let dek = SecretKey::new([0x11u8; 32]);
        let kms = PassphraseProvider::new(pass, [0xA1u8; 16], 1024, 1, 1).unwrap();
        let wrapped = kms.wrap_key(&dek).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4096,
            wrapped,
            [0xA1u8; 16],
            1024,
            1,
            1,
        );
        header.file_id = [0x01u8; 16];
        header.base_iv = [0x21u8; 12];
        header.set_custom_metadata("vector_id", "v3_aes256gcm_passphrase");

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(&plaintext), &mut sealed, &dek, &mut header)
            .unwrap();
        fs::write(out_dir.join("v3_aes256gcm_passphrase.epkg"), &sealed).unwrap();

        vectors.push(GoldenVector {
            name: "v3_aes256gcm_passphrase".into(),
            file: "v3_aes256gcm_passphrase.epkg".into(),
            cipher: "AES-256-GCM".into(),
            compression: "None".into(),
            chunk_size: 4096,
            plaintext_len: plaintext.len(),
            plaintext_sha256: sha256_hex(&plaintext),
            container_sha256: sha256_hex(&sealed),
            passphrase: Some(pass.into()),
            hybrid_secret_key: None,
            quorum_threshold_m: None,
            quorum_shares: None,
            package_root: None,
        });
    }

    // 2. ChaCha20-Poly1305 + Zstd compression + Argon2id passphrase
    {
        let pass = "ferroseal-golden-chacha-zstd";
        let plaintext =
            b"FerroSeal Golden Vector #2 (ChaCha20-Poly1305 + Zstd streaming compression)\n"
                .repeat(200);
        let dek = SecretKey::new([0x22u8; 32]);
        let kms = PassphraseProvider::new(pass, [0xA2u8; 16], 1024, 1, 1).unwrap();
        let wrapped = kms.wrap_key(&dek).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            8192,
            wrapped,
            [0xA2u8; 16],
            1024,
            1,
            1,
        );
        header.file_id = [0x02u8; 16];
        header.base_iv = [0x22u8; 12];
        header.set_compression(CompressionAlgorithm::Zstd, 3);
        header.set_custom_metadata("vector_id", "v3_chacha20poly1305_zstd");

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(&plaintext), &mut sealed, &dek, &mut header)
            .unwrap();
        fs::write(out_dir.join("v3_chacha20poly1305_zstd.epkg"), &sealed).unwrap();

        vectors.push(GoldenVector {
            name: "v3_chacha20poly1305_zstd".into(),
            file: "v3_chacha20poly1305_zstd.epkg".into(),
            cipher: "ChaCha20-Poly1305".into(),
            compression: "Zstd".into(),
            chunk_size: 8192,
            plaintext_len: plaintext.len(),
            plaintext_sha256: sha256_hex(&plaintext),
            container_sha256: sha256_hex(&sealed),
            passphrase: Some(pass.into()),
            hybrid_secret_key: None,
            quorum_threshold_m: None,
            quorum_shares: None,
            package_root: None,
        });
    }

    // 3. Empty 0-byte plaintext edge case
    {
        let pass = "ferroseal-golden-empty";
        let plaintext: &[u8] = b"";
        let dek = SecretKey::new([0x33u8; 32]);
        let kms = PassphraseProvider::new(pass, [0xA3u8; 16], 1024, 1, 1).unwrap();
        let wrapped = kms.wrap_key(&dek).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            4096,
            wrapped,
            [0xA3u8; 16],
            1024,
            1,
            1,
        );
        header.file_id = [0x03u8; 16];
        header.base_iv = [0x23u8; 12];

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(plaintext), &mut sealed, &dek, &mut header)
            .unwrap();
        fs::write(out_dir.join("v3_aes256gcm_empty.epkg"), &sealed).unwrap();

        vectors.push(GoldenVector {
            name: "v3_aes256gcm_empty".into(),
            file: "v3_aes256gcm_empty.epkg".into(),
            cipher: "AES-256-GCM".into(),
            compression: "None".into(),
            chunk_size: 4096,
            plaintext_len: 0,
            plaintext_sha256: sha256_hex(plaintext),
            container_sha256: sha256_hex(&sealed),
            passphrase: Some(pass.into()),
            hybrid_secret_key: None,
            quorum_threshold_m: None,
            quorum_shares: None,
            package_root: None,
        });
    }

    // 4. Hybrid Post-Quantum X25519 + ML-KEM-768
    {
        let plaintext = b"FerroSeal Golden Vector #4 (Hybrid X25519 + ML-KEM-768 FIPS 203)";
        let dek = SecretKey::new([0x44u8; 32]);
        let (pk, sk) = HybridKem::generate_keypair();
        let slot = wrap_dek_for_hybrid_slot(&dek, &pk).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            65536,
            Vec::new(),
            [0xA4u8; 16],
            1024,
            1,
            1,
        );
        header.file_id = [0x04u8; 16];
        header.base_iv = [0x24u8; 12];
        header.set_recipients(vec![slot]);

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(plaintext), &mut sealed, &dek, &mut header)
            .unwrap();
        fs::write(out_dir.join("v3_hybrid_mlkem768_x25519.epkg"), &sealed).unwrap();

        vectors.push(GoldenVector {
            name: "v3_hybrid_mlkem768_x25519".into(),
            file: "v3_hybrid_mlkem768_x25519.epkg".into(),
            cipher: "AES-256-GCM".into(),
            compression: "None".into(),
            chunk_size: 65536,
            plaintext_len: plaintext.len(),
            plaintext_sha256: sha256_hex(plaintext),
            container_sha256: sha256_hex(&sealed),
            passphrase: None,
            hybrid_secret_key: Some(format_hybrid_secret_key(&sk).to_string()),
            quorum_threshold_m: None,
            quorum_shares: None,
            package_root: None,
        });
    }

    // 5. Shamir 2-of-3 Quorum Break-Glass Recovery
    {
        let plaintext = b"FerroSeal Golden Vector #5 (Shamir 2-of-3 GF(256) Quorum Recovery)";
        let dek = SecretKey::new([0x55u8; 32]);
        let (q_slot, shares) = wrap_for_quorum(&dek, 2, 3).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            65536,
            Vec::new(),
            [0xA5u8; 16],
            1024,
            1,
            1,
        );
        header.file_id = [0x05u8; 16];
        header.base_iv = [0x25u8; 12];
        header.quorum_slots.push(q_slot);

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(plaintext), &mut sealed, &dek, &mut header)
            .unwrap();
        fs::write(out_dir.join("v3_quorum_2of3.epkg"), &sealed).unwrap();

        vectors.push(GoldenVector {
            name: "v3_quorum_2of3".into(),
            file: "v3_quorum_2of3.epkg".into(),
            cipher: "ChaCha20-Poly1305".into(),
            compression: "None".into(),
            chunk_size: 65536,
            plaintext_len: plaintext.len(),
            plaintext_sha256: sha256_hex(plaintext),
            container_sha256: sha256_hex(&sealed),
            passphrase: None,
            hybrid_secret_key: None,
            quorum_threshold_m: Some(2),
            quorum_shares: Some(
                shares
                    .iter()
                    .map(RecoveryShare::to_armored_string)
                    .collect(),
            ),
            package_root: None,
        });
    }

    // 6. Encrypted Multi-File PackageArchive
    {
        let pass = "ferroseal-golden-package-v3";
        let mut builder = PackageBuilder::new("demo_pkg");
        builder.add_file(
            "demo_pkg/__init__.py",
            b"VERSION = \"v3-golden\"\n".to_vec(),
        );
        builder.add_file(
            "demo_pkg/data.txt",
            b"FerroSeal golden package asset\n".to_vec(),
        );
        let pkg_bytes = builder.finish().unwrap();

        let dek = SecretKey::new([0x66u8; 32]);
        let kms = PassphraseProvider::new(pass, [0xA6u8; 16], 1024, 1, 1).unwrap();
        let wrapped = kms.wrap_key(&dek).unwrap();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            65536,
            wrapped,
            [0xA6u8; 16],
            1024,
            1,
            1,
        );
        header.file_id = [0x06u8; 16];
        header.base_iv = [0x26u8; 12];
        header.set_compression(CompressionAlgorithm::Zstd, 3);

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(&pkg_bytes), &mut sealed, &dek, &mut header)
            .unwrap();
        fs::write(out_dir.join("v3_package_archive.epkg"), &sealed).unwrap();

        vectors.push(GoldenVector {
            name: "v3_package_archive".into(),
            file: "v3_package_archive.epkg".into(),
            cipher: "AES-256-GCM".into(),
            compression: "Zstd".into(),
            chunk_size: 65536,
            plaintext_len: pkg_bytes.len(),
            plaintext_sha256: sha256_hex(&pkg_bytes),
            container_sha256: sha256_hex(&sealed),
            passphrase: Some(pass.into()),
            hybrid_secret_key: None,
            quorum_threshold_m: None,
            quorum_shares: None,
            package_root: Some("demo_pkg".into()),
        });
    }

    let manifest = GoldenManifest {
        format_version: 3,
        generator: format!("ferroseal-crypto-agility v{}", env!("CARGO_PKG_VERSION")),
        vectors,
    };
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap() + "\n",
    )
    .unwrap();
}
