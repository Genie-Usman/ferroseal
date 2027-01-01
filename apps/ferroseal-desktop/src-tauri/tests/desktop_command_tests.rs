//! Integration tests for ferroseal-desktop core command handlers and streaming workflows.

use ferroseal_desktop_lib::commands::{
    execute_decryption_core, execute_encryption_core, execute_rotation_core,
    execute_verification_core, generate_keypair, generate_pq_keypair, get_hardware_info,
    inspect_container, quorum_reconstruct, quorum_split,
};
use ferroseal_desktop_lib::types::{
    DecryptRequest, EncryptRequest, ProgressEventPayload, QuorumReconstructRequest,
    QuorumSplitRequest, RotateRequest, VerifyRequest,
};
use std::fs::File;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;

#[test]
fn test_desktop_hardware_info() {
    let hw = get_hardware_info().expect("Hardware info detection should succeed");
    assert!(hw.cpu_cores >= 1);
    assert!(!hw.recommended_cipher.is_empty());
}

#[test]
fn test_desktop_keypair_generation() {
    let kp = generate_keypair().expect("Keypair generation should succeed");
    assert!(kp.public_key.starts_with("epkg-pub:"));
    assert!(kp.secret_key.starts_with("epkg-sec:"));
}

#[test]
fn test_desktop_encrypt_decrypt_passphrase() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("desktop_payload.dat");
    let out_path = tmp.path().join("desktop_payload.dat.epkg");
    let dec_path = tmp.path().join("desktop_payload.dat.dec");

    // 1 MB test payload
    let test_data = vec![0x42u8; 1024 * 1024 + 12345];
    {
        let mut f = File::create(&in_path).unwrap();
        f.write_all(&test_data).unwrap();
    }

    let progress_events = Arc::new(Mutex::new(Vec::<ProgressEventPayload>::new()));
    let pe_clone = Arc::clone(&progress_events);

    let cancel_flag = Arc::new(AtomicBool::new(false));

    let req = EncryptRequest {
        input_path: in_path.to_str().unwrap().to_string(),
        output_path: Some(out_path.to_str().unwrap().to_string()),
        passphrase: Some("TestDesktopPassword2026!".into()),
        key_file_path: None,
        recipients: vec![],
        cipher: "Aes256Gcm".into(),
        compress: "zstd".into(),
        compress_level: 3,
        chunk_size: 64 * 1024,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        threads: Some(2),
        is_sfx: false,
        sfx_gui: false,
        app_icon_path: None,
    };

    let summary = execute_encryption_core(
        "job-1",
        &cancel_flag,
        req,
        Some(Arc::new(move |p| {
            pe_clone.lock().unwrap().push(p);
        })),
    )
    .expect("Desktop encryption should succeed");

    assert!(out_path.exists());
    assert!(summary.bytes_encrypted > 0);
    assert_eq!(summary.recipient_count, 1);

    // Verify container non-decryptingly
    let inspection = inspect_container(out_path.to_str().unwrap().to_string())
        .expect("Inspection should succeed");
    assert_eq!(inspection.recipient_slots.len(), 1);
    assert_eq!(inspection.compression_algorithm, "Zstd");

    // Decrypt
    let dec_req = DecryptRequest {
        input_path: out_path.to_str().unwrap().to_string(),
        output_path: Some(dec_path.to_str().unwrap().to_string()),
        passphrase: Some("TestDesktopPassword2026!".into()),
        key_file_path: None,
        secret_key: None,
        shares: vec![],
    };

    let dec_summary = execute_decryption_core("job-2", &cancel_flag, dec_req, None)
        .expect("Desktop decryption should succeed");

    assert_eq!(dec_summary.bytes_decrypted, test_data.len() as u64);

    let decrypted_bytes = std::fs::read(&dec_path).unwrap();
    assert_eq!(decrypted_bytes, test_data);
}

#[test]
fn test_desktop_multi_recipient_x25519() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("secret_document.txt");
    let out_path = tmp.path().join("secret_document.txt.epkg");
    let dec_path = tmp.path().join("secret_document.txt.dec");

    let test_data = b"FerroSeal Desktop Multi-Recipient Verification 2026";
    std::fs::write(&in_path, test_data).unwrap();

    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();

    let cancel_flag = Arc::new(AtomicBool::new(false));

    let req = EncryptRequest {
        input_path: in_path.to_str().unwrap().to_string(),
        output_path: Some(out_path.to_str().unwrap().to_string()),
        passphrase: None,
        key_file_path: None,
        recipients: vec![alice.public_key.clone(), bob.public_key.clone()],
        cipher: "ChaCha20Poly1305".into(),
        compress: "none".into(),
        compress_level: 0,
        chunk_size: 64 * 1024,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        threads: None,
        is_sfx: false,
        sfx_gui: false,
        app_icon_path: None,
    };

    let summary = execute_encryption_core("job-3", &cancel_flag, req, None)
        .expect("Multi-recipient encryption should succeed");
    assert_eq!(summary.recipient_count, 2);

    // Inspect
    let inspection = inspect_container(out_path.to_str().unwrap().to_string()).unwrap();
    assert_eq!(inspection.recipient_slots.len(), 2);

    // Decrypt with Bob's key
    let dec_req = DecryptRequest {
        input_path: out_path.to_str().unwrap().to_string(),
        output_path: Some(dec_path.to_str().unwrap().to_string()),
        passphrase: None,
        key_file_path: None,
        secret_key: Some(bob.secret_key),
        shares: vec![],
    };

    let dec_summary = execute_decryption_core("job-4", &cancel_flag, dec_req, None)
        .expect("Decryption with Bob's key should succeed");
    assert_eq!(dec_summary.bytes_decrypted, test_data.len() as u64);

    let dec_bytes = std::fs::read(&dec_path).unwrap();
    assert_eq!(dec_bytes, test_data);
}

#[test]
fn test_desktop_hybrid_pqc_ml_kem_768_roundtrip() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("pq_archive.bin");
    let out_path = tmp.path().join("pq_archive.bin.epkg");
    let dec_path = tmp.path().join("pq_archive.dec");

    let test_data = b"FerroSeal Desktop Post-Quantum ML-KEM-768 + X25519 Test Payload";
    std::fs::write(&in_path, test_data).unwrap();

    let alice_pq = generate_pq_keypair().expect("PQ keypair generation should succeed");
    assert!(alice_pq.public_key.starts_with("epkg-pq-pub:"));
    assert!(alice_pq.secret_key.starts_with("epkg-pq-sec:"));

    let eve_pq = generate_pq_keypair().unwrap();
    let cancel_flag = Arc::new(AtomicBool::new(false));

    let req = EncryptRequest {
        input_path: in_path.to_str().unwrap().to_string(),
        output_path: Some(out_path.to_str().unwrap().to_string()),
        passphrase: None,
        key_file_path: None,
        recipients: vec![alice_pq.public_key.clone()],
        cipher: "Aes256Gcm".into(),
        compress: "zstd".into(),
        compress_level: 3,
        chunk_size: 64 * 1024,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        threads: None,
        is_sfx: false,
        sfx_gui: false,
        app_icon_path: None,
    };

    let summary = execute_encryption_core("job-pq-1", &cancel_flag, req, None)
        .expect("Desktop PQ encryption should succeed");
    assert_eq!(summary.recipient_count, 1);

    let inspection = inspect_container(out_path.to_str().unwrap().to_string()).unwrap();
    assert_eq!(inspection.recipient_slots.len(), 1);
    assert!(inspection.recipient_slots[0]
        .slot_type
        .contains("ML-KEM-768"));

    // Decrypt with Alice's PQ secret key
    let dec_req = DecryptRequest {
        input_path: out_path.to_str().unwrap().to_string(),
        output_path: Some(dec_path.to_str().unwrap().to_string()),
        passphrase: None,
        key_file_path: None,
        secret_key: Some(alice_pq.secret_key),
        shares: vec![],
    };
    let dec_summary = execute_decryption_core("job-pq-2", &cancel_flag, dec_req, None)
        .expect("Desktop PQ decryption should succeed");
    assert_eq!(dec_summary.bytes_decrypted, test_data.len() as u64);
    assert_eq!(std::fs::read(&dec_path).unwrap(), test_data);

    // Unauthorized PQ key must fail
    let bad_req = DecryptRequest {
        input_path: out_path.to_str().unwrap().to_string(),
        output_path: Some(tmp.path().join("bad.dec").to_str().unwrap().to_string()),
        passphrase: None,
        key_file_path: None,
        secret_key: Some(eve_pq.secret_key),
        shares: vec![],
    };
    assert!(execute_decryption_core("job-pq-3", &cancel_flag, bad_req, None).is_err());
}

#[test]
fn test_desktop_verify_rotate_and_quorum_workflows() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("verify_rotate.bin");
    let epkg_path = tmp.path().join("verify_rotate.epkg");
    let dec_path = tmp.path().join("verify_rotate.dec");

    let payload = b"FerroSeal Desktop Verify + In-Place Rotate + Shamir Quorum Test";
    std::fs::write(&in_path, payload).unwrap();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    execute_encryption_core(
        "job-vr-1",
        &cancel_flag,
        EncryptRequest {
            input_path: in_path.to_str().unwrap().to_string(),
            output_path: Some(epkg_path.to_str().unwrap().to_string()),
            passphrase: Some("OldDesktopPass1!".into()),
            key_file_path: None,
            recipients: vec![],
            cipher: "Aes256Gcm".into(),
            compress: "zstd".into(),
            compress_level: 3,
            chunk_size: 64 * 1024,
            kdf_memory_kib: 1024,
            kdf_iterations: 1,
            kdf_parallelism: 1,
            threads: Some(1),
            is_sfx: false,
            sfx_gui: false,
            app_icon_path: None,
        },
        None,
    )
    .expect("encrypt should succeed");

    // 1. Verify container without writing plaintext
    let ver = execute_verification_core(VerifyRequest {
        input_path: epkg_path.to_str().unwrap().to_string(),
        passphrase: Some("OldDesktopPass1!".into()),
        secret_key: None,
        shares: vec![],
    })
    .expect("verification should succeed");
    assert!(ver.valid);
    assert_eq!(ver.total_chunks, 1);

    // 2. Rotate in-place
    let rot = execute_rotation_core(RotateRequest {
        input_path: epkg_path.to_str().unwrap().to_string(),
        output_path: None,
        old_passphrase: "OldDesktopPass1!".into(),
        new_passphrase: "NewDesktopPass2!".into(),
    })
    .expect("in-place rotation should succeed");
    assert!(rot.chunk_bytes_copied > 0);

    // Old passphrase must fail verify; new passphrase must succeed decrypt
    assert!(execute_verification_core(VerifyRequest {
        input_path: epkg_path.to_str().unwrap().to_string(),
        passphrase: Some("OldDesktopPass1!".into()),
        secret_key: None,
        shares: vec![],
    })
    .is_err());

    execute_decryption_core(
        "job-vr-2",
        &cancel_flag,
        DecryptRequest {
            input_path: epkg_path.to_str().unwrap().to_string(),
            output_path: Some(dec_path.to_str().unwrap().to_string()),
            passphrase: Some("NewDesktopPass2!".into()),
            key_file_path: None,
            secret_key: None,
            shares: vec![],
        },
        None,
    )
    .expect("decrypt with rotated passphrase should succeed");
    assert_eq!(std::fs::read(&dec_path).unwrap(), payload);

    // 3. Shamir 3-of-5 split & reconstruct
    let split = quorum_split(QuorumSplitRequest {
        threshold_m: 3,
        total_shares_n: 5,
        secret_hex: None,
    })
    .expect("quorum split should succeed");
    assert_eq!(split.shares.len(), 5);

    let rec = quorum_reconstruct(QuorumReconstructRequest {
        shares: vec![
            split.shares[0].clone(),
            split.shares[2].clone(),
            split.shares[4].clone(),
        ],
    })
    .expect("quorum reconstruct should succeed");
    assert_eq!(rec.secret_hex, split.secret_hex);
    assert_eq!(rec.shares_used, 3);
}

#[test]
fn test_desktop_cancellation_and_cleanup() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("large_payload.dat");
    let out_path = tmp.path().join("large_payload.dat.epkg");

    // 2 MB test data
    let test_data = vec![0x99u8; 2 * 1024 * 1024];
    std::fs::write(&in_path, &test_data).unwrap();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&cancel_flag);

    // Trigger cancellation immediately on first progress callback
    let progress_cb = Arc::new(move |_: ProgressEventPayload| {
        flag_clone.store(true, Ordering::Relaxed);
    });

    let req = EncryptRequest {
        input_path: in_path.to_str().unwrap().to_string(),
        output_path: Some(out_path.to_str().unwrap().to_string()),
        passphrase: Some("CancelMePass123!".into()),
        key_file_path: None,
        recipients: vec![],
        cipher: "Aes256Gcm".into(),
        compress: "none".into(),
        compress_level: 0,
        chunk_size: 16 * 1024,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        threads: Some(1),
        is_sfx: false,
        sfx_gui: false,
        app_icon_path: None,
    };

    let result = execute_encryption_core("job-cancel", &cancel_flag, req, Some(progress_cb));
    assert!(result.is_err(), "Job should have failed on cancellation");
    assert!(
        !out_path.exists(),
        "Cancelled output file must be cleaned up"
    );
}

#[test]
fn test_desktop_sfx_packing() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("edward_burns_mock.exe");
    let out_path = tmp.path().join("edward_burns_protected.exe");

    let test_data = b"MOCK_EXECUTABLE_PAYLOAD_FOR_SFX_TESTING";
    std::fs::write(&in_path, test_data).unwrap();

    let cancel_flag = Arc::new(AtomicBool::new(false));

    let req = EncryptRequest {
        input_path: in_path.to_str().unwrap().to_string(),
        output_path: Some(out_path.to_str().unwrap().to_string()),
        passphrase: Some("SfxPassword2026!".into()),
        key_file_path: None,
        recipients: vec![],
        cipher: "Aes256Gcm".into(),
        compress: "zstd".into(),
        compress_level: 3,
        chunk_size: 64 * 1024,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        threads: Some(2),
        is_sfx: true,
        sfx_gui: false,
        app_icon_path: None,
    };

    let summary = execute_encryption_core("job-sfx", &cancel_flag, req, None)
        .expect("SFX packing should succeed");

    assert!(out_path.exists());
    let sfx_len = std::fs::metadata(&out_path).unwrap().len();
    assert!(sfx_len > 64);
    assert_eq!(summary.bytes_encrypted, sfx_len);

    // Verify 64-byte SFX trailer
    use std::io::{Read, Seek, SeekFrom};
    let mut file = File::open(&out_path).unwrap();
    file.seek(SeekFrom::End(-64)).unwrap();
    let mut trailer = [0u8; 64];
    file.read_exact(&mut trailer).unwrap();
    assert_eq!(&trailer[56..64], b"EPKGSFX\0");
}

#[test]
fn test_desktop_slint_gui_sfx_packing() {
    let tmp = tempdir().expect("tempdir creation");
    let in_path = tmp.path().join("protected_gui_mock.exe");
    let out_path = tmp.path().join("protected_gui_launcher.exe");

    std::fs::write(&in_path, b"MOCK_EXECUTABLE_FOR_SLINT_GUI_SFX").unwrap();
    let cancel_flag = Arc::new(AtomicBool::new(false));

    let req = EncryptRequest {
        input_path: in_path.to_str().unwrap().to_string(),
        output_path: Some(out_path.to_str().unwrap().to_string()),
        passphrase: Some("SlintSfxPassword2026!".into()),
        key_file_path: None,
        recipients: vec![],
        cipher: "Aes256Gcm".into(),
        compress: "zstd".into(),
        compress_level: 3,
        chunk_size: 64 * 1024,
        kdf_memory_kib: 1024,
        kdf_iterations: 1,
        kdf_parallelism: 1,
        threads: Some(2),
        is_sfx: true,
        sfx_gui: true,
        app_icon_path: None,
    };

    let summary = execute_encryption_core("job-sfx-gui", &cancel_flag, req, None)
        .expect("Slint GUI SFX packing should succeed");

    assert!(out_path.exists());
    let sfx_len = std::fs::metadata(&out_path).unwrap().len();
    assert!(sfx_len > 64);
    assert_eq!(summary.bytes_encrypted, sfx_len);

    use std::io::{Read, Seek, SeekFrom};
    let mut file = File::open(&out_path).unwrap();
    file.seek(SeekFrom::End(-64)).unwrap();
    let mut trailer = [0u8; 64];
    file.read_exact(&mut trailer).unwrap();
    assert_eq!(&trailer[56..64], b"EPKGSFX\0");
}
