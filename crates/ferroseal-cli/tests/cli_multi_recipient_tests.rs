use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

#[test]
fn test_cli_multi_recipient_keygen_encrypt_decrypt_flow() {
    let dir = tempdir().unwrap();
    let bob_key_path = dir.path().join("bob.identity");
    let carol_key_path = dir.path().join("carol.identity");
    let eve_key_path = dir.path().join("eve.identity");

    let input_path = dir.path().join("confidential.pdf");
    let enc_path = dir.path().join("confidential.pdf.epkg");
    let dec_alice = dir.path().join("alice_out.pdf");
    let dec_bob = dir.path().join("bob_out.pdf");
    let dec_carol = dir.path().join("carol_out.pdf");
    let dec_eve = dir.path().join("eve_out.pdf");

    let payload = b"%PDF-1.7 Enterprise Multi-Recipient Encrypted Document Content 2026";
    std::fs::write(&input_path, payload).unwrap();

    // 1. Generate Bob's keypair
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    let bob_output = cmd
        .args(["keygen", "-o", bob_key_path.to_str().unwrap(), "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let bob_json: serde_json::Value = serde_json::from_slice(&bob_output).unwrap();
    let bob_pk = bob_json["public_key"].as_str().unwrap();
    assert!(bob_pk.starts_with("epkg-pub:"));
    assert!(bob_key_path.exists());

    // 2. Generate Carol's keypair
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    let carol_output = cmd
        .args(["keygen", "-o", carol_key_path.to_str().unwrap(), "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let carol_json: serde_json::Value = serde_json::from_slice(&carol_output).unwrap();
    let carol_pk = carol_json["public_key"].as_str().unwrap();

    // 3. Generate Eve's keypair (unauthorized)
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args(["keygen", "-o", eve_key_path.to_str().unwrap()])
        .assert()
        .success();

    // 4. Encrypt for Alice (passphrase), Bob (public key), Carol (public key)
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "encrypt",
        input_path.to_str().unwrap(),
        enc_path.to_str().unwrap(),
        "--passphrase",
        "AlicePassphrase2026!",
        "-R",
        bob_pk,
        "-R",
        carol_pk,
        "--kdf-memory-kib",
        "1024",
        "--kdf-iterations",
        "1",
        "--kdf-parallelism",
        "1",
    ])
    .assert()
    .success();

    assert!(enc_path.exists());

    // 5. Inspect container metadata
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    let inspect_out = cmd
        .args(["inspect", enc_path.to_str().unwrap(), "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out).unwrap();
    assert_eq!(inspect_json["recipients_count"], 3);

    // 6. Alice Decrypts (Passphrase)
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_path.to_str().unwrap(),
        dec_alice.to_str().unwrap(),
        "--passphrase",
        "AlicePassphrase2026!",
    ])
    .assert()
    .success();
    assert_eq!(std::fs::read(&dec_alice).unwrap(), payload);

    // 7. Bob Decrypts (Identity Key File, no passphrase prompted)
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_path.to_str().unwrap(),
        dec_bob.to_str().unwrap(),
        "-i",
        bob_key_path.to_str().unwrap(),
    ])
    .assert()
    .success();
    assert_eq!(std::fs::read(&dec_bob).unwrap(), payload);

    // 8. Carol Decrypts (Identity Key File)
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_path.to_str().unwrap(),
        dec_carol.to_str().unwrap(),
        "-i",
        carol_key_path.to_str().unwrap(),
    ])
    .assert()
    .success();
    assert_eq!(std::fs::read(&dec_carol).unwrap(), payload);

    // 9. Eve Attempts to Decrypt (Unauthorized Key -> Must Fail)
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_path.to_str().unwrap(),
        dec_eve.to_str().unwrap(),
        "-i",
        eve_key_path.to_str().unwrap(),
    ])
    .assert()
    .failure();

    // 10. Bob Verifies Container Without Decryption
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "verify",
        enc_path.to_str().unwrap(),
        "-i",
        bob_key_path.to_str().unwrap(),
    ])
    .assert()
    .success()
    .stdout(predicate::str::contains("Verified"));
}

#[test]
fn test_cli_hybrid_pq_ml_kem_768_and_large_header_roundtrip() {
    let dir = tempdir().unwrap();
    let input_path = dir.path().join("quantum_safe.bin");
    let enc_path = dir.path().join("quantum_safe.bin.epkg");
    let dec_path = dir.path().join("quantum_safe.dec");

    let payload = b"Post-quantum hybrid ML-KEM-768 + X25519 end-to-end CLI verification payload!";
    std::fs::write(&input_path, payload).unwrap();

    // Generate 5 Hybrid PQ recipients so the container header exceeds 4096 bytes (> 5.5 KB)
    let mut id_paths = Vec::new();
    let mut pub_paths = Vec::new();
    for i in 0..5 {
        let id_path = dir.path().join(format!("pq_user_{i}.key"));
        let pub_path = dir.path().join(format!("pq_user_{i}.pub"));
        let out = Command::cargo_bin("ferroseal")
            .unwrap()
            .args([
                "keygen",
                "--pq",
                "--output",
                id_path.to_str().unwrap(),
                "--pub-out",
                pub_path.to_str().unwrap(),
                "--json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let val: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(val["algorithm"], "x25519-ml-kem-768-hybrid");
        assert!(val["public_key"]
            .as_str()
            .unwrap()
            .starts_with("epkg-pq-pub:"));
        id_paths.push(id_path);
        pub_paths.push(pub_path);
    }

    // Unauthorized PQ key
    let eve_id = dir.path().join("eve_pq.key");
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args(["keygen", "--pq", "-o", eve_id.to_str().unwrap()])
        .assert()
        .success();

    // Encrypt using --recipient-file and --output (README Quickstart style)
    let mut enc_cmd = Command::cargo_bin("ferroseal").unwrap();
    enc_cmd.args([
        "encrypt",
        input_path.to_str().unwrap(),
        "--output",
        enc_path.to_str().unwrap(),
    ]);
    for pub_path in &pub_paths {
        enc_cmd.args(["--recipient-file", pub_path.to_str().unwrap()]);
    }
    enc_cmd.assert().success();

    // Inspect verifies 5 HybridPqc slots
    let inspect_out = Command::cargo_bin("ferroseal")
        .unwrap()
        .args(["inspect", enc_path.to_str().unwrap(), "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out).unwrap();
    assert_eq!(inspect_json["recipients_count"], 5);
    assert_eq!(inspect_json["recipients"][0]["slot_type"], "HybridPqc");

    // Verify with 5th PQ identity (tests header > 4096 bytes)
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "verify",
            enc_path.to_str().unwrap(),
            "-i",
            id_paths[4].to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Verified"));

    // Decrypt using --output and 5th PQ identity
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "decrypt",
            enc_path.to_str().unwrap(),
            "--output",
            dec_path.to_str().unwrap(),
            "-i",
            id_paths[4].to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(std::fs::read(&dec_path).unwrap(), payload);

    // Unauthorized PQ identity must fail
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "decrypt",
            enc_path.to_str().unwrap(),
            "--output",
            dir.path().join("eve_out.bin").to_str().unwrap(),
            "-i",
            eve_id.to_str().unwrap(),
        ])
        .assert()
        .failure();
}

#[test]
fn test_cli_recursive_fails_closed_and_supports_pq_recipients() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src");
    let enc_dir = dir.path().join("enc");
    let dec_dir = dir.path().join("dec");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("note.txt"), b"top secret recursive file").unwrap();

    // 1. Recursive without credentials in non-interactive mode must fail closed
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "encrypt",
            src_dir.to_str().unwrap(),
            "--output",
            enc_dir.to_str().unwrap(),
            "--recursive",
        ])
        .assert()
        .failure();

    // 2. Recursive with PQ recipient file succeeds and NEVER uses a hardcoded fallback password
    let id_path = dir.path().join("dir_pq.key");
    let pub_path = dir.path().join("dir_pq.pub");
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "keygen",
            "--pq",
            "-o",
            id_path.to_str().unwrap(),
            "--pub-out",
            pub_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "encrypt",
            src_dir.to_str().unwrap(),
            "--output",
            enc_dir.to_str().unwrap(),
            "--recursive",
            "--recipient-file",
            pub_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    // Attempting to decrypt with legacy hardcoded string must fail
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "decrypt",
            enc_dir.to_str().unwrap(),
            "--output",
            dec_dir.to_str().unwrap(),
            "--recursive",
            "--passphrase",
            "DefaultDirectoryPassphrase",
        ])
        .assert()
        .failure();

    // Decrypting with the real PQ identity succeeds
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "decrypt",
            enc_dir.to_str().unwrap(),
            "--output",
            dec_dir.to_str().unwrap(),
            "--recursive",
            "-i",
            id_path.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(
        std::fs::read(dec_dir.join("note.txt")).unwrap(),
        b"top secret recursive file"
    );
}

#[test]
fn test_cli_rotate_inplace_and_output_flag_and_quorum_alias() {
    let dir = tempdir().unwrap();
    let input_path = dir.path().join("data.bin");
    let enc_path = dir.path().join("data.bin.epkg");
    let rotated_path = dir.path().join("data_rotated.epkg");
    let dec_path = dir.path().join("data.dec");
    let shares_dir = dir.path().join("shares");

    std::fs::write(&input_path, b"rotation and quickstart flag check").unwrap();

    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "encrypt",
            input_path.to_str().unwrap(),
            "--output",
            enc_path.to_str().unwrap(),
            "--passphrase",
            "OldPass1!",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .assert()
        .success();

    // Rotate with --output flag
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "rotate",
            enc_path.to_str().unwrap(),
            "--output",
            rotated_path.to_str().unwrap(),
            "--old-passphrase",
            "OldPass1!",
            "--new-passphrase",
            "NewPass2!",
        ])
        .assert()
        .success();

    // Rotate in-place (verifies atomic replacement on Windows & Unix)
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "rotate",
            rotated_path.to_str().unwrap(),
            "--old-passphrase",
            "NewPass2!",
            "--new-passphrase",
            "FinalPass3!",
        ])
        .assert()
        .success();

    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "decrypt",
            rotated_path.to_str().unwrap(),
            "--output",
            dec_path.to_str().unwrap(),
            "--passphrase",
            "FinalPass3!",
        ])
        .assert()
        .success();
    assert_eq!(
        std::fs::read(&dec_path).unwrap(),
        b"rotation and quickstart flag check"
    );

    // Quorum split with --output-dir alias
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "quorum",
            "split",
            "--threshold",
            "2",
            "--shares",
            "3",
            "--output-dir",
            shares_dir.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert!(shares_dir.join("share_1_of_3.epkgshare").exists());
}
