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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
    cmd.args(["keygen", "-o", eve_key_path.to_str().unwrap()])
        .assert()
        .success();

    // 4. Encrypt for Alice (passphrase), Bob (public key), Carol (public key)
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
    let mut cmd = Command::cargo_bin("epkg").unwrap();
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
