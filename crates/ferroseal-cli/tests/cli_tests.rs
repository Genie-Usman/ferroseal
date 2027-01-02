use assert_cmd::Command;
use predicates::prelude::*;
use std::fs::{create_dir_all, File};
use std::io::Write;
use tempfile::tempdir;

#[test]
fn test_cli_encrypt_decrypt_file_roundtrip() {
    let dir = tempdir().unwrap();
    let input_path = dir.path().join("secret.txt");
    let enc_path = dir.path().join("secret.txt.epkg");
    let dec_path = dir.path().join("secret_decrypted.txt");

    let original_content = b"Enterprise cryptographic payload - test data 1234567890!";
    std::fs::write(&input_path, original_content).unwrap();

    // 1. Encrypt
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "encrypt",
        input_path.to_str().unwrap(),
        enc_path.to_str().unwrap(),
        "--passphrase",
        "TestPass123!",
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

    // 2. Decrypt
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_path.to_str().unwrap(),
        dec_path.to_str().unwrap(),
        "--passphrase",
        "TestPass123!",
    ])
    .assert()
    .success();

    let decrypted_content = std::fs::read(&dec_path).unwrap();
    assert_eq!(decrypted_content, original_content);
}

#[test]
fn test_cli_inspect_text_and_json() {
    let dir = tempdir().unwrap();
    let input_path = dir.path().join("data.bin");
    let enc_path = dir.path().join("data.bin.epkg");

    std::fs::write(&input_path, b"Inspection test payload").unwrap();

    // Encrypt
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "encrypt",
        input_path.to_str().unwrap(),
        enc_path.to_str().unwrap(),
        "--passphrase",
        "InspectSecretKey",
        "--kdf-memory-kib",
        "1024",
        "--kdf-iterations",
        "1",
        "--kdf-parallelism",
        "1",
    ])
    .assert()
    .success();

    // 1. Text Inspect
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args(["inspect", enc_path.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("Container Metadata"))
        .stdout(predicate::str::contains("File ID"))
        .stdout(predicate::str::contains("Cipher Suite"))
        .stdout(predicate::str::contains("Argon2id"));

    // 2. JSON Inspect
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    let output = cmd
        .args(["inspect", enc_path.to_str().unwrap(), "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json_str = String::from_utf8(output).unwrap();
    let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(val["status"], "success");
    assert_eq!(val["container_version"], 3);
    assert!(val["file_id"].is_string());
    assert!(val["header_mac"].is_string());
}

#[test]
fn test_cli_stdin_stdout_piping() {
    let original_content = b"Streaming pipe through stdin and stdout 42!";

    // 1. Encrypt via pipe
    let mut enc_cmd = Command::cargo_bin("ferroseal").unwrap();
    let enc_output = enc_cmd
        .args([
            "encrypt",
            "--passphrase",
            "PipeSecretPass",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .write_stdin(original_content.as_slice())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert!(!enc_output.is_empty());
    assert_eq!(&enc_output[0..4], b"EPKG");

    // 2. Decrypt via pipe
    let mut dec_cmd = Command::cargo_bin("ferroseal").unwrap();
    let dec_output = dec_cmd
        .args(["decrypt", "--passphrase", "PipeSecretPass"])
        .write_stdin(enc_output.as_slice())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert_eq!(dec_output, original_content);
}

#[test]
fn test_cli_recursive_directory_batch() {
    let dir = tempdir().unwrap();
    let in_dir = dir.path().join("source_files");
    let sub_dir = in_dir.join("subfolder");
    let enc_dir = dir.path().join("encrypted_files");
    let dec_dir = dir.path().join("decrypted_files");

    create_dir_all(&sub_dir).unwrap();

    let file1 = in_dir.join("doc1.txt");
    let file2 = sub_dir.join("doc2.bin");

    File::create(&file1)
        .unwrap()
        .write_all(b"File 1 content")
        .unwrap();
    File::create(&file2)
        .unwrap()
        .write_all(b"File 2 nested content")
        .unwrap();

    // 1. Batch Encrypt
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "encrypt",
        in_dir.to_str().unwrap(),
        enc_dir.to_str().unwrap(),
        "-r",
        "--passphrase",
        "BatchPass123",
        "--kdf-memory-kib",
        "1024",
        "--kdf-iterations",
        "1",
        "--kdf-parallelism",
        "1",
    ])
    .assert()
    .success();

    assert!(enc_dir.join("doc1.txt.epkg").exists());
    assert!(enc_dir.join("subfolder").join("doc2.bin.epkg").exists());

    // 2. Batch Decrypt
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_dir.to_str().unwrap(),
        dec_dir.to_str().unwrap(),
        "-r",
        "--passphrase",
        "BatchPass123",
    ])
    .assert()
    .success();

    let dec_file1 = dec_dir.join("doc1.txt");
    let dec_file2 = dec_dir.join("subfolder").join("doc2.bin");

    assert_eq!(std::fs::read(&dec_file1).unwrap(), b"File 1 content");
    assert_eq!(std::fs::read(&dec_file2).unwrap(), b"File 2 nested content");
}

#[test]
fn test_cli_wrong_passphrase_fails() {
    let dir = tempdir().unwrap();
    let in_file = dir.path().join("test.bin");
    let enc_file = dir.path().join("test.bin.epkg");
    let dec_file = dir.path().join("test_out.bin");

    std::fs::write(&in_file, b"Confidential data").unwrap();

    // Encrypt
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "encrypt",
        in_file.to_str().unwrap(),
        enc_file.to_str().unwrap(),
        "--passphrase",
        "CorrectPassword",
        "--kdf-memory-kib",
        "1024",
        "--kdf-iterations",
        "1",
        "--kdf-parallelism",
        "1",
    ])
    .assert()
    .success();

    // Decrypt with wrong password must fail
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        enc_file.to_str().unwrap(),
        dec_file.to_str().unwrap(),
        "--passphrase",
        "WrongPassword",
    ])
    .assert()
    .failure();
}

#[test]
fn test_cli_info_command() {
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args(["info"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "CPU Cryptographic Hardware Capabilities",
        ))
        .stdout(predicate::str::contains("Recommended Default"));

    let mut cmd_json = Command::cargo_bin("ferroseal").unwrap();
    let output = cmd_json
        .args(["info", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let val: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(val["hardware_acceleration"].is_object());
    assert!(val["recommended_cipher"].is_string());
}

#[test]
fn test_cli_key_rotation() {
    let dir = tempdir().unwrap();
    let plain_path = dir.path().join("data.txt");
    let enc_path = dir.path().join("data.txt.epkg");
    let rotated_path = dir.path().join("data_rotated.txt.epkg");
    let dec_path = dir.path().join("data_dec.txt");

    let payload = b"Data before and after rotation 2026";
    std::fs::write(&plain_path, payload).unwrap();

    // 1. Encrypt with initial passphrase
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "encrypt",
        plain_path.to_str().unwrap(),
        enc_path.to_str().unwrap(),
        "--passphrase",
        "InitialPass123",
        "--kdf-memory-kib",
        "1024",
        "--kdf-iterations",
        "1",
        "--kdf-parallelism",
        "1",
    ])
    .assert()
    .success();

    // 2. Rotate with new passphrase
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "rotate",
        enc_path.to_str().unwrap(),
        rotated_path.to_str().unwrap(),
        "--old-passphrase",
        "InitialPass123",
        "--new-passphrase",
        "RotatedPass456",
    ])
    .assert()
    .success();

    // 3. Decrypt rotated container with new passphrase
    let mut cmd = Command::cargo_bin("ferroseal").unwrap();
    cmd.args([
        "decrypt",
        rotated_path.to_str().unwrap(),
        dec_path.to_str().unwrap(),
        "--passphrase",
        "RotatedPass456",
    ])
    .assert()
    .success();

    let decrypted = std::fs::read(&dec_path).unwrap();
    assert_eq!(decrypted, payload);
}

#[test]
fn test_cli_pack_module_output_flag_and_pack_help() {
    let dir = tempdir().unwrap();
    let mod_dir = dir.path().join("my_pkg");
    create_dir_all(&mod_dir).unwrap();
    std::fs::write(mod_dir.join("__init__.py"), b"VALUE = 42\n").unwrap();
    let out_path = dir.path().join("my_pkg_flag.epkg");

    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "pack-module",
            mod_dir.to_str().unwrap(),
            "--output",
            out_path.to_str().unwrap(),
            "--passphrase",
            "PackModPass123!",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .assert()
        .success();

    assert!(out_path.exists());

    Command::cargo_bin("ferroseal")
        .unwrap()
        .args(["pack", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--output"));
}

#[test]
fn test_cli_stdin_stdout_json_routes_metadata_to_stderr() {
    let original = b"Streaming binary stdout with JSON metadata on stderr!";

    let enc_out = Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "encrypt",
            "--passphrase",
            "JsonPipePass123!",
            "--json",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .write_stdin(original.as_slice())
        .assert()
        .success()
        .get_output()
        .clone();

    assert!(enc_out.stdout.starts_with(b"EPKG"));
    let enc_json: serde_json::Value = serde_json::from_slice(&enc_out.stderr).unwrap();
    assert_eq!(enc_json["status"], "success");

    let dec_out = Command::cargo_bin("ferroseal")
        .unwrap()
        .args(["decrypt", "--passphrase", "JsonPipePass123!", "--json"])
        .write_stdin(enc_out.stdout.as_slice())
        .assert()
        .success()
        .get_output()
        .clone();

    assert_eq!(dec_out.stdout, original);
    let dec_json: serde_json::Value = serde_json::from_slice(&dec_out.stderr).unwrap();
    assert_eq!(dec_json["status"], "success");
}

#[test]
fn test_cli_quorum_quiet_requires_out_dir_and_json_emits_shares() {
    let dir = tempdir().unwrap();
    let plain = dir.path().join("q.txt");
    let enc1 = dir.path().join("q1.epkg");
    let enc2 = dir.path().join("q2.epkg");
    std::fs::write(&plain, b"quorum output safety check").unwrap();

    // --create-quorum + --quiet without --quorum-out-dir must fail loudly
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "encrypt",
            plain.to_str().unwrap(),
            enc1.to_str().unwrap(),
            "--passphrase",
            "QuorumGuard123!",
            "--create-quorum",
            "2:3",
            "--quiet",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("quorum-out-dir"));

    // --create-quorum + --json without --quorum-out-dir emits quorum_shares in JSON
    let out = Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "encrypt",
            plain.to_str().unwrap(),
            enc2.to_str().unwrap(),
            "--passphrase",
            "QuorumGuard123!",
            "--create-quorum",
            "2:3",
            "--json",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let val: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let shares = val["quorum_shares"].as_array().unwrap();
    assert_eq!(shares.len(), 3);
}
