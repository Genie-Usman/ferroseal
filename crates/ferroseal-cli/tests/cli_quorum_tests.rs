//! End-to-End CLI Integration Tests for Shamir Quorum Break-Glass Emergency Recovery.

use std::fs;
use std::process::Command;
use tempfile::tempdir;

fn get_epkg_bin() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_ferroseal"))
}

#[test]
fn test_cli_quorum_split_reconstruct_encrypt_decrypt_flow() {
    let epkg = get_epkg_bin();
    let dir = tempdir().unwrap();
    let shares_dir = dir.path().join("quorum_shares");
    let input_file = dir.path().join("sensitive_corp_secrets.docx");
    let encrypted_file = dir.path().join("sensitive_corp_secrets.docx.epkg");
    let decrypted_file = dir.path().join("recovered_secrets.docx");

    let secret_payload = b"CRITICAL INFRASTRUCTURE RECOVERY KEYS & TLS ROOT CERTS 2026";
    fs::write(&input_file, secret_payload).unwrap();

    // 1. Test `epkg quorum split`
    let split_status = Command::new(&epkg)
        .arg("quorum")
        .arg("split")
        .arg("--threshold")
        .arg("3")
        .arg("--shares")
        .arg("5")
        .arg("--out-dir")
        .arg(&shares_dir)
        .status()
        .expect("Failed to execute epkg quorum split");
    assert!(split_status.success());

    // Verify 5 share files exist
    for i in 1..=5 {
        let share_path = shares_dir.join(format!("share_{}_of_5.epkgshare", i));
        assert!(share_path.exists(), "Missing share file: {:?}", share_path);
        let content = fs::read_to_string(&share_path).unwrap();
        assert!(content.contains("epkg-share1-"));
    }

    // 2. Test `epkg quorum reconstruct` using shares 1, 2, 4
    let recon_output = Command::new(&epkg)
        .arg("--json")
        .arg("quorum")
        .arg("reconstruct")
        .arg("--shares")
        .arg(shares_dir.join("share_1_of_5.epkgshare"))
        .arg("--shares")
        .arg(shares_dir.join("share_2_of_5.epkgshare"))
        .arg("--shares")
        .arg(shares_dir.join("share_4_of_5.epkgshare"))
        .output()
        .expect("Failed to execute epkg quorum reconstruct");
    assert!(recon_output.status.success());
    let recon_json: serde_json::Value =
        serde_json::from_slice(&recon_output.stdout).expect("Invalid JSON output from reconstruct");
    assert_eq!(recon_json["status"], "success");
    assert_eq!(recon_json["shares_provided"], 3);

    // 3. Encrypt file with inline quorum creation (`--create-quorum 3:5`)
    let inline_shares_dir = dir.path().join("inline_shares");
    let enc_status = Command::new(&epkg)
        .arg("encrypt")
        .arg(&input_file)
        .arg(&encrypted_file)
        .arg("--create-quorum")
        .arg("3:5")
        .arg("--quorum-out-dir")
        .arg(&inline_shares_dir)
        .status()
        .expect("Failed to execute epkg encrypt --create-quorum");
    assert!(enc_status.success());
    assert!(encrypted_file.exists());

    // 4. Test `epkg inspect` displays Quorum Recovery Slot
    let inspect_output = Command::new(&epkg)
        .arg("--json")
        .arg("inspect")
        .arg(&encrypted_file)
        .output()
        .expect("Failed to inspect container");
    assert!(inspect_output.status.success());
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&inspect_output.stdout).expect("Invalid JSON output from inspect");
    assert_eq!(inspect_json["quorum_slots_count"], 1);
    assert_eq!(inspect_json["quorum_slots"][0]["threshold_m"], 3);
    assert_eq!(inspect_json["quorum_slots"][0]["total_shares_n"], 5);

    // 5. Test `epkg decrypt` with 3 valid shares (#1, #3, #5)
    let dec_status = Command::new(&epkg)
        .arg("decrypt")
        .arg(&encrypted_file)
        .arg(&decrypted_file)
        .arg("--shares")
        .arg(inline_shares_dir.join("share_1_of_5.epkgshare"))
        .arg("--shares")
        .arg(inline_shares_dir.join("share_3_of_5.epkgshare"))
        .arg("--shares")
        .arg(inline_shares_dir.join("share_5_of_5.epkgshare"))
        .status()
        .expect("Failed to execute epkg decrypt with shares");
    assert!(dec_status.success());
    assert_eq!(fs::read(&decrypted_file).unwrap(), secret_payload);

    // 6. Test `epkg decrypt` with only 2 shares (must FAIL)
    let dec_fail_status = Command::new(&epkg)
        .arg("decrypt")
        .arg(&encrypted_file)
        .arg(dir.path().join("fail_out.txt"))
        .arg("--shares")
        .arg(inline_shares_dir.join("share_1_of_5.epkgshare"))
        .arg("--shares")
        .arg(inline_shares_dir.join("share_2_of_5.epkgshare"))
        .status()
        .expect("Failed to execute epkg decrypt with insufficient shares");
    assert!(
        !dec_fail_status.success(),
        "Decryption with 2 shares must fail threshold of 3!"
    );

    // 7. Test `epkg verify` with 3 valid shares (#2, #4, #5)
    let verify_status = Command::new(&epkg)
        .arg("verify")
        .arg(&encrypted_file)
        .arg("--shares")
        .arg(inline_shares_dir.join("share_2_of_5.epkgshare"))
        .arg("--shares")
        .arg(inline_shares_dir.join("share_4_of_5.epkgshare"))
        .arg("--shares")
        .arg(inline_shares_dir.join("share_5_of_5.epkgshare"))
        .status()
        .expect("Failed to execute epkg verify with shares");
    assert!(verify_status.success());
}
