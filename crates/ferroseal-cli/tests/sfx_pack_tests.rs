use ferroseal_core::format::ContainerHeader;
use ferroseal_core::stream::SyncDecryptor;
use ferroseal_local_kms::{KmsProvider, PassphraseProvider};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use tempfile::NamedTempFile;

const SFX_MAGIC: &[u8; 8] = b"EPKGSFX\0";

#[test]
fn test_sfx_trailer_packing_and_unpacking_structure() {
    let passphrase = "SecureSfxPassphrase2026!";
    let original_payload = b"Hello from inside the self-decrypting SFX container!";

    // 1. Mock stub bytes (simulating ferroseal-sfx.exe)
    let stub_bytes = vec![0x90u8; 1024]; // 1KB mock stub

    // 2. Encrypt payload into .epkg container
    let dek = ferroseal_core::memory::SecretKey::generate();
    let kms = PassphraseProvider::new_with_fresh_salt(passphrase, 1024, 1, 1).unwrap();
    let wrapped_dek = kms.wrap_key(&dek).unwrap();

    let mut header = ContainerHeader::new(
        ferroseal_core::CipherSuite::Aes256Gcm,
        64 * 1024,
        wrapped_dek,
        kms.salt,
        1024,
        1,
        1,
    );

    let mut encrypted_container = Vec::new();
    ferroseal_core::stream::SyncEncryptor::encrypt(
        &mut Cursor::new(original_payload),
        &mut encrypted_container,
        &dek,
        &mut header,
    )
    .unwrap();

    // 3. Build 64-byte SFX Trailer
    let stub_len = stub_bytes.len() as u64;
    let payload_len = encrypted_container.len() as u64;
    let filename = "test_app.exe";

    let mut trailer = [0u8; 64];
    trailer[0..8].copy_from_slice(&stub_len.to_le_bytes());
    trailer[8..16].copy_from_slice(&payload_len.to_le_bytes());
    let name_bytes = filename.as_bytes();
    trailer[16..16 + name_bytes.len()].copy_from_slice(name_bytes);
    trailer[56..64].copy_from_slice(SFX_MAGIC);

    // 4. Assemble mock SFX binary
    let mut sfx_file = NamedTempFile::new().unwrap();
    sfx_file.write_all(&stub_bytes).unwrap();
    sfx_file.write_all(&encrypted_container).unwrap();
    sfx_file.write_all(&trailer).unwrap();
    sfx_file.flush().unwrap();

    // 5. Verify parsing and extraction from the SFX file
    let mut reader = File::open(sfx_file.path()).unwrap();
    let file_len = reader.metadata().unwrap().len();
    assert_eq!(file_len, stub_len + payload_len + 64);

    // Read trailer
    reader.seek(SeekFrom::End(-64)).unwrap();
    let mut read_trailer = [0u8; 64];
    reader.read_exact(&mut read_trailer).unwrap();

    assert_eq!(&read_trailer[56..64], SFX_MAGIC);
    let parsed_offset = u64::from_le_bytes(read_trailer[0..8].try_into().unwrap());
    let parsed_len = u64::from_le_bytes(read_trailer[8..16].try_into().unwrap());

    assert_eq!(parsed_offset, stub_len);
    assert_eq!(parsed_len, payload_len);

    // Read and decrypt embedded container
    reader.seek(SeekFrom::Start(parsed_offset)).unwrap();
    let mut read_container = vec![0u8; parsed_len as usize];
    reader.read_exact(&mut read_container).unwrap();

    let mut peek_buf = vec![0u8; 1024];
    let n = Cursor::new(&read_container).read(&mut peek_buf).unwrap();
    let read_header = ContainerHeader::read_from(&mut Cursor::new(&peek_buf[..n]), None).unwrap();

    let kms_decrypt = PassphraseProvider::new(
        passphrase,
        read_header.kdf_salt,
        read_header.kdf_memory_kib,
        read_header.kdf_iterations,
        read_header.kdf_parallelism,
    )
    .unwrap();

    let recovered_dek = kms_decrypt.unwrap_key(&read_header.wrapped_dek).unwrap();
    assert_eq!(dek, recovered_dek);

    let mut decrypted_payload = Vec::new();
    SyncDecryptor::decrypt(
        &mut Cursor::new(&read_container),
        &mut decrypted_payload,
        &recovered_dek,
    )
    .unwrap();

    assert_eq!(&decrypted_payload, original_payload);
}

#[test]
fn test_sfx_trailer_filename_masking_roundtrip() {
    let salt = [0x42u8; 16];
    let original_name = "EnterpriseApp.exe";

    let masked = ferroseal_core::format::mask_sfx_filename(original_name, &salt);
    // Verify that the masked bytes do NOT match the original plaintext ASCII
    assert_ne!(&masked[..original_name.len()], original_name.as_bytes());

    let recovered = ferroseal_core::format::unmask_sfx_filename(&masked, &salt);
    assert_eq!(recovered, original_name);
}

#[test]
fn test_cli_pack_end_to_end_output_flag_positional_and_same_file_guard() {
    use assert_cmd::Command;
    use ferroseal_core::format::find_sfx_trailer;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let mock_stub = dir.path().join("mock_stub.exe");
    let payload_file = dir.path().join("hello_app.exe");
    let out_flag_sfx = dir.path().join("packed_via_flag.exe");
    let out_pos_sfx = dir.path().join("packed_via_pos.exe");

    let stub_bytes = vec![0x90u8; 2048];
    let payload_bytes = b"Simulated executable payload bytes for FerroSeal CLI pack E2E test!";
    std::fs::write(&mock_stub, &stub_bytes).unwrap();
    std::fs::write(&payload_file, payload_bytes).unwrap();

    // 1. Pack using `--output` (matches README.md hero command — C5)
    let json_out = Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "pack",
            payload_file.to_str().unwrap(),
            "--stub",
            mock_stub.to_str().unwrap(),
            "--output",
            out_flag_sfx.to_str().unwrap(),
            "--passphrase",
            "CliPackPass2026!",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(parsed["status"], "success");
    assert!(out_flag_sfx.exists());

    // 2. Pack using positional output argument
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "pack",
            payload_file.to_str().unwrap(),
            out_pos_sfx.to_str().unwrap(),
            "--stub",
            mock_stub.to_str().unwrap(),
            "--passphrase",
            "CliPackPass2026!",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .assert()
        .success();
    assert!(out_pos_sfx.exists());

    // 3. Verify embedded SFX trailer and decrypt payload back from packed binary
    for sfx_path in [&out_flag_sfx, &out_pos_sfx] {
        let mut f = File::open(sfx_path).unwrap();
        let file_len = f.metadata().unwrap().len();
        let (_trailer_off, trailer) = find_sfx_trailer(&mut f, file_len).unwrap();
        let payload_offset = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
        let payload_len = u64::from_le_bytes(trailer[8..16].try_into().unwrap());
        assert_eq!(payload_offset, stub_bytes.len() as u64);

        f.seek(SeekFrom::Start(payload_offset)).unwrap();
        let mut container = vec![0u8; usize::try_from(payload_len).unwrap()];
        f.read_exact(&mut container).unwrap();

        let header = ContainerHeader::read_from(&mut Cursor::new(&container), None).unwrap();
        assert_eq!(
            header
                .custom_metadata
                .get("sfx_filename")
                .map(String::as_str),
            Some("hello_app.exe")
        );
        let dek = ferroseal_local_kms::MultiRecipientEnvelope::unwrap_from_header(
            &header,
            Some("CliPackPass2026!"),
            None,
            None,
        )
        .unwrap();
        let mut recovered = Vec::new();
        SyncDecryptor::decrypt(&mut Cursor::new(&container), &mut recovered, &dek).unwrap();
        assert_eq!(recovered, payload_bytes);
    }

    // 4. Reject destructive `input == output` without truncating original payload
    Command::cargo_bin("ferroseal")
        .unwrap()
        .args([
            "pack",
            payload_file.to_str().unwrap(),
            "--stub",
            mock_stub.to_str().unwrap(),
            "--output",
            payload_file.to_str().unwrap(),
            "--passphrase",
            "CliPackPass2026!",
            "--kdf-memory-kib",
            "1024",
            "--kdf-iterations",
            "1",
            "--kdf-parallelism",
            "1",
        ])
        .assert()
        .failure();
    assert_eq!(std::fs::read(&payload_file).unwrap(), payload_bytes);
}
