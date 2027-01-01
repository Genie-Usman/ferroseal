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
