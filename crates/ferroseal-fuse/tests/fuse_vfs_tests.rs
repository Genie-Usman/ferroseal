use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncEncryptor;
use ferroseal_core::CipherSuite;
use ferroseal_fuse::VirtualEpkgMount;
use std::io::Cursor;
use tempfile::NamedTempFile;

#[test]
fn test_virtual_vfs_mount_and_read() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE,
        vec![0u8; 32],
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    let plaintext = b"Zero-disk plaintext transparent read via epkg Virtual File System driver!";
    let mut enc_file = NamedTempFile::new().unwrap();

    SyncEncryptor::encrypt(
        &mut Cursor::new(plaintext),
        &mut enc_file,
        &dek,
        &mut header,
    )
    .unwrap();

    let vfs = VirtualEpkgMount::new();
    vfs.mount("decrypted_doc.txt", enc_file.path(), &dek)
        .unwrap();

    let mut read_buf = vec![0u8; plaintext.len()];
    let n = vfs.read("decrypted_doc.txt", 0, &mut read_buf).unwrap();
    assert_eq!(n, plaintext.len());
    assert_eq!(&read_buf, plaintext);

    // Unmount
    assert!(vfs.unmount("decrypted_doc.txt"));
    assert!(vfs.read("decrypted_doc.txt", 0, &mut read_buf).is_err());
}
