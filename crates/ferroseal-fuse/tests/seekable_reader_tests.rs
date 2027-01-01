use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncEncryptor;
use ferroseal_core::CipherSuite;
use ferroseal_fuse::SeekableChunkReader;
use std::io::Cursor;

#[test]
fn test_seekable_chunk_reader_random_access() {
    let dek = SecretKey::generate();
    let mut header = ContainerHeader::new(
        CipherSuite::Aes256Gcm,
        DEFAULT_CHUNK_SIZE, // 64KB
        vec![0u8; 32],
        [0u8; 16],
        64 * 1024,
        3,
        4,
    );

    // Create a 200KB payload spanning ~4 chunks
    let mut plaintext = Vec::with_capacity(200 * 1024);
    for i in 0..(200 * 1024) {
        plaintext.push((i % 251) as u8);
    }

    let mut encrypted_container = Vec::new();
    SyncEncryptor::encrypt(
        &mut Cursor::new(&plaintext),
        &mut encrypted_container,
        &dek,
        &mut header,
    )
    .unwrap();

    // Instantiate SeekableChunkReader
    let cursor = Cursor::new(encrypted_container);
    let mut reader = SeekableChunkReader::new(cursor, &dek).unwrap();
    assert_eq!(reader.total_plaintext_len(), plaintext.len() as u64);

    // Test 1: Read starting bytes
    let mut buf = vec![0u8; 50];
    let n = reader.read_at(0, &mut buf).unwrap();
    assert_eq!(n, 50);
    assert_eq!(&buf, &plaintext[..50]);

    // Test 2: Read across chunk boundary (65,530 to 65,550)
    let offset = 65530;
    let len = 20;
    let mut buf2 = vec![0u8; len];
    let n2 = reader.read_at(offset, &mut buf2).unwrap();
    assert_eq!(n2, len);
    assert_eq!(&buf2, &plaintext[offset as usize..(offset as usize + len)]);

    // Test 3: Read across multiple full chunks (offset 10,000, len 150,000)
    let offset3 = 10000;
    let len3 = 150000;
    let mut buf3 = vec![0u8; len3];
    let n3 = reader.read_at(offset3, &mut buf3).unwrap();
    assert_eq!(n3, len3);
    assert_eq!(
        &buf3,
        &plaintext[offset3 as usize..(offset3 as usize + len3)]
    );

    // Test 4: Read at EOF
    let mut buf_eof = vec![0u8; 100];
    let n_eof = reader
        .read_at(plaintext.len() as u64, &mut buf_eof)
        .unwrap();
    assert_eq!(n_eof, 0);
}
