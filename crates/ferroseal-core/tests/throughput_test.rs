use ferroseal_core::{
    decrypt_stream, encrypt_stream, CipherSuite, ContainerHeader, SecretKey, DEFAULT_CHUNK_SIZE,
};
use std::io::Cursor;
use std::time::Instant;

#[test]
fn test_throughput_performance() {
    let size_bytes = 20 * 1024 * 1024; // 20 MB payload
    let plaintext = vec![0x37u8; size_bytes];

    for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            suite,
            DEFAULT_CHUNK_SIZE,
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );

        // 1. Measure Encryption Throughput
        let mut encrypted = Vec::with_capacity(size_bytes + 64 * 1024);
        let start_enc = Instant::now();
        let written = encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            &mut header,
        )
        .unwrap();
        let enc_duration = start_enc.elapsed();

        assert_eq!(written, size_bytes as u64);
        let enc_mbs = (size_bytes as f64 / 1_048_576.0) / enc_duration.as_secs_f64();

        // 2. Measure Decryption Throughput
        let mut decrypted = Vec::with_capacity(size_bytes);
        let start_dec = Instant::now();
        let (_, decrypted_len) =
            decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &dek).unwrap();
        let dec_duration = start_dec.elapsed();

        assert_eq!(decrypted_len, size_bytes as u64);
        assert_eq!(decrypted, plaintext);
        let dec_mbs = (size_bytes as f64 / 1_048_576.0) / dec_duration.as_secs_f64();

        println!(
            "[{:?}] Encrypt: {:.2} MB/s ({:?}) | Decrypt: {:.2} MB/s ({:?})",
            suite, enc_mbs, enc_duration, dec_mbs, dec_duration
        );
    }
}
