//! Performance throughput benchmarks for streaming encryption and decryption.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use ferroseal_core::{
    decrypt_stream, encrypt_stream, CipherSuite, ContainerHeader, SecretKey, DEFAULT_CHUNK_SIZE,
};
use rand::RngCore;
use std::io::Cursor;

fn generate_data(size: usize) -> Vec<u8> {
    let mut data = vec![0u8; size];
    rand::thread_rng().fill_bytes(&mut data);
    data
}

fn bench_streaming_throughput(c: &mut Criterion) {
    let sizes = [64 * 1024, 1024 * 1024, 8 * 1024 * 1024]; // 64 KB, 1 MB, 8 MB

    for &size in &sizes {
        let plaintext = generate_data(size);
        let mut group = c.benchmark_group("Streaming_Throughput");
        group.throughput(Throughput::Bytes(size as u64));

        // 1. AES-256-GCM Single-Threaded Encryption
        group.bench_with_input(
            BenchmarkId::new("AES-256-GCM_Sync_Encrypt", format!("{}KB", size / 1024)),
            &plaintext,
            |b, data| {
                let dek = SecretKey::generate();
                b.iter(|| {
                    let mut header = ContainerHeader::new(
                        CipherSuite::Aes256Gcm,
                        DEFAULT_CHUNK_SIZE,
                        dek.as_bytes().to_vec(),
                        [0u8; 16],
                        64 * 1024,
                        3,
                        4,
                    );
                    let mut out = Vec::with_capacity(size + 1024);
                    encrypt_stream(&mut Cursor::new(data), &mut out, &dek, &mut header).unwrap();
                });
            },
        );

        // 1b. AES-256-GCM Multi-Worker Parallel Encryption
        group.bench_with_input(
            BenchmarkId::new("AES-256-GCM_Parallel_Encrypt", format!("{}KB", size / 1024)),
            &plaintext,
            |b, data| {
                let dek = SecretKey::generate();
                b.iter(|| {
                    let mut header = ContainerHeader::new(
                        CipherSuite::Aes256Gcm,
                        DEFAULT_CHUNK_SIZE,
                        dek.as_bytes().to_vec(),
                        [0u8; 16],
                        64 * 1024,
                        3,
                        4,
                    );
                    let mut out = Vec::with_capacity(size + 1024);
                    ferroseal_core::stream::ParallelStreamEncryptor::encrypt(
                        &mut Cursor::new(data),
                        &mut out,
                        &dek,
                        &mut header,
                        None,
                    )
                    .unwrap();
                });
            },
        );

        // 2. AES-256-GCM Decryption
        let dek = SecretKey::generate();
        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            DEFAULT_CHUNK_SIZE,
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );
        let mut encrypted_aes = Vec::with_capacity(size + 1024);
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted_aes,
            &dek,
            &mut header,
        )
        .unwrap();

        group.bench_with_input(
            BenchmarkId::new("AES-256-GCM_Decrypt", format!("{}KB", size / 1024)),
            &encrypted_aes,
            |b, enc_data| {
                b.iter(|| {
                    let mut out = Vec::with_capacity(size);
                    decrypt_stream(&mut Cursor::new(enc_data), &mut out, &dek).unwrap();
                });
            },
        );

        // 3. ChaCha20-Poly1305 Encryption
        group.bench_with_input(
            BenchmarkId::new("ChaCha20-Poly1305_Encrypt", format!("{}KB", size / 1024)),
            &plaintext,
            |b, data| {
                let dek = SecretKey::generate();
                b.iter(|| {
                    let mut header = ContainerHeader::new(
                        CipherSuite::ChaCha20Poly1305,
                        DEFAULT_CHUNK_SIZE,
                        dek.as_bytes().to_vec(),
                        [0u8; 16],
                        64 * 1024,
                        3,
                        4,
                    );
                    let mut out = Vec::with_capacity(size + 1024);
                    encrypt_stream(&mut Cursor::new(data), &mut out, &dek, &mut header).unwrap();
                });
            },
        );

        // 4. ChaCha20-Poly1305 Decryption
        let mut header_chacha = ContainerHeader::new(
            CipherSuite::ChaCha20Poly1305,
            DEFAULT_CHUNK_SIZE,
            dek.as_bytes().to_vec(),
            [0u8; 16],
            64 * 1024,
            3,
            4,
        );
        let mut encrypted_chacha = Vec::with_capacity(size + 1024);
        encrypt_stream(
            &mut Cursor::new(&plaintext),
            &mut encrypted_chacha,
            &dek,
            &mut header_chacha,
        )
        .unwrap();

        group.bench_with_input(
            BenchmarkId::new("ChaCha20-Poly1305_Decrypt", format!("{}KB", size / 1024)),
            &encrypted_chacha,
            |b, enc_data| {
                b.iter(|| {
                    let mut out = Vec::with_capacity(size);
                    decrypt_stream(&mut Cursor::new(enc_data), &mut out, &dek).unwrap();
                });
            },
        );

        group.finish();
    }
}

criterion_group!(benches, bench_streaming_throughput);
criterion_main!(benches);
