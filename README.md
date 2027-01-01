<div align="center">

# FerroSeal

**Post-Quantum Streaming Encrypted Container Engine, CLI, C-ABI & Offline Desktop Suite in Rust (`.epkg`)**

[![Rust](https://img.shields.io/badge/Rust-1.83%2B-orange.svg?logo=rust)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![CI](https://github.com/Genie-Usman/ferroseal/actions/workflows/ci.yml/badge.svg)](https://github.com/Genie-Usman/ferroseal/actions/workflows/ci.yml)
[![Post-Quantum](https://img.shields.io/badge/KEM-X25519%20%2B%20ML--KEM--768-10b981.svg)](docs/SPEC.md)
[![Memory Safe](https://img.shields.io/badge/Pure%20Crypto-forbid(unsafe__code)-brightgreen.svg)](SECURITY.md)

</div>

---

**FerroSeal** is an open-source, offline-first file and archive encryption engine written in Rust around the authenticated **`.epkg`** container format.

It bridges the gap between simple single-file encryptors (like `age`) and legacy keyring suites (like `GPG`) by combining modern streaming AEAD cryptography with operational capabilities needed for real-world backups, software artifacts, and long-term archival:

- **Authenticated Streaming Encryption:** Constant-memory chunked `AES-256-GCM` and `ChaCha20-Poly1305` (sync, async Tokio, and parallel Rayon pipelines) with optional `Zstd` compression. Every chunk derives a unique 96-bit nonce (`Base_IV XOR (ChunkIndex << 32)`) and binds `FileID || Version || ChunkIndex || FinalFlag` in AEAD AAD to prevent chunk deletion, splicing, duplication, reordering, or truncation.
- **Hybrid Post-Quantum Key Exchange:** Built-in `X25519 + ML-KEM-768` (NIST FIPS 203) hybrid encapsulation via HKDF combiner (`ferroseal keygen --pq` and Desktop GUI) to defend long-lived archives against harvest-now-decrypt-later attacks.
- **Header-Only Key Rotation (`ferroseal rotate`):** Rotate passphrases or keyfiles on large containers without re-encrypting payload chunks — only the Data Encryption Key (DEK) header and Header-MAC are rewritten.
- **Zero-Disk-Write Verification (`ferroseal verify`):** Stream-verify Header-MAC and every chunk's AEAD tag without ever writing plaintext to disk.
- **M-of-N Break-Glass Recovery (`ferroseal quorum`):** Built-in Shamir's Secret Sharing over `GF(256)` for threshold disaster recovery.
- **Multi-File Encrypted Packages & Random Access:** Pack directory trees with an authenticated manifest and read individual entries on demand (`PackageArchive` / `ferroseal-ffi`).
- **Memory Hygiene:** Automatic zeroization (`zeroize` / `secrecy`), constant-time tag checks (`subtle`), and OS physical page locking (`mlock` / `VirtualLock`).
- **Zero-Telemetry Desktop GUI:** Optional Tauri v2 offline desktop app (`FerroSeal Desktop`) with hardware acceleration detection (AES-NI / AVX2 / NEON).

> **Security & Audit Notice:** FerroSeal builds on widely vetted Rust cryptographic primitives (`aes-gcm`, `chacha20poly1305`, `argon2`, `x25519-dalek`, `ml-kem`), but the `.epkg` container implementation has **not yet undergone an independent third-party security audit**. See [SECURITY.md](SECURITY.md) for the full threat model and responsible disclosure process.

---

## Comparison

| Capability | `age` / `rage` | `GPG` | `7z` / `OpenSSL` | **FerroSeal** |
| :--- | :---: | :---: | :---: | :---: |
| Streaming chunk AEAD (truncation & reorder resistant) | Yes | Partial | Manual / No | **Yes** |
| Built-in Hybrid Post-Quantum (`X25519 + ML-KEM-768`) | Plugin | No | No | **Yes** |
| Header-only key rotation (no payload re-encrypt) | No | No | No | **Yes** |
| Zero-disk-write integrity verification (`verify`) | No | Partial | No | **Yes** |
| Built-in M-of-N Shamir quorum recovery | No | No | No | **Yes** |
| Multi-file encrypted archive + C-ABI library | No | No | Archive only | **Yes** |
| Offline Desktop GUI | No | Third-party | Basic | **Yes** |

---

## Quickstart

### Prerequisites
- Rust toolchain **1.83+** (`rustup` / `cargo`)

### Build the CLI
```bash
git clone https://github.com/Genie-Usman/ferroseal.git
cd ferroseal
cargo build --release -p ferroseal-cli
```

### Common Workflows

```bash
# 1. Encrypt a file with Argon2id passphrase + Zstd compression (auto-selects AES-256-GCM or ChaCha20-Poly1305)
ferroseal encrypt backup.tar --compress zstd --output backup.tar.epkg

# 2. Generate a Hybrid Post-Quantum (X25519 + ML-KEM-768) keypair and encrypt to it
ferroseal keygen --pq --output alice.key --pub-out alice.pub
ferroseal encrypt backup.tar --recipient-file alice.pub --output backup-pq.tar.epkg

# 3. Inspect container header, KDF parameters, and recipient slots without decrypting
ferroseal inspect backup.tar.epkg

# 4. Verify cryptographic integrity of all chunks without writing plaintext to disk
ferroseal verify backup.tar.epkg

# 5. Rotate container passphrase (header-only; does not re-encrypt payload chunks)
ferroseal rotate backup.tar.epkg --output backup-rotated.tar.epkg

# 6. Split a 32-byte recovery secret into 3-of-5 Shamir shares
ferroseal quorum split --threshold 3 --shares 5 --out-dir ./shares

# 7. Decrypt and authenticate (passphrase or --identity alice.key)
ferroseal decrypt backup.tar.epkg --output backup.tar
```

---

## Workspace Crates & Maturity

| Crate | Stability | Unsafe Code | Description |
| :--- | :---: | :---: | :--- |
| [`ferroseal-core`](crates/ferroseal-core) | **Core** | `memory/locked.rs` only (`mlock`/`VirtualLock`) | Streaming AEAD engine (sync/async/parallel), `.epkg` wire format, Zstd, package archives, KAT self-tests, Criterion benches, fuzz targets |
| [`ferroseal-crypto-agility`](crates/ferroseal-crypto-agility) | **Core** | `#![forbid(unsafe_code)]` | Hybrid `X25519 + ML-KEM-768` post-quantum KEM, algorithm registry, security profiles |
| [`ferroseal-local-kms`](crates/ferroseal-local-kms) | **Core** | `policy.rs` (`libc::getuid` on Unix) | Argon2id passphrase KDF, keyfiles, OS keyring, Shamir quorum, multi-recipient envelopes, header rotation |
| [`ferroseal-cli`](crates/ferroseal-cli) | **Core** | `#![forbid(unsafe_code)]` | `ferroseal` command-line tool (`encrypt`, `decrypt`, `verify`, `inspect`, `rotate`, `keygen`, `quorum`, `pack`, `info`) |
| [`ferroseal-ffi`](crates/ferroseal-ffi) | **Beta** | C-ABI boundary | C-compatible shared/static library (`cdylib` / `staticlib`) for C, C++, Python, and Go callers |
| [`ferroseal-sfx`](crates/ferroseal-sfx) | **Beta** | Win32 launcher only | Optional self-extracting encrypted archive launcher stub |
| [`apps/ferroseal-desktop`](apps/ferroseal-desktop) | **Beta** | None in Rust app | Offline Tauri v2 desktop application (Encrypt, Decrypt, Verify, Rotate, Inspect, Quorum, Keys) |
| [`ferroseal-fuse`](crates/ferroseal-fuse) | **Experimental** | `#![forbid(unsafe_code)]` | Seekable random-access chunk reader and virtual filesystem abstraction |
| [`ferroseal-kms-vault`](crates/ferroseal-kms-vault) | **Experimental** | `#![forbid(unsafe_code)]` | HashiCorp Vault Transit envelope provider + in-memory mock for failure injection |

---

## Architecture & Container Specification

```text
+-----------------------------------------------------------------------+
|  PREAMBLE: Magic "EPKG" (4B) | Version u16 BE (=3) | HeaderLen u32 BE |
+-----------------------------------------------------------------------+
|  PROTOBUF HEADER (EpkgHeaderProto)                                    |
|  FileID, BaseIV, Cipher, Compression, KDF, Recipient/Quorum Slots     |
|  Authenticated by 32-byte HMAC-SHA256 Header-MAC                      |
+-----------------------------------------------------------------------+
|  ENCRYPTED CHUNK STREAM (Constant-Memory Streaming)                   |
|  ├── Chunk 0: [FrameLen u32 BE] [AEAD Ciphertext || 16B Auth Tag]     |
|  ├── Chunk 1: [FrameLen u32 BE] [AEAD Ciphertext || 16B Auth Tag]     |
|  └── Chunk N: [FrameLen u32 BE] [AEAD Ciphertext || 16B Tag] (FINAL)  |
+-----------------------------------------------------------------------+
```

- Detailed binary format & cryptographic primitives: **[docs/SPEC.md](docs/SPEC.md)**
- Crate dependency graph & streaming pipeline internals: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**
- Threat model, non-goals & disclosure policy: **[SECURITY.md](SECURITY.md)**

---

## Development, Testing & Benchmarks

```bash
# Run full workspace test suite
cargo test --workspace

# Run clippy across all targets
cargo clippy --workspace --all-targets

# Run Criterion streaming encryption benchmarks
cargo bench -p ferroseal-core

# Build the offline desktop application (requires Tauri v2 platform prerequisites)
cargo build --release -p ferroseal-desktop
```

---

## Contributing

Contributions, security reviews, and interoperability test vectors are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## License

Dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

