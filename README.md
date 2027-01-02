<div align="center">

<img src="apps/ferroseal-desktop/ui/assets/icon.png" alt="FerroSeal Mascot" width="128" height="128" />

# FerroSeal

**Post-Quantum Streaming Encrypted Container Engine, CLI, WebAssembly, C-ABI & Offline Desktop Suite in Rust (`.epkg`)**

[![Crates.io](https://img.shields.io/crates/v/ferroseal-cli.svg?color=fc8d62&logo=rust)](https://crates.io/crates/ferroseal-cli)
[![docs.rs](https://img.shields.io/docsrs/ferroseal-core)](https://docs.rs/ferroseal-core)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Release](https://img.shields.io/github/v/release/Genie-Usman/ferroseal?color=10b981)](https://github.com/Genie-Usman/ferroseal/releases)
[![CI](https://github.com/Genie-Usman/ferroseal/actions/workflows/ci.yml/badge.svg)](https://github.com/Genie-Usman/ferroseal/actions/workflows/ci.yml)
[![Post-Quantum](https://img.shields.io/badge/KEM-X25519%20%2B%20ML--KEM--768-10b981.svg)](docs/SPEC.md)
[![WebAssembly](https://img.shields.io/badge/WASM-Browser%20Playground-654ff0.svg)](https://genie-usman.github.io/ferroseal/)
[![Memory Safe](https://img.shields.io/badge/Crypto%20Modules-forbid(unsafe__code)-brightgreen.svg)](SECURITY.md)

**[Download Installers & Binaries](https://github.com/Genie-Usman/ferroseal/releases) • [Try Browser WASM Playground](https://genie-usman.github.io/ferroseal/) • [Container Spec](docs/SPEC.md) • [Security Policy](SECURITY.md)**

<br/>

<img src="docs/assets/demo.gif" alt="FerroSeal CLI 15-second Post-Quantum Encryption Demo" width="840" />

</div>

---

**FerroSeal** is an open-source, offline-first file and archive encryption engine written in Rust around the authenticated **`.epkg`** container format.

It bridges the gap between simple single-file encryptors (like `age`) and legacy keyring suites (like `GPG`) by combining modern streaming AEAD cryptography with operational capabilities needed for real-world backups, software artifacts, and long-term archival:

- **Authenticated Streaming Encryption:** Constant-memory chunked `AES-256-GCM` and `ChaCha20-Poly1305` (sync, async Tokio, and multi-threaded worker pipelines via `std::thread::scope` + `crossbeam-channel`, plus Rayon for directory batching) with optional `Zstd` compression. Every chunk derives a unique 96-bit nonce (`Base_IV XOR (ChunkIndex << 32)`) and binds `FileID || Version || ChunkIndex || FinalFlag` in AEAD AAD to prevent chunk deletion, splicing, duplication, reordering, or truncation.
- **Hybrid Post-Quantum Key Exchange:** Built-in `X25519 + ML-KEM-768` (NIST FIPS 203) hybrid encapsulation via HKDF combiner (`ferroseal keygen --pq` and Desktop GUI) to defend long-lived archives against harvest-now-decrypt-later attacks.
- **Header-Only Key Rotation (`ferroseal rotate`):** Rotate passphrases or keyfiles on large containers without re-encrypting payload chunks — only the Data Encryption Key (DEK) header and Header-MAC are rewritten.
- **Zero-Disk-Write Verification (`ferroseal verify`):** Stream-verify Header-MAC and every chunk's AEAD tag without ever writing plaintext to disk.
- **M-of-N Break-Glass Recovery (`ferroseal quorum`):** Built-in Shamir's Secret Sharing over `GF(256)` for threshold disaster recovery.
- **Multi-File Encrypted Packages & Random Access:** Pack directory trees with an authenticated manifest and read individual entries on demand (`PackageArchive` / `ferroseal-ffi`).
- **Memory Hygiene:** Automatic zeroization (`zeroize` / `secrecy`), constant-time tag checks (`subtle`), and OS physical page locking (`mlock` / `VirtualLock`).
- **Zero-Telemetry Desktop GUI & Browser WASM Playground:** Optional Tauri v2 offline desktop app (`FerroSeal Desktop`) with hardware acceleration detection (AES-NI / AVX2 / NEON), plus a 100% client-side WebAssembly (`ferroseal-wasm`) browser playground.

> **Security & Audit Notice:** FerroSeal builds on widely vetted Rust cryptographic primitives (`aes-gcm`, `chacha20poly1305`, `argon2`, `x25519-dalek`, `ml-kem`), but the `.epkg` container implementation has **not yet undergone an independent third-party security audit**. See [SECURITY.md](SECURITY.md) for the full threat model and responsible disclosure process.

---

## Comparison

| Capability | `age` / `rage` | `GPG` (2.5+) | `7z` / `OpenSSL` | **FerroSeal** |
| :--- | :---: | :---: | :---: | :---: |
| Streaming chunk AEAD (truncation & reorder resistant) | Yes | Partial | Manual / No | **Yes** |
| Built-in Hybrid Post-Quantum (`X25519 + ML-KEM-768`) | Yes (`v1.3+` / `v0.13+`) | Yes (`2.5+` / Sequoia) | No | **Yes** |
| Built-in streaming `Zstd` compression (incl. WASM) | No | Yes | Archive / Manual | **Yes** |
| Header-only key rotation (no payload re-encrypt) | No | No | No | **Yes** |
| Zero-disk-write integrity verification (`verify`) | No | Partial | No | **Yes** |
| Built-in M-of-N Shamir quorum recovery | No | No | No | **Yes** |
| Standalone native SFX executables (`pack --gui`) | No | No | Win32 SFX only | **Yes** |
| Multi-file encrypted archive + C/Python/Go FFI | No | No | Archive only | **Yes** |
| Offline Desktop GUI + Browser WASM Playground | No | Third-party | Basic | **Yes** |

---

## Quickstart

### Install via Homebrew (macOS & Linux)
```bash
# CLI (macOS Apple Silicon, macOS Intel, Linux x86_64)
brew install genie-usman/tap/ferroseal

# Offline Desktop GUI (macOS Apple Silicon)
brew install --cask genie-usman/tap/ferroseal-desktop
```

### Install via Cargo (`crates.io`)
```bash
cargo install ferroseal-cli
```

### Download Prebuilt Installers & Binaries (Windows, macOS, Linux)
Download ready-to-run Desktop installers (`.msi`, `.exe`, `.dmg`, `.deb`, `.AppImage`), CLI archives, and `SHA256SUMS.txt` from **[GitHub Releases](https://github.com/Genie-Usman/ferroseal/releases)** — or try FerroSeal with zero install in the **[WebAssembly Browser Playground](https://genie-usman.github.io/ferroseal/)**.  
*(Validated Windows Winget manifests for `GenieUsman.FerroSeal` and `GenieUsman.FerroSeal.CLI` are included under [`packaging/winget/`](packaging/winget/).)*

### Build from Source (Rust 1.88+ for CLI/core; latest stable for Desktop)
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

# 7. Pack a standalone Self-Decrypting Executable with native dark-mode GUI unlock (~1.5 MB overhead)
ferroseal pack app.exe --gui --output app_protected.exe

# 8. Decrypt and authenticate (passphrase or --identity alice.key)
ferroseal decrypt backup.tar.epkg --output backup.tar
```

### Rust Library Quickstart

```rust
use ferroseal_core::{
    CipherSuite, ContainerHeader, SecretKey, SyncDecryptor, SyncEncryptor, DEFAULT_CHUNK_SIZE,
};
use std::io::Cursor;

let dek = SecretKey::generate();
let mut header = ContainerHeader::new(
    CipherSuite::Aes256Gcm, DEFAULT_CHUNK_SIZE, Vec::new(), [0u8; 16], 64 * 1024, 3, 4,
);
let mut sealed = Vec::new();
SyncEncryptor::encrypt(&mut Cursor::new(b"secret payload"), &mut sealed, &dek, &mut header)?;

let mut plain = Vec::new();
SyncDecryptor::decrypt(&mut Cursor::new(&sealed), &mut plain, &dek)?;
assert_eq!(plain, b"secret payload");
```

> Full runnable example: [`crates/ferroseal-core/examples/basic_stream.rs`](crates/ferroseal-core/examples/basic_stream.rs).

---

## Offline Desktop Suite (`FerroSeal Desktop`)

Built with Tauri v2 with zero external network calls or telemetry — includes **Encrypt**, **Decrypt**, **Verify**, **Rotate**, **Inspect**, **Quorum**, and **Post-Quantum Keys** tabs with automatic CPU hardware acceleration detection.

| Encrypt (Argon2id + Hybrid ML-KEM-768 + Zstd) | Non-Decrypting Container Inspector |
| :---: | :---: |
| ![FerroSeal Desktop Encrypt](docs/assets/desktop-encrypt.png) | ![FerroSeal Desktop Inspect](docs/assets/desktop-inspect.png) |

### Native Self-Decrypting Executables (`ferroseal pack --gui`)
Package any application into a standalone `.exe` / binary with a **~1.26 MB** pure-Rust native dark-mode unlock dialog (`windows-sys` Win32 on Windows, native OS dialogs on macOS/Linux) — zero external installer compilers, `O(1)` streaming decryption into an isolated sandbox, and automatic zero-shredding on exit:

<p align="center">
  <img src="docs/assets/sfx-unlock-native.png" alt="FerroSeal Native Dark-Mode SFX Unlock Dialog" width="492" />
</p>

---

## Workspace Crates & Maturity

| Crate | Stability | Unsafe Code | Description |
| :--- | :---: | :---: | :--- |
| [`ferroseal-core`](crates/ferroseal-core) | **Core** | `memory/locked.rs` only (`#[forbid(unsafe_code)]` on crypto/format/stream/compress/package) | Streaming AEAD engine (sync/async/parallel), `.epkg` wire format, Zstd (native + pure-Rust), package archives, KAT self-tests, Criterion benches, fuzz targets |
| [`ferroseal-crypto-agility`](crates/ferroseal-crypto-agility) | **Core** | `#![forbid(unsafe_code)]` | Hybrid `X25519 + ML-KEM-768` post-quantum KEM, algorithm registry, security profiles |
| [`ferroseal-local-kms`](crates/ferroseal-local-kms) | **Core** | `policy.rs` (`getpwuid_r`/`GetUserNameW`) | Argon2id passphrase KDF, keyfiles, OS keyring, Shamir quorum, multi-recipient envelopes, header rotation |
| [`ferroseal-cli`](crates/ferroseal-cli) | **Core** | `#![forbid(unsafe_code)]` | `ferroseal` command-line tool (`encrypt`, `decrypt`, `verify`, `inspect`, `rotate`, `keygen`, `quorum`, `pack`, `info`) |
| [`ferroseal-wasm`](crates/ferroseal-wasm) | **Beta** | `#![forbid(unsafe_code)]` | `wasm32-unknown-unknown` bindings powering the zero-backend browser playground (`web/`) |
| [`ferroseal-ffi`](crates/ferroseal-ffi) | **Beta** | C-ABI boundary | C-compatible shared/static library (`cdylib` / `staticlib`) for C, C++, Python, and Go callers |
| [`ferroseal-sfx`](crates/ferroseal-sfx) | **Beta** | Win32 launcher only | Terminal self-extracting encrypted application launcher stub & shared SFX runtime |
| [`ferroseal-sfx-gui`](crates/ferroseal-sfx-gui) | **Beta** | Win32 UI boundary only | Lightweight native OS GUI SFX launcher stub (~1.5 MB stripped; dark-mode Win32 dialog on Windows, native OS dialogs on macOS/Linux) |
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

## Performance & Reproducible Benchmarks

Single-threaded bounded-memory streaming throughput (`SyncEncryptor` / `SyncDecryptor`, 64 KiB chunks, 20 MB in-memory payload, portable release build without `target-cpu=native` on AMD Ryzen 5 7535HS):

| Cipher Suite | Streaming Encrypt | Streaming Decrypt | Peak Buffer Memory |
| :--- | :---: | :---: | :---: |
| **`AES-256-GCM`** | **281 MB/s** | **281 MB/s** | Constant ($\le 2 \times$ chunk size) |
| **`ChaCha20-Poly1305`** | **291 MB/s** | **292 MB/s** | Constant ($\le 2 \times$ chunk size) |

*Multi-core pipelines (`ParallelStreamEncryptor` / `ParallelStreamVerifier`) and native CPU builds (`RUSTFLAGS="-C target-cpu=native"`) scale throughput significantly further across cores.*

Reproduce locally:
```bash
# Quick streaming throughput test
cargo test --release -p ferroseal-core --test throughput_test -- --nocapture

# Full Criterion micro-benchmark suite
cargo bench -p ferroseal-core
```

---

## Development & Testing

```bash
# Run full workspace test suite
cargo test --workspace

# Run clippy across all targets
cargo clippy --workspace --all-targets

# Verify WebAssembly (wasm32-unknown-unknown) build
cargo check -p ferroseal-wasm --target wasm32-unknown-unknown

# Build the offline desktop application (requires Tauri v2 platform prerequisites)
cargo build --release -p ferroseal-desktop
```

---

## Contributing & Community

Contributions, security reviews, and interoperability test vectors are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

## License

Dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

