# Changelog

All notable changes to FerroSeal are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - WebAssembly Playground, Desktop Installers & crates.io

### Added
- **`ferroseal-wasm` (`wasm32-unknown-unknown`):** Pure-Rust WebAssembly bindings for client-side `.epkg` encryption, decryption, header inspection, integrity verification, Hybrid Post-Quantum (`X25519 + ML-KEM-768`) key generation, and Shamir M-of-N quorum recovery.
- **Live Browser Playground:** Zero-backend client-side playground deployed via GitHub Pages at https://genie-usman.github.io/ferroseal/.
- **Cross-Platform Desktop Installers:** Automated Tauri v2 installer builds in `.github/workflows/release.yml` for Windows (`.msi`, `.exe`), macOS (`.dmg`), and Linux (`.deb`, `.AppImage`) alongside Intel & Apple Silicon macOS, Linux, and Windows CLI archives + `SHA256SUMS.txt`.
- **Feature-Gated `wasm32` Core:** `ferroseal-core`, `ferroseal-local-kms`, and `ferroseal-crypto-agility` now support `default-features = false` for `wasm32-unknown-unknown` with `getrandom/js`.
- **Community & Benchmarks:** Added `CODE_OF_CONDUCT.md`, PR template, reproducible release-mode streaming throughput benchmarks, and `crates.io` publication (`cargo install ferroseal-cli`).

## [0.1.0] - Initial Open-Source Release

### Added
- **`ferroseal-core`:** Authenticated streaming `.epkg` container format with `AES-256-GCM` / `ChaCha20-Poly1305`, per-chunk AAD binding, HMAC-SHA256 Header-MAC, Zstd compression, sync/async/parallel pipelines, zero-disk-write verifier, multi-file `PackageArchive`, OS page locking, and KAT self-tests.
- **`ferroseal-crypto-agility`:** Hybrid post-quantum key encapsulation (`X25519 + ML-KEM-768`) with HKDF combiner and pluggable algorithm registry.
- **`ferroseal-local-kms`:** Argon2id passphrase KDF, keyfile and OS keyring providers, multi-recipient envelopes, header-only key rotation, and Shamir M-of-N quorum secret sharing.
- **`ferroseal-cli`:** Full `ferroseal` command-line interface (`encrypt`, `decrypt`, `verify`, `inspect`, `rotate`, `keygen --pq`, `quorum`, `pack`, `info`).
- **`ferroseal-ffi`:** C-ABI shared/static library bindings.
- **`ferroseal-sfx`:** Hardened self-extracting encrypted archive launcher stub with trailer bounds checking.
- **`ferroseal-desktop`:** Offline-first Tauri v2 desktop application with zero external network/CDN dependencies (Encrypt, Decrypt, Verify, Rotate, Inspect, Quorum, Keys).
- **Experimental crates:** `ferroseal-fuse` (seekable random-access chunk reader) and `ferroseal-kms-vault` (HashiCorp Vault Transit provider).
- Cross-platform GitHub Actions CI, release workflows, `deny.toml`, `SECURITY.md`, and formal `.epkg` wire specification (`docs/SPEC.md`).

