# Changelog

All notable changes to FerroSeal (`epkg`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Initial Open-Source Release

### Added
- **`epkg-core`:** Authenticated streaming `.epkg` container format with `AES-256-GCM` / `ChaCha20-Poly1305`, per-chunk AAD binding, HMAC-SHA256 Header-MAC, Zstd compression, sync/async/parallel pipelines, zero-disk-write verifier, multi-file `PackageArchive`, OS page locking, and KAT self-tests.
- **`epkg-crypto-agility`:** Hybrid post-quantum key encapsulation (`X25519 + ML-KEM-768`) with HKDF combiner and pluggable algorithm registry.
- **`epkg-local-kms`:** Argon2id passphrase KDF, keyfile and OS keyring providers, multi-recipient envelopes, header-only key rotation, and Shamir M-of-N quorum secret sharing.
- **`epkg-cli`:** Full `epkg` command-line interface (`encrypt`, `decrypt`, `verify`, `inspect`, `rotate`, `keygen`, `quorum`, `pack`, `info`).
- **`epkg-ffi`:** C-ABI shared/static library bindings.
- **`epkg-sfx`:** Hardened self-extracting encrypted archive launcher stub with trailer bounds checking.
- **`epkg-desktop`:** Offline-first Tauri v2 desktop application with zero external network/CDN dependencies.
- **Experimental crates:** `epkg-fuse` (seekable random-access chunk reader) and `epkg-kms-vault` (HashiCorp Vault Transit provider).
- Cross-platform GitHub Actions CI, release workflows, `deny.toml`, `SECURITY.md`, and formal `.epkg` wire specification (`docs/SPEC.md`).

