# Changelog

All notable changes to FerroSeal are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2027-01-02 — Comprehensive Multi-POV Security, Soundness, Native SFX GUI & Supply-Chain Hardening

### Security & Hardening (Multi-POV Audit Remediation)
- **Cryptography & Wire Integrity:** Enforced strict canonical Protobuf Header-MAC verification (preventing unknown-field or duplicate-key smuggling); added FIPS 203 §7.2 ML-KEM-768 encapsulation key modulus validation (`< 3329`); authenticated `SeekableChunkReader` FINAL framing and chunk bounds; disabled HTTP redirects and enforced HTTPS by default in `VaultKmsProvider` with `Zeroize` structs; replaced spoofable `$USER`/`$USERNAME` policy lookups with kernel/Win32 OS identity APIs; capped passphrase slots (`<= 8`) and Argon2id work before Header-MAC; enabled `zeroize` on `ml-kem` and `aes-gcm`; upgraded `ruzstd` to `0.9.1` (resolving `RUSTSEC-2026-0344`).
- **Rust Soundness, Concurrency & FFI:** Fixed `ParallelStreamEncryptor` early-error channel deadlock and bounded `ParallelStreamVerifier` reorder buffers; replaced `extern "C"` Rust enum params with validated `i32` codes and added `catch_unwind` + `[profile.release-ffi]`; fixed Stacked Borrows provenance in `into_ffi_buffer` (`Box::into_raw`); added reference-counted OS page locks (`mlock`/`VirtualLock`); pinned Go cgo calls with `runtime.LockOSThread()` and expanded Go file/keyfile/rotate bindings; hardened Python SDK (removed CWD DLL search, `c_size_t` `memmove` + zeroize, context managers, `EpkgLoader.get_data` fix) and Node.js non-sandbox docs; eliminated `epkg_rotate_file` reopen TOCTOU.
- **AppSec, CLI, Desktop, WASM & SFX:** Hardened Desktop `open_in_folder` against arbitrary executable/URI/UNC invocation; prevented destructive `input == output` truncation across CLI, Desktop, and FFI with atomic sibling temp files; rejected Zip-Slip paths and symlink escapes in `PackageArchive`; added `-o`/`--output` to `ferroseal pack` and `pack-module`; added `O(1)` streaming stdin decryption, `stderr` `--json` routing on binary stdout, and fail-closed `--create-quorum --quiet`; added pure-Rust Zstd decompression (`ruzstd`), Shamir quorum unlock, module Web Worker, and strict CSP to the WASM Playground; dropped `'unsafe-inline'` CSP and unused dialog/fs plugins in Desktop; fixed Win32 SFX DPI sizing, `WM_DPICHANGED` relayout, and Unix Zenity/macOS `-1713` TTY fallback; added parent `SIGINT`/Ctrl+C sandbox shredding guard.
- **Testing, Supply Chain & Packaging:** Fixed `crates/ferroseal-core/fuzz` standalone workspace with strict mutation-failure assertions; committed 6 deterministic `.epkg` v3 Golden Test Vectors (`tests/vectors/`) verified across native core and WASM; enforced `#[forbid(unsafe_code)]` on all non-memory `ferroseal-core` modules; updated MSRV to Rust `1.88`; replaced `winres` with `winresource`; added `[package.metadata.binstall]`, SHA-pinned GitHub Actions, SLSA build provenance attestations, multi-arch Linux ARM64 CLI & Intel/Apple Silicon macOS Desktop release builds, Homebrew `libexec/sfx-stubs`, and Winget `AppsAndFeaturesEntries`.

### Added
- **Lightweight Native OS GUI SFX Launcher (`ferroseal-sfx-gui`):** Replaced Inno Setup (`ISCC.exe`) and external GUI runtimes with a pure-Rust native dark-mode Win32 dialog on Windows (DWM dark titlebar, embedded mascot icon, masked passkey toggle, live progress bar, ~1.3 MB stripped release stub) and native `osascript` / `zenity` / `kdialog` prompts on macOS and Linux — 100% `MIT OR Apache-2.0`.
- **Release SFX Stub Bundling:** `.github/workflows/release.yml` compiles and bundles `ferroseal-sfx` and `ferroseal-sfx-gui` in CLI archives and Tauri Desktop `sfx-stubs/` resources with post-bundle verification so `pack --gui` and Desktop SFX work out of the box on all platforms.
- **CLI `pack` Asymmetric Recipient Parity:** Added `--recipient` / `--recipient-file` (X25519 and Hybrid ML-KEM-768) to `ferroseal pack`.
- **OSS Hygiene:** Added `crates/ferroseal-core/examples/basic_stream.rs`, `.github/ISSUE_TEMPLATE/config.yml`, and leaner `[profile.dev]` / `default-members` workspace defaults.

### Security & Fixes
- **Atomic Key Rotation:** Routed all `rotate` operations across CLI, Desktop, and `ferroseal-ffi` through a sibling `NamedTempFile` + atomic `persist()`, preventing 0-byte truncation when `input_path == output_path` and auto-cleaning partial output on error.
- **Constant-Memory `O(1)` SFX Streaming & Safe Shutdown:** `SfxPayload` now streams directly from the executable offset instead of loading the entire encrypted container into RAM; closing the native GUI mid-decryption cancels and joins the worker thread so `EphemeralSandbox` always shreds temporary files on disk.
- **Authenticated SFX Filenames & Bounds Hardening:** Stored full target filenames inside authenticated `custom_metadata["sfx_filename"]`, preserved extensions on 40-byte trailer truncation, rejected `.` / `..` / Windows reserved device names, and enforced checked bounds on `find_sfx_trailer`'s fast path.
- **Trailing-Byte & Verification Fixes:** `ParallelStreamVerifier` now rejects 1–3 unauthenticated trailing bytes after `CHUNK_FLAG_FINAL`; `MultiRecipientEnvelope::unwrap_from_header` skips duplicate legacy Argon2id runs on wrong passphrases; CLI `encrypt` deletes partial files on error; Desktop Save-As and Unix `chmod 0o755` fixed for GUI SFX mode; added `"publisher": "FerroSeal Contributors"` to `tauri.conf.json`.
- **Experimental Crates & Tests:** Replaced `.lock().unwrap()` and hardened chunk EOF checks in `ferroseal-fuse`; switched `MockVaultTransit` to random 96-bit nonces and validated Vault `transit_key_name`; added comprehensive unit tests to `ferroseal-sfx`; cleaned stale commands from `desktop_acl_tests.rs`.

## [0.2.1] - Pre-Launch Security, Soundness & OSS Hardening

### Security
- **Eliminated AES-256-GCM static nonce reuse:** `KeyfileProvider`, `KeystoreProvider`, `PassphraseProvider`, and passphrase recipient slots now generate a fresh random 96-bit `OsRng` nonce per DEK wrap (`12B nonce || 32B ciphertext || 16B tag`), while preserving backward-compatible unwrapping of `v0.1`/`v0.2` 48-byte slots.
- **Rust soundness & memory hygiene fixes:** Marked `PageLockedBuffer::new` `unsafe fn`; fixed `ZeroizingBuffer` field drop order and `resize()` reallocation so memory is always zeroized while locked and unlocked before deallocation; replaced `Vec::shrink_to_fit()` + `from_raw_parts` in `ferroseal-ffi` with sound `Box<[u8]>` ownership transfer; switched `SecretKey::generate()` directly to `OsRng`; wrapped decrypted chunk buffers, unwrapped DEKs, HKDF intermediates, FFI passphrases, and Vault secrets in `Zeroizing`; made Shamir MRK commitment check constant-time (`subtle::ConstantTimeEq`).
- **Cryptographic DoS & parser hardening:** Enforced upper bounds on untrusted Argon2id header parameters (`memory_kib <= 1 GiB`, `iterations <= 64`, `parallelism <= 16`) and removed duplicate Argon2id derivation on failed passphrases; made `ContainerHeader::read_from` strictly fail-closed on out-of-range `chunk_size`, version mismatch, unknown enum discriminants, and invalid salt/hash lengths; verified Header-MAC over exact wire fields; rejected trailing unauthenticated bytes after `CHUNK_FLAG_FINAL`; added X25519 contributory DH checks and bound recipient static `x25519_pk` into `HybridKem` HKDF salt; replaced unchecked `PackageArchive` offset math with `checked_add` / `.get()`.
- **Cleanup & command safety:** Closed file handles before deleting partial output files on decryption/encryption failure across CLI, batch, FFI, and Windows Desktop; passed Inno Setup passkeys via `FERROSEAL_SFX_PASS` environment variable instead of CLI `--passphrase` args; restricted Desktop `open_url` to `http://`/`https://`; created private identity and Shamir share files atomically with `0600` permissions on Unix.

### Fixed
- **Real NIST/RFC Known-Answer Tests:** Replaced self-roundtrip checks and inaccurate CMVP text in `ferroseal_core::fips` with official **NIST SP 800-38D (GCM Test Case 16)** and **RFC 4231 (HMAC-SHA256 Test Cases 1 & 2)** vectors.
- **CLI & Rotation:** Removed hardcoded local Windows path in `pack.rs`; unified `--key-file` handling across `encrypt`, `decrypt`, `verify`, and `rotate`; preserved X25519 and Hybrid ML-KEM-768 slots during `ContainerRotator::rotate`.
- **SFX, WASM, FFI, Vault, FUSE & Audit:** Removed 1 KiB header truncation limit and fixed Windows elevation arg quoting in `ferroseal-sfx`; stopped trimming passphrases in `ferroseal-wasm`; added missing `epkg_package_*` declarations to `epkg.h` and `runtime.KeepAlive`/`LDFLAGS` to Go bindings; implemented real Vault AppRole `/v1/auth/approle/login`; bounded frame lengths and rejected unsupported Zstd in `ferroseal-fuse`; length-prefixed `AuditEvent::compute_hash`.
- **CI, Docs & Packaging:** Fixed all 17 `--all-targets` clippy warnings and 2 rustdoc warnings; added runnable `ferroseal-core` doc-test; enforced `-D warnings` for clippy & rustdoc and Desktop tests in CI; scoped `contents: write` strictly to `release.yml`'s `publish` job; added `depends_on arch: :arm64` to Homebrew desktop cask; removed unused `tokio` dependency from `ferroseal-cli` and orphaned source files; reconciled `SECURITY.md`, `docs/SPEC.md`, `README.md`, and `LICENSE-APACHE`.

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

