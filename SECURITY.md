# Security Policy

## Audit Status

> **Important:** FerroSeal is built on widely vetted Rust cryptography crates (`aes-gcm`, `chacha20poly1305`, `argon2`, `x25519-dalek`, `ml-kem`, `sha2`, `hmac`, `zeroize`, `subtle`), **but the `.epkg` container format and workspace implementation have not yet undergone an independent third-party security audit.**
>
> Evaluate your risk profile accordingly before using FerroSeal to protect high-value production secrets.

---

## Threat Model

### What FerroSeal Protects Against
- **Confidentiality at rest & in transit:** Payloads are encrypted with a fresh random 256-bit Data Encryption Key (DEK) per container using `AES-256-GCM` or `ChaCha20-Poly1305`.
- **Chunk tampering, reordering, duplication, and truncation:** Each chunk derives a unique 96-bit nonce (`Base_IV XOR (ChunkIndex_BE << 32)`) and binds `FileID (16B) || Version_BE (2B) || ChunkIndex_BE (8B) || Flags (1B)` (27 bytes) into the AEAD Associated Data (AAD), and rejects trailing unauthenticated bytes after the final chunk.
- **Header tampering:** Metadata and recipient slots are integrity-checked with an HMAC-SHA256 Header-MAC verified in constant time.
- **Offline brute-force attacks:** Passphrase slots use `Argon2id` (default `m = 64 MiB`, `t = 3`, `p = 4`) with a random salt per container.
- **Harvest-now-decrypt-later (quantum adversaries):** Hybrid recipient slots combine classical `X25519` and NIST FIPS 203 `ML-KEM-768` via an HKDF combiner so confidentiality holds as long as at least one primitive remains unbroken.
- **Key residency in RAM / swap:** Key material is wrapped in `Zeroizing` / `SecretKey` types (`ZeroizeOnDrop`) generated from `OsRng`, and streaming chunk buffers (`ZeroizingBuffer`) are best-effort locked in physical RAM via `mlock` (Unix) / `VirtualLock` (Windows) and zeroized before unlocking.

### Non-Goals & Out of Scope
- **Compromised host OS:** FerroSeal cannot defend against rootkits, keyloggers, or privileged memory inspection on an already compromised machine.
- **SFX Ephemeral Disk Materialization:** Self-extracting launchers (`ferroseal-sfx` / `ferroseal-sfx-gui`) materialize the decrypted executable in an OS temporary directory (`%TEMP%/ferroseal_sfx_*` / `$TMPDIR/ferroseal_sfx_*`, `0o600`/`0o700` on Unix) so the OS loader can execute it. On exit, FerroSeal performs a best-effort zero-overwrite + `sync_all()` + unlink, which cannot guarantee physical erasure on copy-on-write filesystems (APFS/Btrfs/ZFS), wear-leveling SSDs, sudden power loss/`SIGKILL`, or against same-user processes reading temp files while the child is running. Passing `--passphrase` / `-p` on the command line also exposes credentials in process listings while starting.
- **Metadata / traffic analysis:** File sizes, exact timestamps (if stored), and recipient slot counts are visible in container metadata.
- **FIPS 140-3 Certification:** The `ferroseal_core::fips` module provides **Power-On Self-Tests (RFC 4231 / NIST Known-Answer Tests)** for regression and runtime integrity checks. It does **not** constitute CMVP / FIPS 140-3 laboratory certification.

---

## Unsafe Code Policy

- Pure cryptographic and CLI crates (`ferroseal-crypto-agility`, `ferroseal-cli`, `ferroseal-wasm`, `ferroseal-fuse`, `ferroseal-kms-vault`) enforce `#![forbid(unsafe_code)]`.
- Every remaining `unsafe` block is isolated to OS memory locking (`ferroseal-core/src/memory/locked.rs` & `secret.rs`), POSIX UID lookup (`ferroseal-local-kms/src/policy.rs`), the C-ABI boundary (`ferroseal-ffi`), Win32 process/Job-Object launching (`ferroseal-sfx`), or the native Win32 dialog (`ferroseal-sfx-gui/src/win_ui.rs`), and requires an explicit `// SAFETY:` justification.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository). Please include:
- Affected crate(s) and version / commit hash
- Reproduction steps or proof-of-concept test case
- Impact assessment (confidentiality, integrity, availability, or memory safety)

We aim to acknowledge reports within **72 hours** and coordinate disclosure once a fix is verified.

