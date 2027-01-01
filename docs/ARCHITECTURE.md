# Architecture Overview

FerroSeal is structured as a modular Cargo workspace separating pure cryptographic primitives, key management, user interfaces, and foreign-function bindings.

## Dependency Graph

```text
                       +-----------------------+
                       |      epkg-core        |
                       | (AEAD, Format, Stream,|
                       |  Memory, Package, KAT)|
                       +-----------+-----------+
                                   |
          +------------------------+------------------------+
          |                        |                        |
          v                        v                        v
+-------------------+   +---------------------+   +------------------+
|  epkg-local-kms   |   |      epkg-fuse      |   |  epkg-kms-vault  |
| (Argon2id, Quorum,|   |   (Experimental:    |   |  (Experimental:  |
|  Keyring, Rotate) |   |   Seekable Reader)  |   |  Vault Transit)  |
+---------+---------+   +---------------------+   +------------------+
          |
          +-------------------+----------------------+
          |                   |                      |
          v                   v                      v
+-------------------+  +-------------+     +-------------------+
|epkg-crypto-agility|  |  epkg-sfx   |     |     epkg-ffi      |
| (X25519+ML-KEM768)|  | (SFX Stub)  |     |  (C-ABI Library)  |
+---------+---------+  +-------------+     +-------------------+
          |
          +---------------------------+
          |                           |
          v                           v
+-------------------+       +-------------------+
|     epkg-cli      |       |   epkg-desktop    |
|  (CLI: `epkg`)    |       |  (Tauri v2 GUI)   |
+-------------------+       +-------------------+
```

## Streaming Pipelines (`epkg-core::stream`)

`epkg-core` provides four specialized streaming implementations over the exact same `.epkg` wire format:

1. **`SyncEncryptor` / `SyncDecryptor`:** Low-overhead synchronous `std::io::{Read, Write}` streaming with bounded chunk buffers (default 64 KiB).
2. **`AsyncEncryptor` / `AsyncDecryptor`:** Non-blocking `tokio::io::{AsyncRead, AsyncWrite}` pipelines for async runtimes and network/pipe streams.
3. **`ParallelStreamEncryptor` / `ParallelStreamVerifier`:** Bounded worker pool using `crossbeam-channel` to encrypt/verify independent chunks across all CPU cores while preserving strict chunk ordering.
4. **`SyncVerifier`:** Authenticates Header-MAC and every chunk's AEAD tag while discarding plaintext buffers immediately in memory (zero disk writes).

## Memory Hygiene (`epkg-core::memory`)

- `SecretKey` wraps 32-byte key material with automatic zeroization on `Drop` and redacted `Debug` output.
- `ZeroizingBuffer` zeroes reusable chunk scratchpads on drop.
- `PageLockedBuffer` invokes `mlock` (Unix) or `VirtualLock` (Windows) on a best-effort basis to discourage OS swapping of key material.

