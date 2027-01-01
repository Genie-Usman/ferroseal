# Architecture Overview

FerroSeal is structured as a modular Cargo workspace separating pure cryptographic primitives, key management, user interfaces, and foreign-function bindings.

## Dependency Graph

```text
                       +---------------------------+
                       |      ferroseal-core       |
                       |  (AEAD, Format, Stream,   |
                       |   Memory, Package, KAT)   |
                       +-------------+-------------+
                                     |
          +--------------------------+--------------------------+
          |                                                     |
          v                                                     v
+--------------------+                               +----------------------+
| ferroseal-local-kms|                               |    ferroseal-fuse    |
| (Argon2id, Quorum, |                               |    (Experimental:    |
|  Keyring, Rotate)  |                               |    Seekable Reader)  |
+---------+----------+                               +----------------------+
          |
          +---------------------------+-------------------------+
          |                           |                         |
          v                           v                         v
+------------------------+  +-------------------+   +---------------------+
|ferroseal-crypto-agility|  |   ferroseal-ffi   |   | ferroseal-kms-vault |
|  (X25519 + ML-KEM-768) |  |  (C-ABI Library)  |   |   (Experimental:    |
+---------+--------------+  +-------------------+   |    Vault Transit)   |
          |                                         +---------------------+
          +------------------+-------------------+-------------------+
          |                  |                   |                   |
          v                  v                   v                   v
+--------------------+ +--------------+ +-----------------+ +-------------------+
|   ferroseal-cli    | | ferroseal-sfx| | ferroseal-wasm  | | ferroseal-desktop |
| (CLI: `ferroseal`) | | (CLI Stub +  | | (wasm32 Browser | |  (Tauri v2 GUI)   |
+--------------------+ |  SFX Runtime)| |   Playground)   | +-------------------+
                       +------+-------+ +-----------------+
                              |  (also depends on ferroseal-core)
                              v
                    +-------------------+
                    | ferroseal-sfx-gui |
                    | (Native OS GUI    |
                    |  SFX Launcher)    |
                    +-------------------+
```

## Streaming Pipelines (`ferroseal-core::stream`)

`ferroseal-core` provides four specialized streaming implementations over the exact same `.epkg` wire format:

1. **`SyncEncryptor` / `SyncDecryptor`:** Low-overhead synchronous `std::io::{Read, Write}` streaming with bounded chunk buffers (default 64 KiB).
2. **`AsyncEncryptor` / `AsyncDecryptor`:** Non-blocking `tokio::io::{AsyncRead, AsyncWrite}` pipelines for async runtimes and network/pipe streams.
3. **`ParallelStreamEncryptor` / `ParallelStreamVerifier`:** Bounded worker pool using `crossbeam-channel` to encrypt/verify independent chunks across all CPU cores while preserving strict chunk ordering.
4. **`SyncVerifier`:** Authenticates Header-MAC and every chunk's AEAD tag while discarding plaintext buffers immediately in memory (zero disk writes).

## Memory Hygiene (`ferroseal-core::memory`)

- `SecretKey` wraps 32-byte key material with automatic zeroization on `Drop` and redacted `Debug` output.
- `ZeroizingBuffer` zeroes reusable chunk scratchpads on drop.
- `PageLockedBuffer` invokes `mlock` (Unix) or `VirtualLock` (Windows) on a best-effort basis to discourage OS swapping of key material.

