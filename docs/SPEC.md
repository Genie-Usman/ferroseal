# `.epkg` Container Format Specification (v1)

This document specifies the binary wire format and cryptographic constructions implemented by `epkg-core` and `epkg-crypto-agility`.

---

## 1. Cryptographic Primitives

| Role | Algorithm | Parameters |
| :--- | :--- | :--- |
| Symmetric AEAD | `AES-256-GCM` or `ChaCha20-Poly1305` | 256-bit DEK, 96-bit derived nonce, 128-bit auth tag |
| Password KDF | `Argon2id` | Default: `m = 65536 KiB`, `t = 3`, `p = 4`, 16-byte random salt |
| Classical Key Agreement | `X25519` | Ephemeral-static ECDH |
| Post-Quantum KEM | `ML-KEM-768` (NIST FIPS 203) | 1184-byte public key, 1088-byte ciphertext, 32-byte shared secret |
| Hybrid Combiner | `HKDF-SHA256` | Combines `SS_X25519 || SS_ML_KEM` with domain separation |
| Header Integrity | `HMAC-SHA256` | Key derived from DEK via domain-separated KDF |
| Compression | `Zstd` (optional) | Per-chunk or stream compression prior to encryption |
| Quorum Recovery | Shamir's Secret Sharing | `GF(256)` threshold `M-of-N` (`M >= 2`, `N >= M`) |

---

## 2. Container Layout

An `.epkg` file is a linear sequence of four authenticated regions:

```text
Offset 0
+-----------------------------------------------------------+
| 1. Preamble & Magic: "EPKG" (4B) | Version u16 LE (2B)    |
+-----------------------------------------------------------+
| 2. Header Length (u32 LE) | Serialized Protobuf Header    |
|    (Cipher, Compression, ChunkSize, FileID, KDF params,   |
|     RecipientSlots[], QuorumSlot?, CustomMetadata)        |
+-----------------------------------------------------------+
| 3. Header-MAC (32B HMAC-SHA256 over canonical header)     |
+-----------------------------------------------------------+
| 4. Encrypted Chunk Stream (0 .. N chunks)                 |
|    Each chunk:                                            |
|      - Chunk Header (index, flags, ciphertext length)     |
|      - AEAD Ciphertext || 16-byte Authentication Tag      |
+-----------------------------------------------------------+
| 5. Authenticated Final Chunk / Stream Trailer             |
+-----------------------------------------------------------+
```

The canonical Protocol Buffers header definition lives in [`proto/epkg_header.proto`](../proto/epkg_header.proto).

---

## 3. Envelope Encryption & Header-Only Rotation

1. On container creation, a fresh 256-bit random **Data Encryption Key (DEK)** is generated from the OS CSPRNG (`OsRng`).
2. The DEK is independently wrapped for each configured recipient slot:
   - **Passphrase Slot:** KEK derived via `Argon2id(passphrase, salt, m, t, p)` wraps the DEK using AEAD.
   - **Keyfile Slot:** 256-bit high-entropy keyfile wraps the DEK directly.
   - **X25519 Slot:** Ephemeral X25519 keypair + recipient static public key -> HKDF-SHA256 -> KEK wraps DEK.
   - **Hybrid PQC Slot:** Ephemeral X25519 + `ML-KEM-768` encapsulation -> `HKDF(SS_x25519 || SS_mlkem)` -> KEK wraps DEK.
   - **Quorum Slot:** DEK wrapped by a 32-byte recovery secret split into `M-of-N` Shamir shares.
3. **Key Rotation (`epkg rotate`):** Unwraps the existing DEK with an authorized credential, re-wraps the *same* DEK under the new recipient set, recomputes the Header-MAC, and copies the ciphertext stream untouched. Because chunk nonces and AAD depend only on `FileID` and chunk indices, multi-gigabyte containers rotate without re-encrypting payload chunks.

---

## 4. Per-Chunk Nonce & AAD Construction

To prevent nonce reuse, chunk reordering, chunk duplication, and silent stream truncation:

- **Unique Per-Chunk Nonce (96 bits):** Deterministically derived from the container's random `FileID` and monotonically increasing `chunk_index` (64-bit), guaranteeing nonce uniqueness across up to `2^64` chunks per container.
- **Associated Data (AAD):**
  ```text
  AAD = FileID (16B) || ChunkIndex (u64 LE) || IsFinalChunk (u8) || PlaintextOrCipherLength (u32 LE)
  ```
- Any modification to chunk ordering, missing final chunk (`IsFinalChunk == 1`), or flipped bit causes AEAD tag verification to fail immediately before plaintext is released.

---

## 5. Self-Extracting Archive Trailer (`epkg-sfx`)

When packed as a standalone self-extracting binary:
- The standard `.epkg` container is appended directly after the compiled `epkg-sfx` stub binary.
- A fixed-size trailer containing `payload_offset (u64 LE)`, `payload_len (u64 LE)`, masked original filename (40B), and trailer magic is written at EOF.
- On launch, `epkg-sfx` validates `payload_offset + payload_len <= executable_size` before allocating or reading the container, preventing out-of-bounds reads or OOM allocation from malformed trailers.

