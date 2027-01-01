# `.epkg` Container Format Specification (v3)

This document specifies the binary wire format (`EPKG_VERSION = 3`) and cryptographic constructions implemented by `ferroseal-core`, `ferroseal-local-kms`, and `ferroseal-crypto-agility`.

---

## 1. Cryptographic Primitives

| Role | Algorithm | Parameters |
| :--- | :--- | :--- |
| Symmetric AEAD | `AES-256-GCM` or `ChaCha20-Poly1305` | 256-bit DEK, 96-bit derived nonce, 128-bit auth tag |
| Password KDF | `Argon2id` | Default: `m = 65536 KiB`, `t = 3`, `p = 4`, 16-byte random salt (`OsRng`) |
| Classical Key Agreement | `X25519` | Ephemeral-static ECDH + HKDF-SHA256 (`epkg-x25519-slot-kek-v1`) |
| Post-Quantum KEM | `ML-KEM-768` (NIST FIPS 203) | 1,184-byte encapsulation key, 1,088-byte ciphertext, 32-byte shared secret |
| Hybrid Combiner | `HKDF-SHA256` | `IKM = SS_X25519 \|\| SS_ML_KEM`, `salt = HybridCiphertext \|\| Recipient_X25519_PK`, `info = "epkg-hybrid-pqc-kem-v1"` |
| Header Integrity | `HMAC-SHA256` | Key derived via `HMAC-SHA256(DEK, "epkg-v3-header-mac-key")`; constant-time check |
| Compression | `Zstd` (optional) | Per-chunk compression prior to encryption (`0x00` raw / `0x01 || u32 BE orig_len` zstd) |
| Quorum Recovery | Shamir's Secret Sharing | `GF(256)` threshold `M-of-N` (`M >= 2`, `N >= M`) |

---

## 2. Container Layout

An `.epkg` v3 file is a linear sequence of a length-prefixed Protobuf header followed by length-prefixed AEAD chunks. All binary framing integers are **Big-Endian** unless explicitly noted.

```text
Offset 0
+-------------------------------------------------------------------+
| 1. Preamble: Magic "EPKG" (4B: 45 50 4B 47) | Version u16 BE (=3) |
+-------------------------------------------------------------------+
| 2. Header Length (u32 BE, 32 ..= 65536)                           |
+-------------------------------------------------------------------+
| 3. Serialized Protobuf Header (EpkgHeaderProto)                   |
|    - file_id (16B random), base_iv (12B random), chunk_size       |
|    - cipher_suite, compression, compression_level                 |
|    - kdf_parameters, recipients[], quorum_slots[], custom_metadata|
|    - header_mac (32B HMAC-SHA256 over canonical header w/o MAC)   |
+-------------------------------------------------------------------+
| 4. Encrypted Chunk Stream (chunk_index = 0, 1, ..., N)            |
|    Each chunk frame:                                              |
|      - Frame Length (u32 BE)                                      |
|      - AEAD(key=DEK, nonce=derived_nonce, aad=ChunkAad,           |
|             plaintext=[optional compression prefix || data])      |
|        || 16-byte AEAD authentication tag                         |
|    The final chunk sets Flags = 0x01 (CHUNK_FLAG_FINAL) in AAD.   |
+-------------------------------------------------------------------+
```

The canonical Protocol Buffers header definition lives in [`proto/epkg_header.proto`](../proto/epkg_header.proto).

---

## 3. Envelope Encryption & Header-Only Rotation

1. On container creation, a fresh 256-bit random **Data Encryption Key (DEK)**, 128-bit `file_id`, and 96-bit `base_iv` are generated from the OS CSPRNG (`OsRng`).
2. The DEK is independently wrapped for each configured recipient slot:
   - **Passphrase Slot (`SlotType::Passphrase`):** KEK derived via `Argon2id(passphrase, salt, m, t, p)` wraps the DEK using AES-256-GCM with a fresh random 96-bit `OsRng` nonce prepended to ciphertext (`12B nonce || 32B ct || 16B tag`, `AAD = "epkg-slot-passphrase-v3"`). Untrusted header KDF parameters are bounded (`m <= 1 GiB`, `t <= 64`, `p <= 16`) before derivation.
   - **Keyfile / Keystore Slot:** High-entropy 256-bit KEK wraps the DEK with a fresh random 96-bit `OsRng` nonce per wrap (`12B nonce || 32B ct || 16B tag`).
   - **X25519 Slot (`SlotType::X25519`):** Ephemeral X25519 keypair + recipient static public key (contributory DH check enforced) -> HKDF-SHA256 (`salt = eph_pk || recipient_pk`, `info = "epkg-x25519-slot-kek-v1"`) -> AES-256-GCM wraps DEK (`AAD = "epkg-slot-x25519-v3"`).
   - **Hybrid PQC Slot (`SlotType::HybridPqc`):** Ephemeral X25519 (contributory DH check enforced) + `ML-KEM-768` encapsulation -> `HKDF-SHA256(salt = eph_x25519_pk || ml_kem_ct || recipient_x25519_pk, IKM = SS_x25519 || SS_mlkem, info = "epkg-hybrid-pqc-kem-v1")` -> AES-256-GCM wraps DEK (`AAD = "epkg-hybrid-dek-wrap-v3"`).
   - **Quorum Slot (`QuorumRecoverySlot`):** DEK wrapped by a 32-byte Master Recovery Key split into `M-of-N` Shamir shares over `GF(256)` with a SHA-256 commitment hash.
3. **Header-Only Key Rotation (`ferroseal rotate`):** Unwraps the existing DEK with an authorized credential, re-wraps the *same* DEK under the new credential, recomputes the Header-MAC, and copies the ciphertext chunk stream untouched without re-encrypting payload chunks. Because per-chunk nonces and AAD depend only on `file_id`, `base_iv`, `version`, and `chunk_index`, payload ciphertext requires zero re-encryption.

---

## 4. Per-Chunk Nonce & AAD Construction

To prevent nonce reuse, cross-file chunk splicing, chunk reordering, chunk duplication, and silent stream truncation:

- **Unique Per-Chunk Nonce (96 bits):**
  ```text
  derived_nonce = Base_IV (12B) XOR (ChunkIndex_BE (8B) || 0x00000000 (4B))
  ```
  Equivalently `Base_IV XOR (chunk_index << 32)`, guaranteeing unique nonces across up to `2^64` chunks per container.
- **Associated Data (AAD — 27 bytes):**
  ```text
  AAD = FileID (16B) || Version_BE (u16, 2B) || ChunkIndex_BE (u64, 8B) || Flags (u8, 1B)
  ```
  where `Flags = 0x00` for intermediate chunks (`CHUNK_FLAG_NONE`) and `Flags = 0x01` for the final chunk (`CHUNK_FLAG_FINAL`).
- Any modification to chunk ordering, cross-container splicing, missing final chunk (`Flags == 0x01`), or bit flip causes AEAD tag verification to fail immediately before plaintext is released.

---

## 5. Self-Extracting Archive Trailer (`ferroseal-sfx` & `ferroseal-sfx-gui`)

When packed as a standalone self-extracting binary (`ferroseal pack` for the terminal stub, or `ferroseal pack --gui` for the lightweight native OS GUI stub):
- The standard `.epkg` container is appended directly after the compiled `ferroseal-sfx` or `ferroseal-sfx-gui` stub binary (no external installer compiler required).
- The full original target filename is stored inside the authenticated header's `custom_metadata["sfx_filename"]` (covered by the HMAC-SHA256 `Header-MAC`) and sanitized on extraction (rejecting path separators, `.`/`..`, Windows reserved device names including trailing-space variants like `CON .exe`, and names > 180 bytes).
- A fixed 64-byte trailer (`SFX_TRAILER_LEN = 64`) containing `payload_offset (u64 LE)`, `payload_len (u64 LE)`, masked original filename (40B), and trailer magic `"EPKGSFX\0"` (8B) is written at EOF:
  - The 40-byte filename field truncates on UTF-8 boundaries while preserving file extensions (<= 12 bytes) and is XOR-masked with a 40-byte key derived from `SHA-256("EPKG_SFX_FILENAME_MASK_KEY_V1" || header.kdf_salt)`.
- On launch, `find_sfx_trailer` checks exact EOF and scans backwards up to 1 MiB (supporting Authenticode / appended signatures), strictly enforcing `payload_len > 0 && payload_offset < file_len && payload_offset + payload_len == trailer_pos` before reading the header.
- The `ferroseal-sfx` runtime keeps the executable file handle open, verifies the container `Header-MAC` upon DEK unwrap, streams authenticated decryption in `O(1)` memory into an isolated temporary directory (`0o600` -> `0o700` on Unix), and performs a best-effort zero-overwrite + `sync_all()` + unlink on exit.

