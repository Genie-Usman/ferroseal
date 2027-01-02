# FerroSeal `.epkg` v3 Golden Test Vectors

Deterministic cross-version compatibility fixtures verifying the FerroSeal `.epkg` v3 wire format (`docs/SPEC.md`).

| Vector File | Cipher | Compression | Keying Mode | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `v3_aes256gcm_passphrase.epkg` | `AES-256-GCM` | `None` | Argon2id passphrase | Multi-chunk (`4096 B`) authenticated stream + custom metadata + tamper check |
| `v3_chacha20poly1305_zstd.epkg` | `ChaCha20-Poly1305` | `Zstd` | Argon2id passphrase | Streaming Zstd compression interop across native `libzstd` and pure-Rust `ruzstd`/WASM |
| `v3_aes256gcm_empty.epkg` | `AES-256-GCM` | `None` | Argon2id passphrase | Zero-byte empty plaintext FINAL-frame authentication edge case |
| `v3_hybrid_mlkem768_x25519.epkg` | `AES-256-GCM` | `None` | Hybrid `X25519 + ML-KEM-768` | Post-quantum FIPS 203 HKDF combiner & recipient-slot interoperability |
| `v3_quorum_2of3.epkg` | `ChaCha20-Poly1305` | `None` | Shamir `2-of-3` (`GF(256)`) | Threshold recovery verification across all `C(3,2)` share pairs |
| `v3_package_archive.epkg` | `AES-256-GCM` | `Zstd` | Argon2id passphrase | Multi-file encrypted `PackageArchive` manifest + Python module/asset extraction |

## Verification

All fixtures and expected SHA-256 digests are declared in [`manifest.json`](manifest.json) and verified automatically in CI via:

```bash
cargo test -p ferroseal-crypto-agility --test golden_vectors_tests
```
