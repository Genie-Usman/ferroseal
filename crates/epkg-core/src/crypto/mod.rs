//! Cryptographic primitives and envelope bindings.

pub mod aad;
pub mod aead;
pub mod mac;
pub mod nonce;

pub use aad::{ChunkAad, CHUNK_AAD_LEN, CHUNK_FLAG_FINAL, CHUNK_FLAG_NONE};
pub use aead::{create_cipher, AeadCipher, Aes256GcmCipher, ChaCha20Poly1305Cipher, CipherSuite};
pub use mac::{compute_header_mac, derive_header_mac_key, verify_header_mac};
pub use nonce::derive_chunk_nonce;
