use zeroize::{Zeroize, ZeroizeOnDrop};

/// Cipher suite identifier for chunk AEAD
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    Aes256Gcm = 1,
    ChaCha20Poly1305 = 2,
}

/// A securely managed 256-bit symmetric key (DEK or derived KEK).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub bytes: [u8; 32],
}

impl SecretKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}
