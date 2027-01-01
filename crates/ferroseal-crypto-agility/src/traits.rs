//! Abstract traits for pluggable Key Encapsulation (KEM), Signatures, and Agility Providers.

use ferroseal_core::error::Result;
use ferroseal_core::memory::SecretKey;

/// Pluggable interface for Key Encapsulation Mechanisms (classical, post-quantum, or hybrid).
pub trait KemScheme: Send + Sync {
    /// Canonical algorithm name (e.g. "x25519", "ml-kem-768", "x25519-ml-kem-768-hybrid").
    fn algorithm_name(&self) -> &'static str;

    /// Encapsulate a shared secret against a recipient's public key.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on invalid public key or encapsulation failure.
    fn encapsulate(&self, recipient_public_key: &[u8]) -> Result<(Vec<u8>, SecretKey)>;

    /// Decapsulate a shared secret using the recipient's private key.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` on decapsulation or integrity failure.
    fn decapsulate(&self, recipient_private_key: &[u8], ciphertext: &[u8]) -> Result<SecretKey>;
}

/// Pluggable interface for Digital Signature algorithms (NIST ML-DSA, FN-DSA / FALCON).
pub trait SignatureScheme: Send + Sync {
    /// Canonical signature algorithm name.
    fn algorithm_name(&self) -> &'static str;

    /// Sign a message using the private signing key.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on signing failure.
    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>>;

    /// Verify a signature against a public key.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if the signature is invalid.
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()>;
}
