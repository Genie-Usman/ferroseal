//! Header integrity verification via HMAC-SHA256 Header-MAC.
//!
//! Covers the canonical serialized container metadata header using a key derived from the DEK,
//! preventing any metadata or parameter tampering before chunk decryption begins.

use crate::error::{CoreError, Result};
use crate::memory::SecretKey;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const HEADER_MAC_INFO: &[u8] = b"epkg-v3-header-mac-key";

/// Derive a 256-bit Header-MAC key from the Data Encryption Key (DEK).
#[must_use]
pub fn derive_header_mac_key(dek: &SecretKey) -> SecretKey {
    let mut mac = HmacSha256::new_from_slice(dek.as_bytes())
        .unwrap_or_else(|_| unreachable!("HMAC can take any key size"));
    mac.update(HEADER_MAC_INFO);
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    SecretKey::new(key)
}

/// Compute a 32-byte HMAC-SHA256 tag over the serialized metadata header.
#[must_use]
pub fn compute_header_mac(mac_key: &SecretKey, header_payload: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(mac_key.as_bytes())
        .unwrap_or_else(|_| unreachable!("HMAC can take any key size"));
    mac.update(header_payload);
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&result);
    tag
}

/// Verify the HMAC-SHA256 tag in constant time.
///
/// # Errors
/// Returns `CoreError::HeaderMacMismatch` if the tag does not match.
pub fn verify_header_mac(
    mac_key: &SecretKey,
    header_payload: &[u8],
    expected_tag: &[u8; 32],
) -> Result<()> {
    let computed = compute_header_mac(mac_key, header_payload);
    if computed.ct_eq(expected_tag).into() {
        Ok(())
    } else {
        Err(CoreError::HeaderMacMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_mac_verification_and_tamper_detection() {
        let dek = SecretKey::generate();
        let mac_key = derive_header_mac_key(&dek);
        let header_data = b"epkg-container-metadata-header-bytes-example";

        let tag = compute_header_mac(&mac_key, header_data);
        assert!(verify_header_mac(&mac_key, header_data, &tag).is_ok());

        // Tamper 1 byte in header data
        let mut tampered_header = *header_data;
        tampered_header[0] ^= 0xFF;
        assert!(verify_header_mac(&mac_key, &tampered_header, &tag).is_err());

        // Tamper 1 byte in MAC tag
        let mut tampered_tag = tag;
        tampered_tag[0] ^= 0x01;
        assert!(verify_header_mac(&mac_key, header_data, &tampered_tag).is_err());
    }
}
