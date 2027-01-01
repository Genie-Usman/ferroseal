//! Chunk nonce derivation via `Base_IV (12B) XOR (Chunk_Index << 32)`.

/// Derive a unique 12-byte nonce for a given chunk index.
///
/// Implements the deterministic XOR derivation:
/// `derived_nonce = Base_IV (12B) XOR (Chunk_Index << 32)`
///
/// In a 96-bit big-endian representation, shifting a 64-bit chunk index left by 32 bits
/// aligns the 64-bit counter into the most significant 8 bytes (`0..8`), leaving the lowest
/// 4 bytes (`8..12`) as zero.
#[must_use]
pub fn derive_chunk_nonce(base_iv: &[u8; 12], chunk_index: u64) -> [u8; 12] {
    let mut nonce = *base_iv;
    let idx_be = chunk_index.to_be_bytes();

    // XOR the 64-bit big-endian index with the first 8 bytes of the Base IV
    for i in 0..8 {
        nonce[i] ^= idx_be[i];
    }

    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_nonce_derivation_uniqueness() {
        let base_iv = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        ];
        let nonce_0 = derive_chunk_nonce(&base_iv, 0);
        let nonce_1 = derive_chunk_nonce(&base_iv, 1);
        let nonce_2 = derive_chunk_nonce(&base_iv, 2);

        assert_eq!(nonce_0, base_iv);
        assert_ne!(nonce_0, nonce_1);
        assert_ne!(nonce_1, nonce_2);
        // Low 4 bytes are untouched by index XOR
        assert_eq!(&nonce_0[8..12], &base_iv[8..12]);
        assert_eq!(&nonce_1[8..12], &base_iv[8..12]);
    }
}
