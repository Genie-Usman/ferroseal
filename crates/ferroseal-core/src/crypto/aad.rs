//! Per-chunk Authenticated Associated Data (AAD) binding construction.
//!
//! Enforces non-malleability, prevents chunk splicing across files, rejects reordered
//! or dropped chunks, and defends against stream truncation attacks via the `FINAL` bit.

/// Canonical size of the authenticated associated data buffer (in bytes).
pub const CHUNK_AAD_LEN: usize = 27;

/// Flag indicating this is an intermediate chunk.
pub const CHUNK_FLAG_NONE: u8 = 0x00;

/// Authenticated bitflag indicating this is the final chunk in the stream.
pub const CHUNK_FLAG_FINAL: u8 = 0x01;

/// Structure representing the authenticated binding for a single chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkAad {
    /// Random 128-bit unique file identifier.
    pub file_id: [u8; 16],
    /// Container format specification version (e.g. 3).
    pub version: u16,
    /// Monotonically increasing 64-bit chunk sequence index.
    pub chunk_index: u64,
    /// Bitflags (e.g. `CHUNK_FLAG_FINAL`).
    pub is_final: bool,
}

impl ChunkAad {
    /// Create a new `ChunkAad` descriptor.
    #[must_use]
    pub const fn new(file_id: [u8; 16], version: u16, chunk_index: u64, is_final: bool) -> Self {
        Self {
            file_id,
            version,
            chunk_index,
            is_final,
        }
    }

    /// Serialize into a canonical 27-byte array:
    /// `[File-ID (16B) || Version_BE (2B) || Chunk_Index_BE (8B) || Flags (1B)]`
    #[must_use]
    pub fn to_bytes(&self) -> [u8; CHUNK_AAD_LEN] {
        let mut aad = [0u8; CHUNK_AAD_LEN];
        aad[0..16].copy_from_slice(&self.file_id);
        aad[16..18].copy_from_slice(&self.version.to_be_bytes());
        aad[18..26].copy_from_slice(&self.chunk_index.to_be_bytes());
        aad[26] = if self.is_final {
            CHUNK_FLAG_FINAL
        } else {
            CHUNK_FLAG_NONE
        };
        aad
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_aad_serialization() {
        let file_id = [0xAA; 16];
        let aad_intermediate = ChunkAad::new(file_id, 3, 42, false);
        let bytes_intermediate = aad_intermediate.to_bytes();

        assert_eq!(&bytes_intermediate[0..16], &file_id);
        assert_eq!(&bytes_intermediate[16..18], &3u16.to_be_bytes());
        assert_eq!(&bytes_intermediate[18..26], &42u64.to_be_bytes());
        assert_eq!(bytes_intermediate[26], CHUNK_FLAG_NONE);

        let aad_final = ChunkAad::new(file_id, 3, 42, true);
        let bytes_final = aad_final.to_bytes();
        assert_eq!(bytes_final[26], CHUNK_FLAG_FINAL);
    }
}
