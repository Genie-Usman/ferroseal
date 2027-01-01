//! Armored share representation, formatting, and checksum validation.

use ferroseal_core::error::{CoreError, Result};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A single quorum recovery share with cryptographic binding and zeroization.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryShare {
    /// 16-byte unique identifier for the quorum policy / container.
    pub slot_id: [u8; 16],
    /// Evaluation coordinate $x \in [1, 255]$.
    pub index: u8,
    /// Minimum threshold $M \in [2, 255]$ required for secret reconstruction.
    pub threshold_m: u8,
    /// Total number of shares minted $N \in [M, 255]$.
    pub total_shares_n: u8,
    /// 32-byte share payload (evaluations of the 32 polynomials at $x$).
    pub payload: [u8; 32],
}

impl std::fmt::Debug for RecoveryShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryShare")
            .field("slot_id", &hex::encode(self.slot_id))
            .field("index", &self.index)
            .field("threshold_m", &self.threshold_m)
            .field("total_shares_n", &self.total_shares_n)
            .field("payload", &"***REDACTED***")
            .finish()
    }
}

impl RecoveryShare {
    /// Compute the 4-byte integrity checksum for this share.
    #[must_use]
    pub fn compute_checksum(&self) -> [u8; 4] {
        let mut hasher = Sha256::new();
        hasher.update(b"epkg-share-checksum-v1:");
        hasher.update(self.slot_id);
        hasher.update([self.index, self.threshold_m, self.total_shares_n]);
        hasher.update(self.payload);
        let digest = hasher.finalize();
        let mut checksum = [0u8; 4];
        checksum.copy_from_slice(&digest[..4]);
        checksum
    }

    /// Format the recovery share as an armored human-readable string:
    /// `epkg-share1-<slot_id>-<index>-<threshold_m>-<total_n>-<payload>-<checksum>`
    #[must_use]
    pub fn to_armored_string(&self) -> String {
        let checksum = self.compute_checksum();
        format!(
            "epkg-share1-{}-{}-{}-{}-{}-{}",
            hex::encode(self.slot_id),
            self.index,
            self.threshold_m,
            self.total_shares_n,
            hex::encode(self.payload),
            hex::encode(checksum)
        )
    }

    /// Parse an armored recovery share from a string or file content with strict validation.
    ///
    /// # Errors
    /// Returns `CoreError::CryptoError` on invalid format, bad indices, or checksum mismatch.
    pub fn parse_armored(input: &str) -> Result<Self> {
        for line in input.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let parts: Vec<&str> = trimmed.split('-').collect();
            if parts.len() != 8 || parts[0] != "epkg" || parts[1] != "share1" {
                return Err(CoreError::CryptoError(format!(
                    "Invalid share header format: expected 'epkg-share1-<slot_id>-<index>-<m>-<n>-<payload>-<checksum>', got '{trimmed}'"
                )));
            }

            let slot_id_bytes = hex::decode(parts[2]).map_err(|e| {
                CoreError::CryptoError(format!("Invalid slot ID hex in share: {e}"))
            })?;
            if slot_id_bytes.len() != 16 {
                return Err(CoreError::CryptoError(
                    "Invalid slot ID length in share: expected 16 bytes".into(),
                ));
            }
            let mut slot_id = [0u8; 16];
            slot_id.copy_from_slice(&slot_id_bytes);

            let index: u8 = parts[3].parse().map_err(|_| {
                CoreError::CryptoError(format!("Invalid share index: '{}'", parts[3]))
            })?;
            let threshold_m: u8 = parts[4].parse().map_err(|_| {
                CoreError::CryptoError(format!("Invalid threshold M: '{}'", parts[4]))
            })?;
            let total_shares_n: u8 = parts[5].parse().map_err(|_| {
                CoreError::CryptoError(format!("Invalid total shares N: '{}'", parts[5]))
            })?;

            if index == 0 {
                return Err(CoreError::CryptoError("Share index x cannot be 0".into()));
            }
            if threshold_m < 2 {
                return Err(CoreError::CryptoError(
                    "Threshold M must be at least 2".into(),
                ));
            }
            if total_shares_n < threshold_m {
                return Err(CoreError::CryptoError(
                    "Total shares N cannot be less than threshold M".into(),
                ));
            }

            let payload_vec = hex::decode(parts[6]).map_err(|e| {
                CoreError::CryptoError(format!("Invalid payload hex in share: {e}"))
            })?;
            if payload_vec.len() != 32 {
                return Err(CoreError::CryptoError(format!(
                    "Invalid payload length: expected 32 bytes, got {}",
                    payload_vec.len()
                )));
            }
            let mut payload = [0u8; 32];
            payload.copy_from_slice(&payload_vec);

            let checksum_vec = hex::decode(parts[7]).map_err(|e| {
                CoreError::CryptoError(format!("Invalid checksum hex in share: {e}"))
            })?;
            if checksum_vec.len() != 4 {
                return Err(CoreError::CryptoError(
                    "Invalid checksum length: expected 4 bytes".into(),
                ));
            }

            let share = Self {
                slot_id,
                index,
                threshold_m,
                total_shares_n,
                payload,
            };

            let expected_checksum = share.compute_checksum();
            if expected_checksum.as_slice() != checksum_vec.as_slice() {
                return Err(CoreError::CryptoError(format!(
                    "Share integrity checksum mismatch for share index {index}: share is corrupted or mistyped"
                )));
            }

            return Ok(share);
        }

        Err(CoreError::CryptoError(
            "Empty share data: no valid share string found".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_share_armoring_and_parsing_roundtrip() {
        let share = RecoveryShare {
            slot_id: [0x55; 16],
            index: 3,
            threshold_m: 3,
            total_shares_n: 5,
            payload: [0xAA; 32],
        };

        let armored = share.to_armored_string();
        assert!(armored.starts_with("epkg-share1-"));

        let parsed = RecoveryShare::parse_armored(&armored).unwrap();
        assert_eq!(share.slot_id, parsed.slot_id);
        assert_eq!(share.index, parsed.index);
        assert_eq!(share.threshold_m, parsed.threshold_m);
        assert_eq!(share.total_shares_n, parsed.total_shares_n);
        assert_eq!(share.payload, parsed.payload);

        // Test with comments and whitespace
        let file_content =
            format!("# Break-Glass Emergency Recovery Share #3\n# Keep secure\n\n  {armored}  \n");
        let parsed_file = RecoveryShare::parse_armored(&file_content).unwrap();
        assert_eq!(share.payload, parsed_file.payload);
    }

    #[test]
    fn test_share_tampering_detected_by_checksum() {
        let share = RecoveryShare {
            slot_id: [0x55; 16],
            index: 1,
            threshold_m: 2,
            total_shares_n: 3,
            payload: [0x11; 32],
        };

        let mut armored = share.to_armored_string();
        // Flip one character in the payload
        let char_idx = armored.len() - 12;
        let mut chars: Vec<char> = armored.chars().collect();
        chars[char_idx] = if chars[char_idx] == '0' { '1' } else { '0' };
        armored = chars.into_iter().collect();

        let err = RecoveryShare::parse_armored(&armored);
        assert!(err.is_err());
        assert!(err.unwrap_err().to_string().contains("checksum mismatch"));
    }
}
