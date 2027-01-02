//! Header-only Key Rotation Engine (§9.1).
//!
//! Unwraps the ephemeral DEK with the old KEK, re-wraps it under the new KEK,
//! updates the container header metadata and Header-MAC, and copies encrypted
//! chunks directly without payload re-encryption ($\mathcal{O}(1)$ crypto work relative to file size).

use super::provider::KmsProvider;
use ferroseal_core::error::Result;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use std::io::{ErrorKind, Read, Write};

/// Engine for re-wrapping `.epkg` container keys without payload re-encryption.
pub struct ContainerRotator;

impl ContainerRotator {
    /// Rotate the key of an `.epkg` container from `old_provider` to `new_provider`.
    ///
    /// Reads container from `reader` and streams the rotated container to `writer`.
    ///
    /// # Errors
    /// Returns `CoreError::AuthFailure` if `old_provider` fails to unwrap the DEK.
    pub fn rotate<R: Read, W: Write, P1: ?Sized + KmsProvider, P2: ?Sized + KmsProvider>(
        reader: &mut R,
        writer: &mut W,
        old_provider: &P1,
        new_provider: &P2,
    ) -> Result<(ContainerHeader, u64)> {
        // 1. Read existing container header
        let old_header = ContainerHeader::read_from(reader, None)?;

        // 2. Unwrap DEK using old provider (check legacy wrapped_dek first, then matching recipient slots)
        let dek = if old_header.wrapped_dek.is_empty() {
            let mut found = None;
            for slot in &old_header.recipients {
                if let Ok(dek) = old_provider.unwrap_key(&slot.wrapped_dek) {
                    found = Some(dek);
                    break;
                }
            }
            found.ok_or(ferroseal_core::error::CoreError::AuthFailure)?
        } else {
            match old_provider.unwrap_key(&old_header.wrapped_dek) {
                Ok(dek) => dek,
                Err(first_err) => {
                    let mut found = None;
                    for slot in &old_header.recipients {
                        if let Ok(dek) = old_provider.unwrap_key(&slot.wrapped_dek) {
                            found = Some(dek);
                            break;
                        }
                    }
                    found.ok_or(first_err)?
                }
            }
        };

        // 3. Verify Header-MAC, re-wrap DEK, and stream chunk bytes without re-encryption
        let strip_old_passphrase_slots = old_provider.provider_id() == "passphrase-argon2id"
            || new_provider.provider_id() == "passphrase-argon2id";
        Self::finish_rotation(
            reader,
            writer,
            old_header,
            &dek,
            new_provider,
            strip_old_passphrase_slots,
        )
    }

    /// Rotate an `.epkg` container using an already-unwrapped `dek` (for example, unlocked via
    /// Hybrid Post-Quantum ML-KEM-768, X25519 identity, or Shamir M-of-N Quorum recovery).
    ///
    /// Preserves all existing non-passphrase recipient slots (X25519 / Hybrid PQC) and quorum
    /// recovery slots while updating the primary key wrapper and Header-MAC.
    ///
    /// # Errors
    /// Returns `CoreError::HeaderMacMismatch` if `dek` does not authenticate the container header,
    /// or `CoreError::CryptoError` / `CoreError::Io` on re-wrapping or streaming failure.
    pub fn rotate_with_dek<R: Read, W: Write, P2: ?Sized + KmsProvider>(
        reader: &mut R,
        writer: &mut W,
        dek: &SecretKey,
        new_provider: &P2,
        strip_old_passphrase_slots: bool,
    ) -> Result<(ContainerHeader, u64)> {
        let old_header = ContainerHeader::read_from(reader, None)?;
        Self::finish_rotation(
            reader,
            writer,
            old_header,
            dek,
            new_provider,
            strip_old_passphrase_slots,
        )
    }

    fn finish_rotation<R: Read, W: Write, P2: ?Sized + KmsProvider>(
        reader: &mut R,
        writer: &mut W,
        mut old_header: ContainerHeader,
        dek: &SecretKey,
        new_provider: &P2,
        strip_old_passphrase_slots: bool,
    ) -> Result<(ContainerHeader, u64)> {
        // 3. Verify Header-MAC with unwrapped DEK
        let old_mac_key = ferroseal_core::crypto::derive_header_mac_key(dek);
        let canonical_payload = old_header.canonical_payload();
        ferroseal_core::crypto::verify_header_mac(
            &old_mac_key,
            &canonical_payload,
            &old_header.header_mac,
        )?;

        // 4. Re-wrap DEK under new provider
        let new_wrapped_dek = new_provider.wrap_key(dek)?;

        // 5. Update header metadata with new provider parameters and KDF settings.
        // Preserve non-passphrase recipient slots (e.g., X25519 / Hybrid ML-KEM-768)
        // and only replace passphrase slots when rotating a passphrase key.
        old_header.wrapped_dek.clone_from(&new_wrapped_dek);
        old_header.key_identifier = new_provider.key_identifier();
        new_provider.update_header_kdf(&mut old_header);

        let mut preserved_recipients: Vec<ferroseal_core::format::RecipientSlot> =
            if strip_old_passphrase_slots {
                old_header
                    .recipients
                    .iter()
                    .filter(|s| s.slot_type != ferroseal_core::format::SlotType::Passphrase)
                    .cloned()
                    .collect()
            } else {
                old_header.recipients.clone()
            };

        if new_provider.provider_id() == "passphrase-argon2id" {
            preserved_recipients.insert(
                0,
                ferroseal_core::format::RecipientSlot {
                    recipient_id: old_header.kdf_salt.to_vec(),
                    slot_type: ferroseal_core::format::SlotType::Passphrase,
                    ephemeral_pubkey: Vec::new(),
                    kdf_salt: old_header.kdf_salt,
                    wrapped_dek: new_wrapped_dek,
                    extra_params: {
                        let mut p = Vec::with_capacity(12);
                        p.extend_from_slice(&old_header.kdf_memory_kib.to_le_bytes());
                        p.extend_from_slice(&old_header.kdf_iterations.to_le_bytes());
                        p.extend_from_slice(&old_header.kdf_parallelism.to_le_bytes());
                        p
                    },
                },
            );
        }
        old_header.set_recipients(preserved_recipients);

        // 6. Compute new Header-MAC and write updated header
        let new_mac_key = ferroseal_core::crypto::derive_header_mac_key(dek);
        old_header.write_to(writer, &new_mac_key)?;

        // 7. Copy all encrypted chunks directly to writer (Zero chunk re-encryption)
        let mut buffer = vec![0u8; 64 * 1024];
        let mut chunk_bytes_copied: u64 = 0;

        loop {
            let n = match reader.read(&mut buffer) {
                Ok(n) => n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                break;
            }
            writer.write_all(&buffer[..n])?;
            chunk_bytes_copied += n as u64;
        }

        writer.flush()?;
        Ok((old_header, chunk_bytes_copied))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon::PassphraseProvider;
    use crate::keyfile::KeyfileProvider;
    use ferroseal_core::format::DEFAULT_CHUNK_SIZE;
    use ferroseal_core::memory::SecretKey;
    use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
    use ferroseal_core::CipherSuite;
    use std::io::Cursor;
    use tempfile::tempdir;

    #[test]
    fn test_header_only_key_rotation_roundtrip() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("rotation_target.key");
        let keyfile_provider = KeyfileProvider::generate(&key_path).unwrap();

        let old_pass_provider =
            PassphraseProvider::new_with_fresh_salt("initial-passphrase", 1024, 1, 1).unwrap();

        let dek = SecretKey::generate();
        let wrapped_dek = old_pass_provider.wrap_key(&dek).unwrap();

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            DEFAULT_CHUNK_SIZE,
            wrapped_dek,
            old_pass_provider.salt,
            1024,
            1,
            1,
        );

        let plaintext = b"Payload that will NOT be re-encrypted during key rotation 123456789!";
        let mut initial_container = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(plaintext),
            &mut initial_container,
            &dek,
            &mut header,
        )
        .unwrap();

        // Perform rotation from PassphraseProvider -> KeyfileProvider
        let mut rotated_container = Vec::new();
        let (rotated_hdr, copied_bytes) = ContainerRotator::rotate(
            &mut Cursor::new(&initial_container),
            &mut rotated_container,
            &old_pass_provider,
            &keyfile_provider,
        )
        .unwrap();

        assert!(copied_bytes > 0);
        assert_eq!(
            rotated_hdr.key_identifier,
            keyfile_provider.key_identifier()
        );

        // Decrypt using the new KeyfileProvider!
        let unwrapped_dek = keyfile_provider
            .unwrap_key(&rotated_hdr.wrapped_dek)
            .unwrap();
        assert_eq!(dek, unwrapped_dek);

        let mut decrypted = Vec::new();
        let (_, dec_len) = SyncDecryptor::decrypt(
            &mut Cursor::new(&rotated_container),
            &mut decrypted,
            &unwrapped_dek,
        )
        .unwrap();

        assert_eq!(dec_len, plaintext.len() as u64);
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_rotate_with_dek_preserves_hybrid_pqc_recipient_slots() {
        let dek = SecretKey::generate();
        let new_pass =
            PassphraseProvider::new_with_fresh_salt("post-rotation-pass", 1024, 1, 1).unwrap();

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            DEFAULT_CHUNK_SIZE,
            Vec::new(),
            [0x11; 16],
            1024,
            1,
            1,
        );
        header.set_recipients(vec![ferroseal_core::format::RecipientSlot {
            recipient_id: vec![0xAA; 8],
            slot_type: ferroseal_core::format::SlotType::HybridPqc,
            ephemeral_pubkey: vec![0xBB; 32],
            kdf_salt: [0u8; 16],
            wrapped_dek: vec![0xCC; 60],
            extra_params: Vec::new(),
        }]);

        let mut sealed = Vec::new();
        SyncEncryptor::encrypt(
            &mut Cursor::new(b"hybrid payload"),
            &mut sealed,
            &dek,
            &mut header,
        )
        .unwrap();

        let mut rotated = Vec::new();
        let (rotated_hdr, _) = ContainerRotator::rotate_with_dek(
            &mut Cursor::new(&sealed),
            &mut rotated,
            &dek,
            &new_pass,
            true,
        )
        .unwrap();

        assert!(rotated_hdr
            .recipients
            .iter()
            .any(|s| s.slot_type == ferroseal_core::format::SlotType::HybridPqc));
        assert!(rotated_hdr
            .recipients
            .iter()
            .any(|s| s.slot_type == ferroseal_core::format::SlotType::Passphrase));
        assert_eq!(new_pass.unwrap_key(&rotated_hdr.wrapped_dek).unwrap(), dek);
    }
}
