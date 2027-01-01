//! Inspect command implementation.

use crate::cli::InspectArgs;
use anyhow::{Context, Result};
use colored::Colorize;
use ferroseal_core::format::{find_sfx_trailer, ContainerHeader};
use std::fs::File;
use std::io::{BufReader, Seek, SeekFrom};

/// Execute the inspect subcommand.
pub fn execute(args: InspectArgs, json_mode: bool) -> Result<()> {
    let mut file = File::open(&args.file)
        .with_context(|| format!("Failed to open container file: {:?}", args.file))?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);

    let sfx_info = find_sfx_trailer(&mut file, file_len);

    let header = if let Some((_, ref trailer)) = sfx_info {
        let payload_offset = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
        file.seek(SeekFrom::Start(payload_offset))
            .with_context(|| format!("Failed to seek to SFX payload offset: {payload_offset}"))?;
        let mut reader = BufReader::new(file);
        ContainerHeader::read_from(&mut reader, None)
            .context("Failed to parse embedded .epkg container header in SFX binary")?
    } else {
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::new(file);
        ContainerHeader::read_from(&mut reader, None)
            .context("Failed to parse .epkg container header")?
    };

    let sfx_details = sfx_info.map(|(trailer_pos, trailer)| {
        let stub_len = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
        let payload_len = u64::from_le_bytes(trailer[8..16].try_into().unwrap());
        let unmasked_name = header
            .get_custom_metadata("sfx_filename")
            .map(ferroseal_core::format::sanitize_sfx_filename)
            .unwrap_or_else(|| {
                let masked_name: [u8; 40] = trailer[16..56].try_into().unwrap_or([0u8; 40]);
                ferroseal_core::format::unmask_sfx_filename(&masked_name, &header.kdf_salt)
            });
        (stub_len, payload_len, unmasked_name, trailer_pos)
    });

    if json_mode {
        let recipient_json: Vec<_> = header
            .recipients
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                serde_json::json!({
                    "slot_index": idx,
                    "slot_type": format!("{:?}", r.slot_type),
                    "recipient_id": hex::encode(&r.recipient_id),
                    "ephemeral_pubkey": hex::encode(&r.ephemeral_pubkey),
                    "wrapped_dek_len": r.wrapped_dek.len(),
                })
            })
            .collect();

        let quorum_json: Vec<_> = header
            .quorum_slots
            .iter()
            .enumerate()
            .map(|(idx, q)| {
                serde_json::json!({
                    "slot_index": idx,
                    "slot_id": hex::encode(&q.slot_id),
                    "threshold_m": q.threshold_m,
                    "total_shares_n": q.total_shares_n,
                    "commitment_hash": hex::encode(q.commitment_hash),
                    "wrapped_dek_len": q.wrapped_dek.len(),
                })
            })
            .collect();

        let sfx_json = sfx_details
            .as_ref()
            .map(|(stub_len, payload_len, name, trailer_pos)| {
                serde_json::json!({
                    "is_sfx": true,
                    "target_filename": name,
                    "launcher_stub_bytes": stub_len,
                    "encrypted_payload_bytes": payload_len,
                    "trailer_offset": trailer_pos,
                })
            });

        let json_output = serde_json::json!({
            "status": "success",
            "file": args.file.display().to_string(),
            "is_sfx": sfx_details.is_some(),
            "sfx_metadata": sfx_json,
            "container_version": header.version,
            "file_id": hex::encode(header.file_id),
            "base_iv": hex::encode(header.base_iv),
            "cipher_suite": format!("{:?}", header.cipher_suite),
            "compression": format!("{:?}", header.compression),
            "chunk_size_bytes": header.chunk_size,
            "recipients_count": header.recipients.len(),
            "recipients": recipient_json,
            "quorum_slots_count": header.quorum_slots.len(),
            "quorum_slots": quorum_json,
            "key_identifier": header.key_identifier,
            "header_mac": hex::encode(header.header_mac),
            "custom_metadata": header.custom_metadata,
        });
        println!("{json_output}");
    } else {
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
        if let Some((stub_len, payload_len, ref target_name, trailer_pos)) = sfx_details {
            println!(
                "  {} {}",
                "🚀 Self-Decrypting Executable (SFX):".bold().cyan(),
                args.file.display().to_string().bold()
            );
            println!(
                "{}",
                "───────────────────────────────────────────────────────────".dimmed()
            );
            println!(
                "  {:<22} : {}",
                "Target Application".bold(),
                target_name.bold().green()
            );
            println!(
                "  {:<22} : {} bytes ({:.2} MB)",
                "Launcher Stub".bold(),
                stub_len,
                stub_len as f64 / (1024.0 * 1024.0)
            );
            println!(
                "  {:<22} : {} bytes ({:.2} MB)",
                "Encrypted Payload".bold(),
                payload_len,
                payload_len as f64 / (1024.0 * 1024.0)
            );
            println!(
                "  {:<22} : byte offset {}",
                "SFX Trailer".bold(),
                trailer_pos
            );
        } else {
            println!(
                "  {} {}",
                "📦 .epkg Container Metadata:".bold().cyan(),
                args.file.display().to_string().bold()
            );
        }
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
        println!(
            "  {:<22} : Version {}",
            "Format Version".bold(),
            header.version
        );
        println!(
            "  {:<22} : {}",
            "File ID (128-bit)".bold(),
            hex::encode(header.file_id).green()
        );
        println!(
            "  {:<22} : {}",
            "Base IV (96-bit)".bold(),
            hex::encode(header.base_iv)
        );
        println!(
            "  {:<22} : {:?}",
            "Cipher Suite".bold(),
            header.cipher_suite
        );
        println!("  {:<22} : {:?}", "Compression".bold(), header.compression);
        println!(
            "  {:<22} : {} bytes ({} KB)",
            "Chunk Size".bold(),
            header.chunk_size,
            header.chunk_size / 1024
        );
        println!(
            "  {:<22} : {} recipient(s)",
            "Envelope Slots".bold(),
            header.recipients.len()
        );

        for (idx, slot) in header.recipients.iter().enumerate() {
            let type_str = match slot.slot_type {
                ferroseal_core::format::SlotType::Passphrase => "Passphrase (Argon2id)".to_string(),
                ferroseal_core::format::SlotType::X25519 => "X25519 Public Key".to_string(),
                ferroseal_core::format::SlotType::HybridPqc => {
                    "Hybrid PQC (X25519 + ML-KEM)".to_string()
                }
                ferroseal_core::format::SlotType::QuorumRecovery => {
                    "Quorum Break-Glass Recovery".to_string()
                }
            };
            println!(
                "    [{}] {} (ID: {}) [Wrapped DEK: {} bytes]",
                idx,
                type_str,
                hex::encode(&slot.recipient_id).yellow(),
                slot.wrapped_dek.len()
            );
            if slot.slot_type == ferroseal_core::format::SlotType::X25519
                && !slot.ephemeral_pubkey.is_empty()
            {
                println!(
                    "        Ephemeral PK: {}",
                    hex::encode(&slot.ephemeral_pubkey).dimmed()
                );
            }
        }

        if !header.quorum_slots.is_empty() {
            println!(
                "  {:<22} : {} break-glass policy slot(s)",
                "Quorum Recovery".bold(),
                header.quorum_slots.len()
            );
            for (idx, q) in header.quorum_slots.iter().enumerate() {
                println!(
                    "    [{}] Shamir Quorum {}-of-{} (Slot ID: {})",
                    idx,
                    q.threshold_m,
                    q.total_shares_n,
                    hex::encode(&q.slot_id).yellow()
                );
                println!(
                    "        MRK Commitment Hash: {}",
                    hex::encode(q.commitment_hash).dimmed()
                );
            }
        }

        if !header.custom_metadata.is_empty() {
            println!(
                "  {:<22} : {} tag(s)",
                "Custom Metadata".bold(),
                header.custom_metadata.len()
            );
            for (k, v) in &header.custom_metadata {
                println!("    • {}: {}", k.cyan(), v.green());
            }
        }

        if let Some(ref key_id) = header.key_identifier {
            println!("  {:<22} : {}", "Key Identifier".bold(), key_id.yellow());
        }

        println!(
            "  {:<22} : {}",
            "Header-MAC (256-bit)".bold(),
            hex::encode(header.header_mac).blue()
        );
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
    }

    Ok(())
}
