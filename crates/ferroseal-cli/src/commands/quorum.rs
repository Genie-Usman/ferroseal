//! CLI handler for Shamir's Secret Sharing ($M$-of-$N$) break-glass recovery commands.

use crate::cli::{QuorumCommands, QuorumReconstructArgs, QuorumSplitArgs};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::memory::SecretKey;
use ferroseal_local_kms::quorum::{reconstruct_secret, split_secret, RecoveryShare};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::File;
use std::io::Write;

/// Execute the `ferroseal quorum` command hierarchy.
///
/// # Errors
/// Returns error on invalid threshold parameters, I/O failures, or corrupted shares.
pub fn run_quorum(command: QuorumCommands, json_mode: bool, quiet_mode: bool) -> Result<()> {
    match command {
        QuorumCommands::Split(args) => run_split(args, json_mode, quiet_mode),
        QuorumCommands::Reconstruct(args) => run_reconstruct(args, json_mode, quiet_mode),
    }
}

fn run_split(args: QuorumSplitArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    if args.threshold < 2 {
        bail!(
            "Threshold M must be at least 2 for Shamir secret sharing (got {})",
            args.threshold
        );
    }
    if args.shares < args.threshold {
        bail!(
            "Total shares N ({}) cannot be less than threshold M ({})",
            args.shares,
            args.threshold
        );
    }

    let secret = if let Some(ref hex_str) = args.secret {
        let bytes =
            hex::decode(hex_str.trim()).context("Invalid hex encoding for master secret")?;
        if bytes.len() != 32 {
            bail!(
                "Master secret must be exactly 32 bytes (64 hex characters), got {} bytes",
                bytes.len()
            );
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        arr
    } else {
        *SecretKey::generate().as_bytes()
    };

    let mut slot_id = [0u8; 16];
    OsRng.fill_bytes(&mut slot_id);

    let shares = split_secret(&secret, slot_id, args.threshold, args.shares)
        .context("Failed to split secret into Shamir shares")?;

    let armored_shares: Vec<String> = shares
        .iter()
        .map(RecoveryShare::to_armored_string)
        .collect();

    let mut written_files = Vec::new();
    if let Some(ref dir) = args.out_dir {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create output directory: {:?}", dir))?;

        for (idx, armored) in armored_shares.iter().enumerate() {
            let file_name = format!("share_{}_of_{}.epkgshare", idx + 1, args.shares);
            let file_path = dir.join(file_name);

            let mut f = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(&file_path)
                }
                #[cfg(not(unix))]
                {
                    File::create(&file_path)
                }
            }
            .with_context(|| format!("Failed to create share file: {:?}", file_path))?;

            writeln!(f, "# .epkg Break-Glass Emergency Recovery Share")?;
            writeln!(
                f,
                "# Quorum Policy: {}-of-{} required to recover secret",
                args.threshold, args.shares
            )?;
            writeln!(f, "# Slot ID: {}", hex::encode(slot_id))?;
            writeln!(f, "# Share Index: {}", idx + 1)?;
            writeln!(
                f,
                "# WARNING: Store this share in an isolated, secure location."
            )?;
            writeln!(f)?;
            writeln!(f, "{armored}")?;

            written_files.push(file_path);
        }
    }

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "quorum_split",
            "slot_id": hex::encode(slot_id),
            "threshold_m": args.threshold,
            "total_shares_n": args.shares,
            "out_dir": args.out_dir.map(|d| d.display().to_string()),
            "files": written_files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "shares": armored_shares,
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
        println!(
            "  {} ({}-of-{})",
            "🔑 Generated Break-Glass Quorum Recovery Keyset:"
                .bold()
                .cyan(),
            args.threshold,
            args.shares
        );
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
        println!(
            "  {:<20} : {}",
            "Quorum Slot ID".bold(),
            hex::encode(slot_id).yellow()
        );
        println!(
            "  {:<20} : {} shares required",
            "Threshold (M)".bold(),
            args.threshold
        );
        println!(
            "  {:<20} : {} shares minted",
            "Total Shares (N)".bold(),
            args.shares
        );

        if let Some(ref dir) = args.out_dir {
            println!(
                "  {:<20} : {} ({} files written)",
                "Saved Directory".bold(),
                dir.display().to_string().green(),
                written_files.len()
            );
        } else {
            println!(
                "\n  {}",
                "Distributed Shares (keep each share isolated & secure):".bold()
            );
            for (idx, armored) in armored_shares.iter().enumerate() {
                println!("    [{}] {}", idx + 1, armored.bold().green());
            }
        }
        println!(
            "{}",
            "═══════════════════════════════════════════════════════════".dimmed()
        );
    }

    Ok(())
}

fn run_reconstruct(args: QuorumReconstructArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    let mut collected_shares = Vec::new();

    // 1. Read share files
    for path in &args.share_files {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read share file: {:?}", path))?;
        let share = RecoveryShare::parse_armored(&content)
            .with_context(|| format!("Failed to parse share from file: {:?}", path))?;
        collected_shares.push(share);
    }

    // 2. Read raw share strings
    for raw in &args.raw_shares {
        let share = RecoveryShare::parse_armored(raw)
            .with_context(|| format!("Failed to parse raw share: '{raw}'"))?;
        collected_shares.push(share);
    }

    if collected_shares.is_empty() {
        bail!("No shares provided. Specify --shares <PATH> or --share <STRING>.");
    }

    let reconstructed_secret = reconstruct_secret(&collected_shares, None)
        .context("Failed to reconstruct secret from provided quorum shares")?;

    let hex_secret = hex::encode(reconstructed_secret);

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "quorum_reconstruct",
            "shares_provided": collected_shares.len(),
            "secret_hex": hex_secret,
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Successfully reconstructed secret from {} shares: {}",
            "✔".green().bold(),
            collected_shares.len(),
            hex_secret.bold().yellow()
        );
    }

    Ok(())
}
