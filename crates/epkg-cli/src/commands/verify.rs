//! Verification command implementation.

use crate::cli::VerifyArgs;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use epkg_core::format::{find_sfx_trailer, ContainerHeader};
use epkg_core::stream::{ParallelConfig, ParallelStreamVerifier, SyncVerifier};
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{stdin, BufReader, Cursor, IsTerminal, Read, Seek, SeekFrom};
use std::path::Path;

/// Execute the verification subcommand.
pub fn execute(args: VerifyArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    // 1. Resolve Identity Key, Quorum Shares, or Passphrase
    let secret_key = if let Some(ref id_path) = args.identity {
        let content = std::fs::read_to_string(id_path)
            .with_context(|| format!("Failed to read identity file: {:?}", id_path))?;
        Some(epkg_local_kms::parse_secret_key(&content)?)
    } else {
        None
    };

    let mut collected_shares = Vec::new();
    for p in &args.shares {
        let content = std::fs::read_to_string(p)
            .with_context(|| format!("Failed to read share file: {:?}", p))?;
        let share = epkg_local_kms::quorum::RecoveryShare::parse_armored(&content)
            .with_context(|| format!("Failed to parse share from file: {:?}", p))?;
        collected_shares.push(share);
    }
    for raw in &args.raw_shares {
        let share = epkg_local_kms::quorum::RecoveryShare::parse_armored(raw)
            .with_context(|| format!("Failed to parse raw share: '{raw}'"))?;
        collected_shares.push(share);
    }
    let shares_opt = if collected_shares.is_empty() {
        None
    } else {
        Some(collected_shares.as_slice())
    };

    let has_non_pass_cred = secret_key.is_some() || shares_opt.is_some();

    let passphrase = if has_non_pass_cred
        && args.passphrase.is_none()
        && args.passphrase_env.is_none()
        && args.key_file.is_none()
    {
        None
    } else {
        Some(resolve_passphrase(
            args.passphrase.as_deref(),
            args.passphrase_env.as_deref(),
            args.key_file.as_deref(),
        )?)
    };

    // 2. Open Container File & Check for SFX Trailer
    let mut in_file = File::open(&args.input)
        .with_context(|| format!("Failed to open container file: {:?}", args.input))?;
    let in_len = in_file.metadata().map(|m| m.len()).unwrap_or(0);

    let sfx_info = find_sfx_trailer(&mut in_file, in_len);
    let payload_offset = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[0..8].try_into().unwrap()))
        .unwrap_or(0);
    let payload_len = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[8..16].try_into().unwrap()))
        .unwrap_or(in_len);

    in_file.seek(SeekFrom::Start(payload_offset))?;
    let mut reader = BufReader::new(in_file);

    // 3. Peek Header to extract recipient slots
    let mut peek_buf = vec![0u8; 4096];
    let n = reader.read(&mut peek_buf)?;
    let unverified_header = ContainerHeader::read_from(&mut Cursor::new(&peek_buf[..n]), None)
        .context("Failed to parse .epkg container header")?;

    // 4. Derive KEK and unwrap DEK
    let dek = epkg_local_kms::MultiRecipientEnvelope::unwrap_from_header(
        &unverified_header,
        passphrase.as_deref(),
        secret_key.as_ref(),
        shares_opt,
    )
    .context("Failed to unwrap DEK — incorrect passphrase/identity key or corrupted container")?;

    // 5. Setup Non-Decrypting Verification Stream
    let mut in_file = File::open(&args.input)?;
    in_file.seek(SeekFrom::Start(payload_offset))?;
    let pb = create_progress_bar(payload_len, quiet_mode || json_mode);
    let reader = BufReader::new(in_file.take(payload_len));
    let mut progress_reader = pb.wrap_read(reader);

    let parallel_cfg = args.threads.map(|t| ParallelConfig {
        num_workers: t,
        channel_capacity: t * 2,
    });

    let report = if args.threads == Some(1) {
        SyncVerifier::verify(&mut progress_reader, &dek)
    } else {
        ParallelStreamVerifier::verify(&mut progress_reader, &dek, parallel_cfg)
    }
    .context("Container verification failed")?;

    pb.finish_and_clear();

    // 6. Format Result
    if json_mode {
        let json_result = serde_json::json!({
            "valid": report.valid,
            "container_version": report.container_version,
            "total_chunks": report.total_chunks,
            "ciphertext_bytes": report.ciphertext_bytes,
            "cipher": format!("{:?}", report.cipher),
            "compression": format!("{:?}", report.compression),
            "file_id": report.file_id,
            "error": null,
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Verified {} ({} chunks, {:.2} MB ciphertext) [Cipher: {:?}, Compression: {:?}]",
            "✔".green().bold(),
            args.input.display().to_string().bold(),
            report.total_chunks,
            report.ciphertext_bytes as f64 / (1024.0 * 1024.0),
            report.cipher,
            report.compression,
        );
    }

    Ok(())
}

fn create_progress_bar(total_bytes: u64, hidden: bool) -> ProgressBar {
    if hidden || total_bytes == 0 {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(total_bytes);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.green/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta})")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb
    }
}

fn resolve_passphrase(
    passphrase_arg: Option<&str>,
    env_var_arg: Option<&str>,
    key_file_arg: Option<&Path>,
) -> Result<String> {
    if let Some(pass) = passphrase_arg {
        return Ok(pass.to_string());
    }

    if let Some(var_name) = env_var_arg {
        let val = std::env::var(var_name)
            .with_context(|| format!("Environment variable '{var_name}' not found"))?;
        return Ok(val);
    }

    if let Some(key_path) = key_file_arg {
        let bytes = std::fs::read(key_path)
            .with_context(|| format!("Failed to read key file: {:?}", key_path))?;
        return Ok(hex::encode(bytes));
    }

    if stdin().is_terminal() {
        let prompt_pass = rpassword::prompt_password("Enter verification passphrase: ")
            .context("Failed to read passphrase from terminal")?;
        if prompt_pass.is_empty() {
            bail!("Passphrase cannot be empty");
        }
        return Ok(prompt_pass);
    }

    bail!("Passphrase required. Specify --passphrase, --passphrase-env, or --key-file.")
}
