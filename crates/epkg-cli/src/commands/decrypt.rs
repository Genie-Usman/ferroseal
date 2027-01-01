//! Decryption command implementation.

use crate::cli::DecryptArgs;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use epkg_core::format::{find_sfx_trailer, ContainerHeader};
use epkg_core::stream::SyncDecryptor;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{stdin, stdout, BufReader, BufWriter, Cursor, IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Execute the decryption subcommand.
pub fn execute(args: DecryptArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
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

    // 2. Handle Recursive Directory Decryption
    if let Some(ref input_path) = args.input {
        if input_path.is_dir() {
            if !args.recursive {
                bail!(
                    "Input '{:?}' is a directory. Specify --recursive to decrypt all .epkg files.",
                    input_path
                );
            }
            let pass = passphrase.as_deref().unwrap_or("DefaultPassphrase");
            let output_dir = args.output.unwrap_or_else(|| input_path.clone());
            return crate::batch::decrypt_directory(
                input_path,
                &output_dir,
                pass,
                json_mode,
                quiet_mode,
            );
        }
    }

    // 3. Stream Decryption
    let (header, bytes_decrypted, in_label, out_label) = match (&args.input, &args.output) {
        (Some(in_path), out_opt) => {
            let mut in_file = File::open(in_path)
                .with_context(|| format!("Failed to open encrypted file: {:?}", in_path))?;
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

            // Step A: Peek header without MAC verification to obtain recipient slots
            let mut peek_buf = vec![0u8; 4096];
            let n = reader.read(&mut peek_buf)?;
            let unverified_header =
                ContainerHeader::read_from(&mut Cursor::new(&peek_buf[..n]), None)
                    .context("Failed to parse .epkg container header")?;

            // Step B: Unwrap DEK using available recipient key / passphrase
            let dek = epkg_local_kms::MultiRecipientEnvelope::unwrap_from_header(
                &unverified_header,
                passphrase.as_deref(),
                secret_key.as_ref(),
                shares_opt,
            )
            .context(
                "Failed to unwrap DEK — incorrect passphrase/identity key or corrupted container",
            )?;

            // Determine output path
            let resolved_out_path = match out_opt {
                Some(p) => p.clone(),
                None => {
                    if let Some((_, ref trailer)) = sfx_info {
                        let masked_name: [u8; 40] = trailer[16..56].try_into().unwrap_or([0u8; 40]);
                        let unmasked = epkg_core::format::unmask_sfx_filename(
                            &masked_name,
                            &unverified_header.kdf_salt,
                        );
                        if let Some(parent) = in_path.parent() {
                            parent.join(format!("decrypted_{unmasked}"))
                        } else {
                            PathBuf::from(format!("decrypted_{unmasked}"))
                        }
                    } else if let Some(stripped) =
                        in_path.to_str().and_then(|s| s.strip_suffix(".epkg"))
                    {
                        PathBuf::from(stripped)
                    } else {
                        PathBuf::from(format!("{}.dec", in_path.display()))
                    }
                }
            };

            // Step C: Re-open file and perform authenticated decryption
            let mut in_file = File::open(in_path)?;
            in_file.seek(SeekFrom::Start(payload_offset))?;
            let pb = create_progress_bar(payload_len, quiet_mode || json_mode);
            let reader = BufReader::new(in_file.take(payload_len));
            let mut progress_reader = pb.wrap_read(reader);

            let out_file = File::create(&resolved_out_path).with_context(|| {
                format!(
                    "Failed to create decrypted output file: {:?}",
                    resolved_out_path
                )
            })?;
            let mut writer = BufWriter::new(out_file);

            let (hdr, bytes) = SyncDecryptor::decrypt(&mut progress_reader, &mut writer, &dek)
                .context("Decryption failed (tampered ciphertext or invalid tag)")?;

            pb.finish_and_clear();
            (
                hdr,
                bytes,
                in_path.display().to_string(),
                resolved_out_path.display().to_string(),
            )
        }
        (None, Some(out_path)) => {
            let mut all_data = Vec::new();
            stdin().read_to_end(&mut all_data)?;

            let unverified_header = ContainerHeader::read_from(&mut Cursor::new(&all_data), None)
                .context("Failed to parse .epkg container header from stdin")?;

            let dek = epkg_local_kms::MultiRecipientEnvelope::unwrap_from_header(
                &unverified_header,
                passphrase.as_deref(),
                secret_key.as_ref(),
                shares_opt,
            )
            .context(
                "Failed to unwrap DEK — incorrect passphrase/identity key or corrupted container",
            )?;

            let out_file = File::create(out_path)
                .with_context(|| format!("Failed to create output file: {:?}", out_path))?;
            let mut writer = BufWriter::new(out_file);

            let (hdr, bytes) =
                SyncDecryptor::decrypt(&mut Cursor::new(&all_data), &mut writer, &dek)
                    .context("Decryption failed")?;

            (hdr, bytes, "<stdin>".into(), out_path.display().to_string())
        }
        (None, None) => {
            // Full pipe: stdin -> stdout
            let mut all_data = Vec::new();
            stdin().read_to_end(&mut all_data)?;

            let unverified_header = ContainerHeader::read_from(&mut Cursor::new(&all_data), None)
                .context("Failed to parse .epkg container header from stdin")?;

            let dek = epkg_local_kms::MultiRecipientEnvelope::unwrap_from_header(
                &unverified_header,
                passphrase.as_deref(),
                secret_key.as_ref(),
                shares_opt,
            )
            .context(
                "Failed to unwrap DEK — incorrect passphrase/identity key or corrupted container",
            )?;

            let mut writer = stdout().lock();
            let (hdr, bytes) =
                SyncDecryptor::decrypt(&mut Cursor::new(&all_data), &mut writer, &dek)
                    .context("Decryption failed across stdio pipe")?;

            (hdr, bytes, "<stdin>".into(), "<stdout>".into())
        }
    };

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "decrypt",
            "input": in_label,
            "output": out_label,
            "bytes_decrypted": bytes_decrypted,
            "cipher_suite": format!("{:?}", header.cipher_suite),
            "file_id": hex::encode(header.file_id),
        });
        println!("{json_result}");
    } else if !quiet_mode && out_label != "<stdout>" {
        println!(
            "{} Decrypted {} ({} bytes) -> {}",
            "✔".green().bold(),
            in_label.bold(),
            bytes_decrypted,
            out_label.bold()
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
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta})")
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
        let prompt_pass = rpassword::prompt_password("Enter decryption passphrase: ")
            .context("Failed to read passphrase from terminal")?;
        if prompt_pass.is_empty() {
            bail!("Passphrase cannot be empty");
        }
        return Ok(prompt_pass);
    }

    bail!("Passphrase required. Specify --passphrase, --passphrase-env, or --key-file.")
}
