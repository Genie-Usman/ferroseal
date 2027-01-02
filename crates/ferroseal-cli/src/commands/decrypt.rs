//! Decryption command implementation.

use crate::cli::DecryptArgs;
use crate::commands::{
    create_sibling_temp_file, ensure_distinct_output, parse_identity_file, unwrap_dek_from_header,
    warn_if_insecure_secret_file,
};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::format::{
    find_sfx_trailer, ContainerHeader, EPKG_MAGIC, MAX_HEADER_SIZE, MIN_HEADER_SIZE,
};
use ferroseal_core::stream::SyncDecryptor;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{
    stdin, stdout, BufReader, BufWriter, Cursor, IsTerminal, Read, Seek, SeekFrom, Write,
};
use std::path::{Path, PathBuf};

/// Execute the decryption subcommand.
pub fn execute(args: DecryptArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    // 1. Resolve Identity Key (X25519 or Hybrid ML-KEM-768), Quorum Shares, or Passphrase
    let identity = if let Some(ref id_path) = args.identity {
        Some(parse_identity_file(id_path)?)
    } else {
        None
    };

    let mut collected_shares = Vec::new();
    for p in &args.shares {
        let content = std::fs::read_to_string(p)
            .with_context(|| format!("Failed to read share file: {:?}", p))?;
        let share = ferroseal_local_kms::quorum::RecoveryShare::parse_armored(&content)
            .with_context(|| format!("Failed to parse share from file: {:?}", p))?;
        collected_shares.push(share);
    }
    for raw in &args.raw_shares {
        let share = ferroseal_local_kms::quorum::RecoveryShare::parse_armored(raw)
            .with_context(|| format!("Failed to parse raw share: '{raw}'"))?;
        collected_shares.push(share);
    }
    let shares_opt = if collected_shares.is_empty() {
        None
    } else {
        Some(collected_shares.as_slice())
    };

    let has_non_pass_cred = identity.is_some() || shares_opt.is_some();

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

    let resolved_output = args.resolved_output().cloned();

    // 2. Handle Recursive Directory Decryption
    if let Some(ref input_path) = args.input {
        if input_path.is_dir() {
            if !args.recursive {
                bail!(
                    "Input '{:?}' is a directory. Specify --recursive to decrypt all .epkg files.",
                    input_path
                );
            }
            let output_dir = resolved_output.unwrap_or_else(|| input_path.clone());
            return crate::batch::decrypt_directory(
                input_path,
                &output_dir,
                passphrase.as_deref().map(String::as_str),
                identity.as_ref(),
                shares_opt,
                json_mode,
                quiet_mode,
            );
        }
    }

    // 3. Stream Decryption
    let (header, bytes_decrypted, in_label, out_label) = match (&args.input, &resolved_output) {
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

            // Step A: Parse full length-prefixed header without arbitrary buffer truncation
            let unverified_header = ContainerHeader::read_from(&mut reader, None)
                .context("Failed to parse .epkg container header")?;

            // Step B: Unwrap DEK using available recipient key / passphrase
            let dek = unwrap_dek_from_header(
                &unverified_header,
                passphrase.as_deref().map(String::as_str),
                identity.as_ref(),
                shares_opt,
            )?;

            // Determine output path
            let resolved_out_path = match out_opt {
                Some(p) => p.clone(),
                None => {
                    if let Some((_, ref trailer)) = sfx_info {
                        let resolved_name = unverified_header
                            .get_custom_metadata("sfx_filename")
                            .map(ferroseal_core::format::sanitize_sfx_filename)
                            .unwrap_or_else(|| {
                                let masked_name: [u8; 40] =
                                    trailer[16..56].try_into().unwrap_or([0u8; 40]);
                                ferroseal_core::format::unmask_sfx_filename(
                                    &masked_name,
                                    &unverified_header.kdf_salt,
                                )
                            });
                        if let Some(parent) = in_path.parent() {
                            parent.join(format!("decrypted_{resolved_name}"))
                        } else {
                            PathBuf::from(format!("decrypted_{resolved_name}"))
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

            ensure_distinct_output(in_path, &resolved_out_path)?;

            // Step C: Rewind already-open handle (avoids reopen TOCTOU) and stream into atomic temp file
            let mut in_file = reader.into_inner();
            in_file.seek(SeekFrom::Start(payload_offset))?;
            let pb = create_progress_bar(payload_len, quiet_mode || json_mode);
            let mut temp_out = create_sibling_temp_file(&resolved_out_path)?;

            let dec_res = {
                let reader = BufReader::new(in_file.take(payload_len));
                let mut progress_reader = pb.wrap_read(reader);
                let mut writer = BufWriter::new(temp_out.as_file_mut());
                let res = SyncDecryptor::decrypt(&mut progress_reader, &mut writer, &dek);
                if res.is_ok() {
                    writer.flush()?;
                }
                res
            };
            pb.finish_and_clear();
            let (hdr, bytes) =
                dec_res.context("Decryption failed (tampered ciphertext or invalid tag)")?;

            temp_out
                .persist(&resolved_out_path)
                .map_err(|e| e.error)
                .with_context(|| {
                    format!(
                        "Failed to finalize decrypted output file: {:?}",
                        resolved_out_path
                    )
                })?;

            (
                hdr,
                bytes,
                in_path.display().to_string(),
                resolved_out_path.display().to_string(),
            )
        }
        (None, Some(out_path)) => {
            // Stream stdin in O(1) memory: read only the <= 64 KiB container header prefix,
            // unwrap DEK, then chain the captured header bytes with the remaining stdin stream.
            let mut stdin_lock = stdin().lock();
            let (unverified_header, raw_header) = read_framed_header(&mut stdin_lock)
                .context("Failed to parse .epkg container header from stdin")?;

            let dek = unwrap_dek_from_header(
                &unverified_header,
                passphrase.as_deref().map(String::as_str),
                identity.as_ref(),
                shares_opt,
            )?;

            let mut temp_out = create_sibling_temp_file(out_path)?;
            let dec_res = {
                let mut chained_reader = Cursor::new(raw_header).chain(stdin_lock);
                let mut writer = BufWriter::new(temp_out.as_file_mut());
                let res = SyncDecryptor::decrypt(&mut chained_reader, &mut writer, &dek);
                if res.is_ok() {
                    writer.flush()?;
                }
                res
            };
            let (hdr, bytes) = dec_res.context("Decryption failed")?;
            temp_out
                .persist(out_path)
                .map_err(|e| e.error)
                .with_context(|| format!("Failed to finalize output file: {:?}", out_path))?;

            (hdr, bytes, "<stdin>".into(), out_path.display().to_string())
        }
        (None, None) => {
            // Full pipe: stdin -> stdout in O(1) streaming memory
            let mut stdin_lock = stdin().lock();
            let (unverified_header, raw_header) = read_framed_header(&mut stdin_lock)
                .context("Failed to parse .epkg container header from stdin")?;

            let dek = unwrap_dek_from_header(
                &unverified_header,
                passphrase.as_deref().map(String::as_str),
                identity.as_ref(),
                shares_opt,
            )?;

            let mut chained_reader = Cursor::new(raw_header).chain(stdin_lock);
            let mut writer = stdout().lock();
            let (hdr, bytes) = SyncDecryptor::decrypt(&mut chained_reader, &mut writer, &dek)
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
        // Never corrupt piped plaintext on stdout with JSON metadata
        if out_label == "<stdout>" {
            eprintln!("{json_result}");
        } else {
            println!("{json_result}");
        }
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

/// Read only the bounded length-prefixed `.epkg` header (<= 64 KiB + 10 B) from a non-seekable
/// stream and return both the parsed header and the exact raw prefix bytes for chaining.
fn read_framed_header<R: Read>(reader: &mut R) -> Result<(ContainerHeader, Vec<u8>)> {
    let mut prefix = [0u8; 10];
    reader
        .read_exact(&mut prefix)
        .context("Stream ended before .epkg header prefix")?;
    if prefix[0..4] != EPKG_MAGIC {
        bail!("Invalid .epkg magic bytes on stdin");
    }
    let body_len = u32::from_be_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]) as usize;
    if !(MIN_HEADER_SIZE..=MAX_HEADER_SIZE).contains(&body_len) {
        bail!("Invalid .epkg header length ({body_len} bytes)");
    }
    let mut raw = vec![0u8; 10 + body_len];
    raw[..10].copy_from_slice(&prefix);
    reader
        .read_exact(&mut raw[10..])
        .context("Stream ended before complete .epkg header body")?;
    let header = ContainerHeader::read_from(&mut Cursor::new(&raw), None)?;
    Ok((header, raw))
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
) -> Result<zeroize::Zeroizing<String>> {
    if let Some(pass) = passphrase_arg {
        if pass.is_empty() {
            bail!("Passphrase cannot be empty");
        }
        return Ok(zeroize::Zeroizing::new(pass.to_string()));
    }

    if let Some(var_name) = env_var_arg {
        let val = std::env::var(var_name)
            .with_context(|| format!("Environment variable '{var_name}' not found"))?;
        if val.is_empty() {
            bail!("Environment variable '{var_name}' is empty");
        }
        return Ok(zeroize::Zeroizing::new(val));
    }

    if let Some(key_path) = key_file_arg {
        warn_if_insecure_secret_file(key_path);
        let bytes = zeroize::Zeroizing::new(
            std::fs::read(key_path)
                .with_context(|| format!("Failed to read key file: {:?}", key_path))?,
        );
        if bytes.is_empty() {
            bail!("Key file '{:?}' cannot be empty", key_path);
        }
        return Ok(zeroize::Zeroizing::new(hex::encode(&*bytes)));
    }

    if stdin().is_terminal() {
        let prompt_pass = zeroize::Zeroizing::new(
            rpassword::prompt_password("Enter decryption passphrase: ")
                .context("Failed to read passphrase from terminal")?,
        );
        if prompt_pass.is_empty() {
            bail!("Passphrase cannot be empty");
        }
        return Ok(prompt_pass);
    }

    bail!("Passphrase required. Specify --passphrase, --passphrase-env, or --key-file.")
}
