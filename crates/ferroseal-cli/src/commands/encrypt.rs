//! Encryption command implementation.

use crate::cli::{CipherArg, EncryptArgs};
use crate::commands::{
    collect_recipients, create_secret_file, create_sibling_temp_file, ensure_distinct_output,
    warn_if_insecure_secret_file, wrap_recipient_slot,
};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::hw::HardwareFeatures;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{ParallelConfig, ParallelStreamEncryptor, SyncEncryptor};
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{stdin, stdout, BufReader, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Execute the encryption subcommand.
pub fn execute(args: EncryptArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    // 1. Resolve cipher suite
    let cipher_suite = match args.cipher {
        CipherArg::Auto => HardwareFeatures::detect().recommended_cipher(),
        CipherArg::Aes256Gcm => CipherSuite::Aes256Gcm,
        CipherArg::ChaCha20Poly1305 => CipherSuite::ChaCha20Poly1305,
    };

    let parsed_recipients = collect_recipients(&args.recipients, &args.recipient_files)?;
    let has_recipients = !parsed_recipients.is_empty() || args.create_quorum.is_some();

    // 1. Resolve Passphrase if provided or if no recipients/quorum are specified
    let passphrase = if has_recipients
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

    let compression = match args.compress {
        crate::cli::CompressArg::None => ferroseal_core::compress::CompressionAlgorithm::None,
        crate::cli::CompressArg::Zstd => ferroseal_core::compress::CompressionAlgorithm::Zstd,
    };

    // 2. Handle Recursive Directory Encryption
    if let Some(ref input_path) = args.input {
        if input_path.is_dir() {
            if !args.recursive {
                bail!(
                    "Input '{:?}' is a directory. Specify --recursive to encrypt all files.",
                    input_path
                );
            }
            if args.create_quorum.is_some() {
                bail!(
                    "--create-quorum is not supported with --recursive directory encryption (use single-file encryption or pack-module)"
                );
            }
            let output_dir = resolved_output.unwrap_or_else(|| input_path.clone());
            return crate::batch::encrypt_directory(
                input_path,
                &output_dir,
                passphrase.as_deref().map(String::as_str),
                &parsed_recipients,
                cipher_suite,
                compression,
                args.compress_level,
                args.chunk_size,
                args.kdf_memory_kib,
                args.kdf_iterations,
                args.kdf_parallelism,
                &args.tags,
                args.threads,
                json_mode,
                quiet_mode,
            );
        }
    }

    // 3. Generate random ephemeral DEK
    let dek = SecretKey::generate();
    let mut recipient_slots = Vec::new();

    // Wrap for Passphrase recipient (if present)
    let (legacy_wrapped, legacy_salt) = if let Some(ref pass) = passphrase {
        let slot = ferroseal_local_kms::MultiRecipientEnvelope::wrap_for_passphrase(
            &dek,
            pass,
            args.kdf_memory_kib,
            args.kdf_iterations,
            args.kdf_parallelism,
        )?;
        let salt = slot.kdf_salt;
        let wrapped = slot.wrapped_dek.clone();
        recipient_slots.push(slot);
        (wrapped, salt)
    } else {
        (Vec::new(), [0u8; 16])
    };

    // Wrap for Asymmetric Recipients (X25519 and Hybrid X25519 + ML-KEM-768)
    for recipient in &parsed_recipients {
        recipient_slots.push(wrap_recipient_slot(&dek, recipient)?);
    }

    let mut quorum_slot_opt = None;
    let mut minted_quorum_shares: Option<Vec<String>> = None;

    // Handle Inline Shamir Quorum Slot Creation (--create-quorum M:N)
    if let Some(ref quorum_spec) = args.create_quorum {
        if args.quorum_out_dir.is_none() && quiet_mode && !json_mode {
            bail!(
                "Refusing to mint Shamir quorum shares under --quiet without --quorum-out-dir (generated shares would be permanently lost)"
            );
        }
        let (m, n) = parse_quorum_spec(quorum_spec)?;
        let (slot, shares) = ferroseal_local_kms::quorum::wrap_for_quorum(&dek, m, n)?;
        let armored: Vec<String> = shares.iter().map(|s| s.to_armored_string()).collect();

        if let Some(ref out_dir) = args.quorum_out_dir {
            std::fs::create_dir_all(out_dir).with_context(|| {
                format!("Failed to create quorum output directory: {:?}", out_dir)
            })?;

            for (idx, share_str) in armored.iter().enumerate() {
                let file_path = out_dir.join(format!("share_{}_of_{}.epkgshare", idx + 1, n));
                let mut f = create_secret_file(&file_path)?;
                writeln!(f, "# .epkg Break-Glass Emergency Recovery Share")?;
                writeln!(f, "# Quorum: {}-of-{} required to recover secret", m, n)?;
                writeln!(f, "# Slot ID: {}", hex::encode(slot.slot_id.as_slice()))?;
                writeln!(f, "{share_str}")?;
            }
        } else if json_mode {
            minted_quorum_shares = Some(armored);
        } else if args.input.is_none() && resolved_output.is_none() {
            // Writing binary container to stdout — emit generated shares to stderr so stdout stays pure
            eprintln!("Generated Break-Glass Quorum Shares ({m}-of-{n}):");
            for (idx, share_str) in armored.iter().enumerate() {
                eprintln!("  [{}] {share_str}", idx + 1);
            }
        } else {
            println!(
                "{}",
                "═══════════════════════════════════════════════════════════".dimmed()
            );
            println!(
                "  {} ({}-of-{})",
                "🔑 Generated Break-Glass Quorum Shares:".bold().cyan(),
                m,
                n
            );
            for (idx, share_str) in armored.iter().enumerate() {
                println!("    [{}] {}", idx + 1, share_str.green());
            }
            println!(
                "{}",
                "═══════════════════════════════════════════════════════════".dimmed()
            );
        }

        quorum_slot_opt = Some(slot);
    }

    if recipient_slots.is_empty() && quorum_slot_opt.is_none() {
        bail!("At least one recipient (--recipient), quorum policy (--create-quorum), or passphrase (--passphrase) must be specified");
    }

    let mut header = ContainerHeader::new(
        cipher_suite,
        args.chunk_size,
        legacy_wrapped,
        legacy_salt,
        args.kdf_memory_kib,
        args.kdf_iterations,
        args.kdf_parallelism,
    );
    header.set_recipients(recipient_slots);
    if let Some(q_slot) = quorum_slot_opt {
        header.add_quorum_slot(q_slot);
    }
    for tag in &args.tags {
        if let Some((k, v)) = tag.split_once('=') {
            header.set_custom_metadata(k.trim(), v.trim());
        } else {
            header.set_custom_metadata(tag.trim(), "true");
        }
    }

    header.set_compression(compression, args.compress_level);

    let parallel_cfg = args.threads.map(|t| ParallelConfig {
        num_workers: t,
        channel_capacity: t * 2,
    });

    // 5. Stream encryption: Direct Files (atomic temp + persist) vs POSIX Stdin/Stdout Piping
    let (bytes_encrypted, in_label, out_label) = match (&args.input, &resolved_output) {
        (Some(in_path), Some(out_path)) => {
            ensure_distinct_output(in_path, out_path)?;
            let in_file = File::open(in_path)
                .with_context(|| format!("Failed to open input file: {:?}", in_path))?;
            let in_len = in_file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut temp_out = create_sibling_temp_file(out_path)?;

            let pb = create_progress_bar(in_len, quiet_mode || json_mode);
            let enc_res = {
                let mut reader = BufReader::with_capacity(args.chunk_size as usize, in_file);
                let writer =
                    BufWriter::with_capacity(args.chunk_size as usize + 16, temp_out.as_file_mut());
                let mut progress_writer = pb.wrap_write(writer);
                let res = if args.threads == Some(1) {
                    SyncEncryptor::encrypt(&mut reader, &mut progress_writer, &dek, &mut header)
                } else {
                    ParallelStreamEncryptor::encrypt(
                        &mut reader,
                        &mut progress_writer,
                        &dek,
                        &mut header,
                        parallel_cfg,
                    )
                };
                if res.is_ok() {
                    progress_writer.flush()?;
                }
                res
            };
            pb.finish_and_clear();
            let n = enc_res.context("Encryption failed")?;
            temp_out
                .persist(out_path)
                .map_err(|e| e.error)
                .with_context(|| format!("Failed to finalize output file: {:?}", out_path))?;

            (
                n,
                in_path.display().to_string(),
                out_path.display().to_string(),
            )
        }
        (Some(in_path), None) => {
            let default_out = PathBuf::from(format!("{}.epkg", in_path.display()));
            ensure_distinct_output(in_path, &default_out)?;
            let in_file = File::open(in_path)
                .with_context(|| format!("Failed to open input file: {:?}", in_path))?;
            let in_len = in_file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut temp_out = create_sibling_temp_file(&default_out)?;

            let pb = create_progress_bar(in_len, quiet_mode || json_mode);
            let enc_res = {
                let mut reader = BufReader::with_capacity(args.chunk_size as usize, in_file);
                let writer =
                    BufWriter::with_capacity(args.chunk_size as usize + 16, temp_out.as_file_mut());
                let mut progress_writer = pb.wrap_write(writer);
                let res = if args.threads == Some(1) {
                    SyncEncryptor::encrypt(&mut reader, &mut progress_writer, &dek, &mut header)
                } else {
                    ParallelStreamEncryptor::encrypt(
                        &mut reader,
                        &mut progress_writer,
                        &dek,
                        &mut header,
                        parallel_cfg,
                    )
                };
                if res.is_ok() {
                    progress_writer.flush()?;
                }
                res
            };
            pb.finish_and_clear();
            let n = enc_res.context("Encryption failed")?;
            temp_out
                .persist(&default_out)
                .map_err(|e| e.error)
                .with_context(|| format!("Failed to finalize output file: {:?}", default_out))?;

            (
                n,
                in_path.display().to_string(),
                default_out.display().to_string(),
            )
        }
        (None, Some(out_path)) => {
            let mut temp_out = create_sibling_temp_file(out_path)?;
            let enc_res = {
                let mut reader = stdin().lock();
                let mut writer =
                    BufWriter::with_capacity(args.chunk_size as usize + 16, temp_out.as_file_mut());
                let res = SyncEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header);
                if res.is_ok() {
                    writer.flush()?;
                }
                res
            };
            let n = enc_res.context("Encryption failed from stdin")?;
            temp_out
                .persist(out_path)
                .map_err(|e| e.error)
                .with_context(|| format!("Failed to finalize output file: {:?}", out_path))?;

            (n, "<stdin>".into(), out_path.display().to_string())
        }
        (None, None) => {
            // Full POSIX pipe: stdin -> stdout
            let mut reader = stdin().lock();
            let mut writer = stdout().lock();

            let n = SyncEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header)
                .context("Encryption failed across stdio pipe")?;

            (n, "<stdin>".into(), "<stdout>".into())
        }
    };

    if json_mode {
        let mut json_result = serde_json::json!({
            "status": "success",
            "operation": "encrypt",
            "input": in_label,
            "output": out_label,
            "bytes_encrypted": bytes_encrypted,
            "cipher_suite": format!("{:?}", cipher_suite),
            "compression": format!("{:?}", compression),
            "file_id": hex::encode(header.file_id),
        });
        if let Some(ref shares) = minted_quorum_shares {
            json_result["quorum_shares"] = serde_json::json!(shares);
        }
        // Never corrupt piped binary ciphertext on stdout with JSON metadata
        if out_label == "<stdout>" {
            eprintln!("{json_result}");
        } else {
            println!("{json_result}");
        }
    } else if !quiet_mode && out_label != "<stdout>" {
        let compress_tag = match compression {
            ferroseal_core::compress::CompressionAlgorithm::None => String::new(),
            ferroseal_core::compress::CompressionAlgorithm::Zstd => {
                format!(" [zstd lvl {}]", args.compress_level)
            }
        };
        println!(
            "{} Encrypted {} ({} bytes) -> {}{}",
            "✔".green().bold(),
            in_label.bold(),
            bytes_encrypted,
            out_label.bold(),
            compress_tag.cyan()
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
            rpassword::prompt_password("Enter encryption passphrase: ")
                .context("Failed to read passphrase from terminal")?,
        );
        if prompt_pass.is_empty() {
            bail!("Passphrase cannot be empty");
        }
        let confirm_pass = zeroize::Zeroizing::new(
            rpassword::prompt_password("Confirm encryption passphrase: ")
                .context("Failed to read passphrase confirmation")?,
        );
        if *prompt_pass != *confirm_pass {
            bail!("Passphrase confirmation does not match");
        }
        return Ok(prompt_pass);
    }

    bail!("Passphrase required. Specify --passphrase, --passphrase-env, or --key-file.")
}

fn parse_quorum_spec(spec: &str) -> Result<(u8, u8)> {
    let trimmed = spec.trim();
    let parts: Vec<&str> = if trimmed.contains(':') {
        trimmed.split(':').collect()
    } else if trimmed.contains('/') {
        trimmed.split('/').collect()
    } else if trimmed.contains(',') {
        trimmed.split(',').collect()
    } else {
        bail!("Invalid quorum specification format: expected 'M:N' or 'M/N' (e.g. 3:5)");
    };

    if parts.len() != 2 {
        bail!("Invalid quorum specification format: expected 'M:N' (e.g. 3:5)");
    }

    let m: u8 = parts[0].trim().parse().context("Invalid threshold M")?;
    let n: u8 = parts[1].trim().parse().context("Invalid total shares N")?;

    if m < 2 {
        bail!("Threshold M must be at least 2");
    }
    if n < m {
        bail!("Total shares N ({n}) cannot be less than threshold M ({m})");
    }

    Ok((m, n))
}
