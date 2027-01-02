//! Pack-module command: packages a Python package or Node module directory into an in-memory loadable .epkg archive.

use crate::cli::{CipherArg, PackModuleArgs};
use crate::commands::{
    collect_recipients, create_secret_file, create_sibling_temp_file, warn_if_insecure_secret_file,
    wrap_recipient_slot,
};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::hw::HardwareFeatures;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::package::{PackageArchive, PackageBuilder};
use ferroseal_core::stream::{ParallelConfig, ParallelStreamEncryptor, SyncEncryptor};
use indicatif::{ProgressBar, ProgressStyle};
use std::io::{stdin, BufWriter, Cursor, IsTerminal, Write};
use std::path::Path;

/// Execute the pack-module subcommand.
pub fn execute(args: PackModuleArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    if !args.input.exists() || !args.input.is_dir() {
        bail!(
            "Input directory '{:?}' not found or is not a directory",
            args.input
        );
    }

    // 1. Resolve cipher suite
    let cipher_suite = match args.cipher {
        CipherArg::Auto => HardwareFeatures::detect().recommended_cipher(),
        CipherArg::Aes256Gcm => CipherSuite::Aes256Gcm,
        CipherArg::ChaCha20Poly1305 => CipherSuite::ChaCha20Poly1305,
    };

    let parsed_recipients = collect_recipients(&args.recipients, &args.recipient_files)?;
    let has_recipients = !parsed_recipients.is_empty() || args.create_quorum.is_some();

    // 2. Resolve Passphrase if provided or if no recipients/quorum are specified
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

    let root_pkg_name = args.package_name.as_deref().unwrap_or_else(|| {
        args.input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("package")
    });

    if !quiet_mode && !json_mode {
        println!(
            "📦 Packaging directory '{}' as root module '{}'...",
            args.input.display().to_string().cyan(),
            root_pkg_name.bold().yellow()
        );
    }

    // 3. Assemble virtual package archive in-memory
    let unencrypted_package_bytes =
        PackageBuilder::build_from_dir(&args.input, Some(root_pkg_name))
            .context("Failed to construct virtual package archive")?;

    // Parse temporary archive metadata for reporting
    let archive_meta = PackageArchive::parse(unencrypted_package_bytes.clone())
        .context("Internal verification of constructed package archive failed")?;
    let entry_count = archive_meta.list_entries().len();

    // 4. Generate random ephemeral DEK and envelope slots
    let dek = SecretKey::generate();
    let mut recipient_slots = Vec::new();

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

    for recipient in &parsed_recipients {
        recipient_slots.push(wrap_recipient_slot(&dek, recipient)?);
    }

    let mut quorum_slot_opt = None;
    let mut minted_quorum_shares: Option<Vec<String>> = None;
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

    let compression = match args.compress {
        crate::cli::CompressArg::None => ferroseal_core::compress::CompressionAlgorithm::None,
        crate::cli::CompressArg::Zstd => ferroseal_core::compress::CompressionAlgorithm::Zstd,
    };
    header.set_compression(compression, args.compress_level);

    let parallel_cfg = args.threads.map(|t| ParallelConfig {
        num_workers: t,
        channel_capacity: t * 2,
    });

    // 5. Output file path (accept both positional and -o/--output; write atomically via sibling temp)
    let output_path = args.resolved_output().cloned().unwrap_or_else(|| {
        let mut p = args.input.clone();
        p.set_extension("epkg");
        p
    });

    let mut temp_out = create_sibling_temp_file(&output_path)?;

    let pb = if quiet_mode || json_mode {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(unencrypted_package_bytes.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta})")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb
    };

    let bytes_written = {
        let mut reader = Cursor::new(unencrypted_package_bytes);
        let writer = BufWriter::new(temp_out.as_file_mut());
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
    }
    .context("Package encryption failed")?;

    pb.finish_and_clear();
    temp_out
        .persist(&output_path)
        .map_err(|e| e.error)
        .with_context(|| format!("Failed to finalize package output file: {:?}", output_path))?;

    if json_mode {
        let mut json_result = serde_json::json!({
            "status": "success",
            "operation": "pack_module",
            "input": args.input.display().to_string(),
            "output": output_path.display().to_string(),
            "root_name": root_pkg_name,
            "entry_count": entry_count,
            "bytes_encrypted": bytes_written,
            "cipher_suite": format!("{:?}", cipher_suite),
            "compression": format!("{:?}", compression),
        });
        if let Some(ref shares) = minted_quorum_shares {
            json_result["quorum_shares"] = serde_json::json!(shares);
        }
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} In-Memory Package Archive created: {} ({} entries, {:.2} MB)",
            "✔".green().bold(),
            output_path.display().to_string().bold(),
            entry_count,
            bytes_written as f64 / (1024.0 * 1024.0)
        );
        println!(
            "  Mount in Python with: epkg.mount(\"{}\", passphrase=\"...\")",
            output_path.display().to_string().cyan()
        );
    }

    Ok(())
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
            rpassword::prompt_password("Enter package encryption passphrase: ")
                .context("Failed to read passphrase from terminal")?,
        );
        if prompt_pass.is_empty() {
            bail!("Passphrase cannot be empty");
        }
        let confirm_pass = zeroize::Zeroizing::new(
            rpassword::prompt_password("Confirm package encryption passphrase: ")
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
        bail!("Invalid quorum format: expected 'M:N' or 'M/N' (e.g. 3:5)");
    };

    if parts.len() != 2 {
        bail!("Invalid quorum format: expected 'M:N' (e.g. 3:5)");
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
