//! Key Rotation command implementation.

use crate::cli::RotateArgs;
use crate::commands::warn_if_insecure_secret_file;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::format::ContainerHeader;
use ferroseal_local_kms::{ContainerRotator, KmsProvider, PassphraseProvider};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

/// Execute the key rotation subcommand.
pub fn execute(args: RotateArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    let input_path = &args.input;
    let explicit_output = args.resolved_output().cloned();

    // 1. Read full length-prefixed header to extract KDF parameters
    let unverified_header = {
        let in_file = File::open(input_path)
            .with_context(|| format!("Failed to open container file: {:?}", input_path))?;
        let mut peek_reader = BufReader::new(in_file);
        ContainerHeader::read_from(&mut peek_reader, None)
            .context("Failed to parse .epkg container header")?
    };

    // 2. Resolve Old Provider
    let old_provider = resolve_provider(
        args.old_passphrase.as_deref(),
        args.old_passphrase_env.as_deref(),
        args.old_key_file.as_deref(),
        &unverified_header,
        "Enter CURRENT container passphrase: ",
    )?;

    // 3. Resolve New Provider (preserving original KDF strength)
    let new_provider = resolve_new_provider(
        args.new_passphrase.as_deref(),
        args.new_passphrase_env.as_deref(),
        args.new_key_file.as_deref(),
        &unverified_header,
    )?;

    // 4. Perform Header-Only Key Rotation via atomic sibling NamedTempFile
    // (safe even when output_path resolves to input_path, and auto-cleans on error)
    let final_dest = explicit_output.unwrap_or_else(|| input_path.clone());
    let dest_parent = final_dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp_file = NamedTempFile::new_in(dest_parent)
        .with_context(|| format!("Failed to create temporary file in {:?}", dest_parent))?;

    let (new_header, bytes_copied) = {
        let in_file = File::open(input_path)?;
        let mut reader = BufReader::new(in_file);
        let mut writer = BufWriter::new(temp_file.as_file_mut());
        let res =
            ContainerRotator::rotate(&mut reader, &mut writer, &*old_provider, &*new_provider)
                .context("Key rotation failed (invalid current credentials or corrupted header)")?;
        writer.flush()?;
        res
    };
    // Reader and writer handles are closed before atomic replace (required on Windows)
    temp_file
        .persist(&final_dest)
        .map_err(|e| anyhow::anyhow!("Failed to finalize rotated container: {}", e.error))?;

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "key_rotation",
            "container": input_path.display().to_string(),
            "output": final_dest.display().to_string(),
            "chunk_bytes_copied": bytes_copied,
            "new_key_identifier": new_header.key_identifier,
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Successfully rotated key for {} -> {}",
            "✔".green().bold(),
            input_path.display().to_string().bold(),
            final_dest.display().to_string().bold()
        );
    }

    Ok(())
}

fn resolve_provider(
    passphrase_opt: Option<&str>,
    passphrase_env_opt: Option<&str>,
    keyfile_opt: Option<&Path>,
    header: &ContainerHeader,
    prompt: &str,
) -> Result<Box<dyn KmsProvider>> {
    let pass = Zeroizing::new(if let Some(kf_path) = keyfile_opt {
        warn_if_insecure_secret_file(kf_path);
        let bytes = Zeroizing::new(
            std::fs::read(kf_path)
                .with_context(|| format!("Failed to read key file: {:?}", kf_path))?,
        );
        if bytes.is_empty() {
            bail!("Key file cannot be empty");
        }
        hex::encode(&*bytes)
    } else if let Some(p) = passphrase_opt {
        if p.is_empty() {
            bail!("Current passphrase cannot be empty");
        }
        p.to_string()
    } else if let Some(env_var) = passphrase_env_opt {
        let val = std::env::var(env_var)
            .with_context(|| format!("Environment variable '{env_var}' not found"))?;
        if val.is_empty() {
            bail!("Environment variable '{env_var}' is empty");
        }
        val
    } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        rpassword::prompt_password(prompt)?
    } else {
        bail!(
            "Old credential required. Specify --old-passphrase, --old-passphrase-env, or --old-key-file."
        );
    });

    let kdf_salt = if !header.wrapped_dek.is_empty() {
        header.kdf_salt
    } else if let Some(slot) = header
        .recipients
        .iter()
        .find(|s| s.slot_type == ferroseal_core::format::SlotType::Passphrase)
    {
        slot.kdf_salt
    } else {
        header.kdf_salt
    };

    let provider = PassphraseProvider::new(
        &pass,
        kdf_salt,
        header.kdf_memory_kib,
        header.kdf_iterations,
        header.kdf_parallelism,
    )?;
    Ok(Box::new(provider))
}

fn resolve_new_provider(
    passphrase_opt: Option<&str>,
    passphrase_env_opt: Option<&str>,
    keyfile_opt: Option<&Path>,
    header: &ContainerHeader,
) -> Result<Box<dyn KmsProvider>> {
    let pass = Zeroizing::new(if let Some(kf_path) = keyfile_opt {
        warn_if_insecure_secret_file(kf_path);
        let bytes = Zeroizing::new(
            std::fs::read(kf_path)
                .with_context(|| format!("Failed to read key file: {:?}", kf_path))?,
        );
        if bytes.is_empty() {
            bail!("New key file cannot be empty");
        }
        hex::encode(&*bytes)
    } else if let Some(p) = passphrase_opt {
        if p.is_empty() {
            bail!("New passphrase cannot be empty");
        }
        p.to_string()
    } else if let Some(env_var) = passphrase_env_opt {
        let val = std::env::var(env_var)
            .with_context(|| format!("Environment variable '{env_var}' not found"))?;
        if val.is_empty() {
            bail!("Environment variable '{env_var}' is empty");
        }
        val
    } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let p1 = Zeroizing::new(rpassword::prompt_password(
            "Enter NEW container passphrase: ",
        )?);
        if p1.is_empty() {
            bail!("New passphrase cannot be empty");
        }
        let p2 = Zeroizing::new(rpassword::prompt_password(
            "Confirm NEW container passphrase: ",
        )?);
        if *p1 != *p2 {
            bail!("New passphrase confirmation does not match");
        }
        p1.to_string()
    } else {
        bail!(
            "New credential required. Specify --new-passphrase, --new-passphrase-env, or --new-key-file."
        );
    });

    // Preserve the original container's Argon2id cost (never silently downgrade stronger headers)
    let mem_kib = header
        .kdf_memory_kib
        .max(ferroseal_local_kms::argon::DEFAULT_MEMORY_KIB);
    let iterations = header
        .kdf_iterations
        .max(ferroseal_local_kms::argon::DEFAULT_ITERATIONS);
    let parallelism = header
        .kdf_parallelism
        .max(ferroseal_local_kms::argon::DEFAULT_PARALLELISM);

    let provider =
        PassphraseProvider::new_with_fresh_salt(&pass, mem_kib, iterations, parallelism)?;
    Ok(Box::new(provider))
}
