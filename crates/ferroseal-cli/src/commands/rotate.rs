//! Key Rotation command implementation.

use crate::cli::RotateArgs;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::format::ContainerHeader;
use ferroseal_local_kms::{ContainerRotator, KmsProvider, PassphraseProvider};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use tempfile::NamedTempFile;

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
        args.old_key_file.as_deref(),
        &unverified_header,
        "Enter CURRENT container passphrase: ",
    )?;

    // 3. Resolve New Provider
    let new_provider =
        resolve_new_provider(args.new_passphrase.as_deref(), args.new_key_file.as_deref())?;

    // 4. Perform Header-Only Key Rotation
    let (new_header, bytes_copied, final_dest) = if let Some(out_path) = explicit_output {
        let in_file = File::open(input_path)?;
        let mut reader = BufReader::new(in_file);
        let out_file = File::create(&out_path)
            .with_context(|| format!("Failed to create output file: {:?}", out_path))?;
        let mut writer = BufWriter::new(out_file);

        let (hdr, copied) =
            ContainerRotator::rotate(&mut reader, &mut writer, &*old_provider, &*new_provider)
                .context("Key rotation failed (invalid current credentials or corrupted header)")?;
        writer.flush()?;
        (hdr, copied, out_path)
    } else {
        let parent_dir = input_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp_file = NamedTempFile::new_in(parent_dir)
            .with_context(|| format!("Failed to create temporary file in {:?}", parent_dir))?;

        let (hdr, copied) = {
            let in_file = File::open(input_path)?;
            let mut reader = BufReader::new(in_file);
            let mut writer = BufWriter::new(temp_file.as_file_mut());
            let res =
                ContainerRotator::rotate(&mut reader, &mut writer, &*old_provider, &*new_provider)
                    .context(
                        "Key rotation failed (invalid current credentials or corrupted header)",
                    )?;
            writer.flush()?;
            res
        };
        // Reader and writer handles are closed before atomic replace (required on Windows)
        temp_file
            .persist(input_path)
            .map_err(|e| anyhow::anyhow!("Failed to replace container atomically: {}", e.error))?;
        (hdr, copied, input_path.clone())
    };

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
    keyfile_opt: Option<&Path>,
    header: &ContainerHeader,
    prompt: &str,
) -> Result<Box<dyn KmsProvider>> {
    let pass = if let Some(kf_path) = keyfile_opt {
        let bytes = std::fs::read(kf_path)
            .with_context(|| format!("Failed to read key file: {:?}", kf_path))?;
        hex::encode(bytes)
    } else if let Some(p) = passphrase_opt {
        p.to_string()
    } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        rpassword::prompt_password(prompt)?
    } else {
        bail!("Old credential required. Specify --old-passphrase or --old-key-file.");
    };

    let provider = PassphraseProvider::new(
        &pass,
        header.kdf_salt,
        header.kdf_memory_kib,
        header.kdf_iterations,
        header.kdf_parallelism,
    )?;
    Ok(Box::new(provider))
}

fn resolve_new_provider(
    passphrase_opt: Option<&str>,
    keyfile_opt: Option<&Path>,
) -> Result<Box<dyn KmsProvider>> {
    let pass = if let Some(kf_path) = keyfile_opt {
        let bytes = std::fs::read(kf_path)
            .with_context(|| format!("Failed to read key file: {:?}", kf_path))?;
        hex::encode(bytes)
    } else if let Some(p) = passphrase_opt {
        p.to_string()
    } else if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let p1 = rpassword::prompt_password("Enter NEW container passphrase: ")?;
        let p2 = rpassword::prompt_password("Confirm NEW container passphrase: ")?;
        if p1 != p2 {
            bail!("New passphrase confirmation does not match");
        }
        p1
    } else {
        bail!("New credential required. Specify --new-passphrase or --new-key-file.");
    };

    let provider = PassphraseProvider::new_with_fresh_salt(
        &pass,
        ferroseal_local_kms::argon::DEFAULT_MEMORY_KIB,
        ferroseal_local_kms::argon::DEFAULT_ITERATIONS,
        ferroseal_local_kms::argon::DEFAULT_PARALLELISM,
    )?;
    Ok(Box::new(provider))
}
