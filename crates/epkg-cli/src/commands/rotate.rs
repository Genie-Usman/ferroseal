//! Key Rotation command implementation.

use crate::cli::RotateArgs;
use anyhow::{bail, Context, Result};
use colored::Colorize;
use epkg_core::format::ContainerHeader;
use epkg_local_kms::{ContainerRotator, KeyfileProvider, KmsProvider, PassphraseProvider};
use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, Read};
use std::path::{Path, PathBuf};

/// Execute the key rotation subcommand.
pub fn execute(args: RotateArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    let input_path = &args.input;
    let temp_output = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.tmp_rotated", input_path.display())));

    // 1. Read header to extract KDF parameters
    let in_file = File::open(input_path)
        .with_context(|| format!("Failed to open container file: {:?}", input_path))?;
    let mut peek_reader = BufReader::new(in_file);

    let mut peek_buf = vec![0u8; 4096];
    let n = peek_reader.read(&mut peek_buf)?;
    let unverified_header = ContainerHeader::read_from(&mut Cursor::new(&peek_buf[..n]), None)
        .context("Failed to parse .epkg container header")?;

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
    let in_file = File::open(input_path)?;
    let mut reader = BufReader::new(in_file);
    let out_file = File::create(&temp_output)
        .with_context(|| format!("Failed to create temporary output file: {:?}", temp_output))?;
    let mut writer = BufWriter::new(out_file);

    let (new_header, bytes_copied) =
        ContainerRotator::rotate(&mut reader, &mut writer, &*old_provider, &*new_provider)
            .context("Key rotation failed (invalid current credentials or corrupted header)")?;

    // If no explicit output was given, replace input with rotated file atomically
    if args.output.is_none() {
        std::fs::rename(&temp_output, input_path)?;
    }

    let final_dest = args.output.unwrap_or_else(|| input_path.clone());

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
    if let Some(kf_path) = keyfile_opt {
        let provider = KeyfileProvider::load(kf_path, false)?;
        return Ok(Box::new(provider));
    }

    let pass = if let Some(p) = passphrase_opt {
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
    if let Some(kf_path) = keyfile_opt {
        let provider = KeyfileProvider::load(kf_path, false)?;
        return Ok(Box::new(provider));
    }

    let pass = if let Some(p) = passphrase_opt {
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
        epkg_local_kms::argon::DEFAULT_MEMORY_KIB,
        epkg_local_kms::argon::DEFAULT_ITERATIONS,
        epkg_local_kms::argon::DEFAULT_PARALLELISM,
    )?;
    Ok(Box::new(provider))
}
