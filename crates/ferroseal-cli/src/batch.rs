//! Multithreaded batch directory encryption and decryption using `rayon` and `walkdir`.

use crate::commands::{
    create_sibling_temp_file, ensure_distinct_output, unwrap_dek_from_header, wrap_recipient_slot,
    ParsedIdentity, ParsedRecipient,
};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
use ferroseal_local_kms::MultiRecipientEnvelope;
use indicatif::{ProgressBar, ProgressStyle};
use rayon::prelude::*;
use std::fs::{create_dir_all, File};
use std::io::{BufReader, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use walkdir::WalkDir;

fn run_in_optional_pool<F>(threads: Option<usize>, f: F) -> Result<()>
where
    F: FnOnce() -> Result<()> + Send,
{
    if let Some(n) = threads {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .build()
            .context("Failed to initialize worker thread pool")?;
        pool.install(f)
    } else {
        f()
    }
}

/// Encrypt all regular files within a directory in parallel.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_directory(
    input_dir: &Path,
    output_dir: &Path,
    passphrase: Option<&str>,
    recipients: &[ParsedRecipient],
    cipher_suite: CipherSuite,
    compression: CompressionAlgorithm,
    compress_level: i32,
    chunk_size: u32,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    tags: &[String],
    threads: Option<usize>,
    json_mode: bool,
    quiet_mode: bool,
) -> Result<()> {
    if passphrase.is_none() && recipients.is_empty() {
        bail!(
            "At least one credential (--passphrase, --passphrase-env, --key-file, --recipient, or --recipient-file) is required for recursive directory encryption"
        );
    }

    let same_dir = std::fs::canonicalize(input_dir)
        .ok()
        .zip(std::fs::canonicalize(output_dir).ok())
        .is_some_and(|(a, b)| a == b);

    let files: Vec<PathBuf> = WalkDir::new(input_dir)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                // Avoid re-encrypting sibling `.epkg` outputs when encrypting in place
                && !(same_dir && e.path().extension().is_some_and(|ext| ext == "epkg"))
        })
        .map(|e| e.path().to_path_buf())
        .collect();

    if files.is_empty() {
        if !quiet_mode && !json_mode {
            println!("No files found in directory: {:?}", input_dir);
        }
        return Ok(());
    }

    let progress = if quiet_mode || json_mode {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(files.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} files ({eta})")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb
    };

    let total_bytes = Arc::new(AtomicU64::new(0));

    run_in_optional_pool(threads, || {
        files.par_iter().try_for_each(|src_path| -> Result<()> {
            let rel_path = src_path.strip_prefix(input_dir).unwrap_or(src_path);
            let mut dest_path = output_dir.join(rel_path);
            let new_file_name = format!(
                "{}.epkg",
                dest_path.file_name().unwrap_or_default().to_string_lossy()
            );
            dest_path.set_file_name(new_file_name);

            if let Some(parent) = dest_path.parent() {
                create_dir_all(parent)?;
            }
            ensure_distinct_output(src_path, &dest_path)?;

            let dek = SecretKey::generate();
            let mut recipient_slots = Vec::new();

            let (legacy_wrapped, legacy_salt) = if let Some(pass) = passphrase {
                let slot = MultiRecipientEnvelope::wrap_for_passphrase(
                    &dek,
                    pass,
                    memory_kib,
                    iterations,
                    parallelism,
                )?;
                let salt = slot.kdf_salt;
                let wrapped = slot.wrapped_dek.clone();
                recipient_slots.push(slot);
                (wrapped, salt)
            } else {
                (Vec::new(), [0u8; 16])
            };

            for recipient in recipients {
                recipient_slots.push(wrap_recipient_slot(&dek, recipient)?);
            }

            let mut header = ContainerHeader::new(
                cipher_suite,
                chunk_size,
                legacy_wrapped,
                legacy_salt,
                memory_kib,
                iterations,
                parallelism,
            );
            header.set_recipients(recipient_slots);
            header.set_compression(compression, compress_level);
            for tag in tags {
                if let Some((k, v)) = tag.split_once('=') {
                    header.set_custom_metadata(k.trim(), v.trim());
                } else {
                    header.set_custom_metadata(tag.trim(), "true");
                }
            }

            let mut temp_out = create_sibling_temp_file(&dest_path)?;
            let n = {
                let in_file = File::open(src_path)
                    .with_context(|| format!("Failed to open file: {:?}", src_path))?;
                let mut reader = BufReader::with_capacity(chunk_size as usize, in_file);
                let mut writer =
                    BufWriter::with_capacity(chunk_size as usize + 16, temp_out.as_file_mut());
                let res = SyncEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header)?;
                writer.flush()?;
                res
            };
            temp_out
                .persist(&dest_path)
                .map_err(|e| e.error)
                .with_context(|| format!("Failed to finalize output: {:?}", dest_path))?;

            total_bytes.fetch_add(n, Ordering::Relaxed);
            progress.inc(1);

            Ok(())
        })
    })?;

    progress.finish_and_clear();
    let total_bytes_encrypted = total_bytes.load(Ordering::Relaxed);

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "batch_encrypt",
            "files_processed": files.len(),
            "total_bytes": total_bytes_encrypted,
            "input_dir": input_dir.display().to_string(),
            "output_dir": output_dir.display().to_string(),
            "compression": format!("{:?}", compression),
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Batch encrypted {} files ({} bytes) into {}",
            "✔".green().bold(),
            files.len().to_string().bold(),
            total_bytes_encrypted,
            output_dir.display().to_string().bold()
        );
    }

    Ok(())
}

/// Decrypt all `.epkg` files within a directory in parallel.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_directory(
    input_dir: &Path,
    output_dir: &Path,
    passphrase: Option<&str>,
    identity: Option<&ParsedIdentity>,
    shares: Option<&[ferroseal_local_kms::quorum::RecoveryShare]>,
    json_mode: bool,
    quiet_mode: bool,
) -> Result<()> {
    if passphrase.is_none() && identity.is_none() && shares.is_none() {
        bail!(
            "At least one credential (--passphrase, --passphrase-env, --key-file, --identity, or --shares) is required for recursive directory decryption"
        );
    }

    let files: Vec<PathBuf> = WalkDir::new(input_dir)
        .into_iter()
        .filter_map(std::result::Result::ok)
        .filter(|e| {
            e.file_type().is_file() && e.path().extension().is_some_and(|ext| ext == "epkg")
        })
        .map(|e| e.path().to_path_buf())
        .collect();

    if files.is_empty() {
        if !quiet_mode && !json_mode {
            println!("No .epkg files found in directory: {:?}", input_dir);
        }
        return Ok(());
    }

    let progress = if quiet_mode || json_mode {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(files.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.cyan} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} files ({eta})")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb
    };

    let total_bytes = Arc::new(AtomicU64::new(0));

    files.par_iter().try_for_each(|src_path| -> Result<()> {
        let rel_path = src_path.strip_prefix(input_dir).unwrap_or(src_path);
        let mut dest_path = output_dir.join(rel_path);

        let new_file_name = if let Some(name_str) = dest_path.file_name().and_then(|n| n.to_str()) {
            name_str
                .strip_suffix(".epkg")
                .unwrap_or(name_str)
                .to_string()
        } else {
            "decrypted.bin".to_string()
        };
        dest_path.set_file_name(new_file_name);

        if let Some(parent) = dest_path.parent() {
            create_dir_all(parent)?;
        }
        ensure_distinct_output(src_path, &dest_path)?;

        let in_file = File::open(src_path)?;
        let mut reader = BufReader::new(in_file);
        let unverified_header = ContainerHeader::read_from(&mut reader, None)
            .with_context(|| format!("Failed to parse container header: {:?}", src_path))?;

        let dek = unwrap_dek_from_header(&unverified_header, passphrase, identity, shares)?;

        let mut in_file = reader.into_inner();
        in_file.seek(SeekFrom::Start(0))?;
        let mut temp_out = create_sibling_temp_file(&dest_path)?;

        let (_, bytes) = {
            let mut full_reader = BufReader::new(in_file);
            let mut writer = BufWriter::new(temp_out.as_file_mut());
            let res = SyncDecryptor::decrypt(&mut full_reader, &mut writer, &dek)?;
            writer.flush()?;
            res
        };
        temp_out
            .persist(&dest_path)
            .map_err(|e| e.error)
            .with_context(|| format!("Failed to finalize decrypted file: {:?}", dest_path))?;

        total_bytes.fetch_add(bytes, Ordering::Relaxed);
        progress.inc(1);

        Ok(())
    })?;

    progress.finish_and_clear();
    let total_bytes_decrypted = total_bytes.load(Ordering::Relaxed);

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "batch_decrypt",
            "files_processed": files.len(),
            "total_bytes": total_bytes_decrypted,
            "input_dir": input_dir.display().to_string(),
            "output_dir": output_dir.display().to_string(),
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Batch decrypted {} files ({} bytes) into {}",
            "✔".green().bold(),
            files.len().to_string().bold(),
            total_bytes_decrypted,
            output_dir.display().to_string().bold()
        );
    }

    Ok(())
}
