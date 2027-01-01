//! Pack command: packages an application into a single standalone Self-Decrypting Executable (SFX).
//!
//! Supports both the lightweight terminal stub (`ferroseal-sfx`) and the native Slint GUI
//! unlock stub (`ferroseal-sfx-gui`) with zero external compiler dependencies.

use crate::cli::{CipherArg, PackArgs};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE, SFX_MAGIC};
use ferroseal_core::hw::HardwareFeatures;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncEncryptor;
use ferroseal_local_kms::{KmsProvider, PassphraseProvider};
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

/// Execute the pack subcommand.
pub fn execute(args: PackArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    if !args.input.exists() {
        bail!("Input file '{:?}' not found", args.input);
    }

    // 1. Resolve cipher suite
    let cipher_suite = match args.cipher {
        CipherArg::Auto => HardwareFeatures::detect().recommended_cipher(),
        CipherArg::Aes256Gcm => CipherSuite::Aes256Gcm,
        CipherArg::ChaCha20Poly1305 => CipherSuite::ChaCha20Poly1305,
    };

    // 2. Resolve Passphrase
    let passphrase =
        resolve_passphrase(args.passphrase.as_deref(), args.passphrase_env.as_deref())?;

    // 3. Encrypt target input into an authenticated .epkg container
    let in_file = File::open(&args.input)
        .with_context(|| format!("Failed to open input file: {:?}", args.input))?;
    let in_len = in_file.metadata().map(|m| m.len()).unwrap_or(0);

    let pb = if quiet_mode || json_mode {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(in_len);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta}) {msg}")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb.set_message(if args.gui {
            "Packing Slint GUI SFX payload..."
        } else {
            "Encrypting payload..."
        });
        pb
    };

    let dek = SecretKey::generate();
    let kms_provider = PassphraseProvider::new_with_fresh_salt(
        &passphrase,
        args.kdf_memory_kib,
        args.kdf_iterations,
        args.kdf_parallelism,
    )
    .context("Failed to initialize Argon2id KDF provider")?;

    let wrapped_dek = kms_provider
        .wrap_key(&dek)
        .context("Failed to wrap DEK under derived KEK")?;

    let mut header = ContainerHeader::new(
        cipher_suite,
        DEFAULT_CHUNK_SIZE,
        wrapped_dek,
        kms_provider.salt,
        args.kdf_memory_kib,
        args.kdf_iterations,
        args.kdf_parallelism,
    );

    let compression = match args.compress {
        crate::cli::CompressArg::None => ferroseal_core::compress::CompressionAlgorithm::None,
        crate::cli::CompressArg::Zstd => ferroseal_core::compress::CompressionAlgorithm::Zstd,
    };
    header.set_compression(compression, args.compress_level);

    for tag in &args.tags {
        if let Some((k, v)) = tag.split_once('=') {
            header.set_custom_metadata(k.trim(), v.trim());
        } else {
            header.set_custom_metadata(tag.trim(), "true");
        }
    }

    // 4. Locate SFX Stub Binary (Slint GUI stub if --gui, otherwise CLI stub)
    let stub_bytes = resolve_stub_bytes(args.stub.as_deref(), args.gui)?;
    let stub_len = stub_bytes.len() as u64;

    // 5. Setup output destination
    let output_path = args.output.unwrap_or_else(|| {
        let stem = args.input.file_stem().unwrap_or_default().to_string_lossy();
        #[cfg(windows)]
        let ext = "exe";
        #[cfg(not(windows))]
        let ext = "bin";
        PathBuf::from(format!("{stem}_protected.{ext}"))
    });

    let out_file = File::create(&output_path)
        .with_context(|| format!("Failed to create output file: {:?}", output_path))?;
    let mut out_writer = BufWriter::new(out_file);

    // 6. Write Canonical Untampered Stub
    out_writer
        .write_all(&stub_bytes)
        .context("Failed to write SFX launcher stub")?;

    // 7. Stream Encrypt payload directly into output file (Constant Memory O(1))
    let parallel_cfg = args
        .threads
        .map(|t| ferroseal_core::stream::ParallelConfig {
            num_workers: t,
            channel_capacity: t * 2,
        });

    let reader = BufReader::new(in_file);
    let mut progress_reader = pb.wrap_read(reader);

    let enc_res = if args.threads == Some(1) {
        SyncEncryptor::encrypt(&mut progress_reader, &mut out_writer, &dek, &mut header)
    } else {
        ferroseal_core::stream::ParallelStreamEncryptor::encrypt(
            &mut progress_reader,
            &mut out_writer,
            &dek,
            &mut header,
            parallel_cfg,
        )
    };
    if let Err(e) = enc_res {
        drop(out_writer);
        let _ = std::fs::remove_file(&output_path);
        return Err(e).context("Payload encryption failed");
    }

    out_writer.flush()?;

    let current_len = out_writer
        .get_ref()
        .metadata()
        .map(|m| m.len())
        .unwrap_or(0);
    let payload_len = current_len.saturating_sub(stub_len);

    // 8. Build and write 64-Byte SFX Trailer
    let original_filename = args
        .input
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "payload.exe".to_string());

    let mut trailer = [0u8; 64];
    trailer[0..8].copy_from_slice(&stub_len.to_le_bytes());
    trailer[8..16].copy_from_slice(&payload_len.to_le_bytes());

    let masked_name =
        ferroseal_core::format::mask_sfx_filename(&original_filename, &kms_provider.salt);
    trailer[16..56].copy_from_slice(&masked_name);
    trailer[56..64].copy_from_slice(SFX_MAGIC);

    out_writer.write_all(&trailer)?;
    out_writer.flush()?;
    drop(out_writer);

    pb.finish_and_clear();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&output_path, std::fs::Permissions::from_mode(0o755));
    }

    let total_sfx_size = stub_len + payload_len + 64;
    let launcher_kind = if args.gui { "SlintGUI" } else { "Terminal" };

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "pack_sfx",
            "launcher": launcher_kind,
            "input": args.input.display().to_string(),
            "output": output_path.display().to_string(),
            "payload_size": payload_len,
            "sfx_size": total_sfx_size,
            "cipher_suite": format!("{:?}", cipher_suite),
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Self-Decrypting Executable ({}) created: {} ({:.2} MB)",
            "✔".green().bold(),
            launcher_kind.cyan(),
            output_path.display().to_string().bold(),
            total_sfx_size as f64 / (1024.0 * 1024.0)
        );
        println!(
            "  Target payload '{}' is protected with {:?} + Argon2id.",
            original_filename.cyan(),
            cipher_suite
        );
    }

    Ok(())
}

fn resolve_stub_bytes(custom_stub: Option<&Path>, gui_mode: bool) -> Result<Vec<u8>> {
    if let Some(path) = custom_stub {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Failed to read custom SFX stub from {:?}", path))?;
        return Ok(bytes);
    }

    let bin_base = if gui_mode {
        "ferroseal-sfx-gui"
    } else {
        "ferroseal-sfx"
    };
    #[cfg(windows)]
    let bin_name = format!("{bin_base}.exe");
    #[cfg(not(windows))]
    let bin_name = bin_base.to_string();

    let mut candidates = Vec::new();
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            candidates.push(dir.join(&bin_name));
        }
    }

    candidates.push(PathBuf::from(format!("target/release/{bin_name}")));
    candidates.push(PathBuf::from(format!("target/debug/{bin_name}")));
    candidates.push(PathBuf::from(format!("../target/release/{bin_name}")));
    candidates.push(PathBuf::from(format!("../target/debug/{bin_name}")));

    for candidate in candidates {
        if candidate.exists() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                return Ok(bytes);
            }
        }
    }

    bail!(
        "Could not locate '{bin_name}' launcher stub binary. Build it first with `cargo build -p {bin_base}` or pass --stub <path>."
    )
}

fn resolve_passphrase(passphrase_arg: Option<&str>, env_var_arg: Option<&str>) -> Result<String> {
    if let Some(pass) = passphrase_arg {
        return Ok(pass.to_string());
    }

    if let Some(var_name) = env_var_arg {
        let val = std::env::var(var_name)
            .with_context(|| format!("Environment variable '{var_name}' not found"))?;
        return Ok(val);
    }

    if std::io::stdin().is_terminal() {
        let prompt_pass = rpassword::prompt_password("Enter encryption passkey for SFX: ")
            .context("Failed to read passkey from terminal")?;
        if prompt_pass.is_empty() {
            bail!("Passkey cannot be empty");
        }
        let confirm_pass = rpassword::prompt_password("Confirm encryption passkey: ")
            .context("Failed to read passkey confirmation")?;
        if prompt_pass != confirm_pass {
            bail!("Passkey confirmation does not match");
        }
        return Ok(prompt_pass);
    }

    bail!("Passkey required. Specify --passphrase or --passphrase-env.")
}

trait IsTerminalCheck {
    fn is_terminal(&self) -> bool;
}

impl IsTerminalCheck for std::io::Stdin {
    fn is_terminal(&self) -> bool {
        std::io::IsTerminal::is_terminal(self)
    }
}
