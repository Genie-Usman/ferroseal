//! Pack command: packages an application into a single standalone Self-Decrypting Executable (SFX).
//!
//! Supports both the lightweight terminal stub (`ferroseal-sfx`) and the native OS GUI
//! unlock stub (`ferroseal-sfx-gui`) with zero external compiler dependencies.

use crate::cli::{CipherArg, PackArgs};
use crate::commands::{
    collect_recipients, create_sibling_temp_file, ensure_distinct_output, wrap_recipient_slot,
};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE, SFX_MAGIC};
use ferroseal_core::hw::HardwareFeatures;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncEncryptor;
use ferroseal_local_kms::MultiRecipientEnvelope;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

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

    // 2. Collect optional asymmetric recipients & resolve passphrase
    let parsed_recipients = collect_recipients(&args.recipients, &args.recipient_files)?;
    let has_recipients = !parsed_recipients.is_empty();

    let passphrase_opt =
        if args.passphrase.is_some() || args.passphrase_env.is_some() || !has_recipients {
            Some(resolve_passphrase(
                args.passphrase.as_deref(),
                args.passphrase_env.as_deref(),
            )?)
        } else {
            None
        };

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
            "Packing native GUI SFX payload..."
        } else {
            "Encrypting payload..."
        });
        pb
    };

    let dek = SecretKey::generate();
    let mut recipient_slots = Vec::new();

    let (legacy_wrapped, legacy_salt) = if let Some(ref pass) = passphrase_opt {
        let slot = MultiRecipientEnvelope::wrap_for_passphrase(
            &dek,
            pass,
            args.kdf_memory_kib,
            args.kdf_iterations,
            args.kdf_parallelism,
        )
        .context("Failed to initialize Argon2id KDF provider")?;
        let wrapped = slot.wrapped_dek.clone();
        let salt = slot.kdf_salt;
        recipient_slots.push(slot);
        (wrapped, salt)
    } else {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&SecretKey::generate().as_bytes()[..16]);
        (Vec::new(), salt)
    };

    for recipient in &parsed_recipients {
        recipient_slots.push(wrap_recipient_slot(&dek, recipient)?);
    }

    let original_filename = args
        .input
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "payload.exe".to_string());

    let mut header = ContainerHeader::new(
        cipher_suite,
        DEFAULT_CHUNK_SIZE,
        legacy_wrapped,
        legacy_salt,
        args.kdf_memory_kib,
        args.kdf_iterations,
        args.kdf_parallelism,
    );
    header.recipients = recipient_slots;
    // Store full original filename inside authenticated header metadata (covered by Header-MAC)
    header.set_custom_metadata("sfx_filename", &original_filename);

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

    // 4. Locate SFX Stub Binary (Native GUI stub if --gui, otherwise CLI stub)
    let stub_bytes = resolve_stub_bytes(args.stub.as_deref(), args.gui)?;
    let stub_len = stub_bytes.len() as u64;

    // 5. Setup output destination (reject in-place overwrite & write atomically via sibling temp)
    let output_path = args.resolved_output().cloned().unwrap_or_else(|| {
        let stem = args.input.file_stem().unwrap_or_default().to_string_lossy();
        #[cfg(windows)]
        let ext = "exe";
        #[cfg(not(windows))]
        let ext = "bin";
        PathBuf::from(format!("{stem}_protected.{ext}"))
    });
    ensure_distinct_output(&args.input, &output_path)?;

    let mut temp_out = create_sibling_temp_file(&output_path)?;
    let payload_len = {
        let mut out_writer = BufWriter::new(temp_out.as_file_mut());

        // 6. Write Canonical Untampered Stub
        out_writer
            .write_all(&stub_bytes)
            .context("Failed to write SFX launcher stub")?;

        // 7. Stream Encrypt payload directly into temporary file (Constant Memory O(1))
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
        enc_res.context("Payload encryption failed")?;

        out_writer.flush()?;

        let current_len = out_writer
            .get_ref()
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0);
        let payload_len = current_len.saturating_sub(stub_len);

        // 8. Build and write 64-Byte SFX Trailer
        let mut trailer = [0u8; 64];
        trailer[0..8].copy_from_slice(&stub_len.to_le_bytes());
        trailer[8..16].copy_from_slice(&payload_len.to_le_bytes());

        let masked_name =
            ferroseal_core::format::mask_sfx_filename(&original_filename, &header.kdf_salt);
        trailer[16..56].copy_from_slice(&masked_name);
        trailer[56..64].copy_from_slice(SFX_MAGIC);

        out_writer.write_all(&trailer)?;
        out_writer.flush()?;
        payload_len
    };

    temp_out
        .persist(&output_path)
        .map_err(|e| e.error)
        .with_context(|| format!("Failed to finalize SFX executable: {:?}", output_path))?;

    pb.finish_and_clear();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&output_path, std::fs::Permissions::from_mode(0o755));
    }

    let total_sfx_size = stub_len + payload_len + 64;
    let launcher_kind = if args.gui { "NativeGUI" } else { "Terminal" };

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
            "recipient_count": header.recipients.len(),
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
            "  Target payload '{}' is protected with {:?} ({} unlock slot(s)).",
            original_filename.cyan(),
            cipher_suite,
            header.recipients.len()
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
    // 1. Prefer release/installed stub next to current binary AND its canonicalized target
    //    (resolves Windows WinGet\Links symlinks to the real package extraction directory).
    if let Ok(current_exe) = std::env::current_exe() {
        let mut exe_dirs = Vec::new();
        if let Some(dir) = current_exe.parent() {
            exe_dirs.push(dir.to_path_buf());
        }
        if let Ok(canon) = current_exe.canonicalize() {
            if let Some(dir) = canon.parent() {
                let p = dir.to_path_buf();
                if !exe_dirs.contains(&p) {
                    exe_dirs.push(p);
                }
            }
        }
        for dir in exe_dirs {
            let is_debug_dir = dir
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("debug"));
            if !is_debug_dir {
                candidates.push(dir.join(&bin_name));
                candidates.push(dir.join("sfx-stubs").join(&bin_name));
                candidates.push(dir.join("../libexec/sfx-stubs").join(&bin_name));
            }
        }
    }

    // 2. Workspace-relative lookup strictly gated to debug builds (prevents CWD binary planting CWE-426/427 in release)
    #[cfg(debug_assertions)]
    {
        candidates.push(PathBuf::from(format!("target/release/{bin_name}")));
        candidates.push(PathBuf::from(format!("../target/release/{bin_name}")));
        if let Ok(current_exe) = std::env::current_exe() {
            if let Some(dir) = current_exe.parent() {
                candidates.push(dir.join(&bin_name));
            }
        }
        candidates.push(PathBuf::from(format!("target/debug/{bin_name}")));
        candidates.push(PathBuf::from(format!("../target/debug/{bin_name}")));
    }

    for candidate in candidates {
        if candidate.exists() && candidate.is_file() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                return Ok(bytes);
            }
        }
    }

    bail!(
        "Could not locate '{bin_name}' launcher stub binary. Build it with `cargo build --release -p {bin_base}` or pass --stub <path>."
    )
}

fn resolve_passphrase(
    passphrase_arg: Option<&str>,
    env_var_arg: Option<&str>,
) -> Result<Zeroizing<String>> {
    if let Some(pass) = passphrase_arg {
        if pass.is_empty() {
            bail!("Passkey cannot be empty");
        }
        return Ok(Zeroizing::new(pass.to_string()));
    }

    if let Some(var_name) = env_var_arg {
        let val = std::env::var(var_name)
            .with_context(|| format!("Environment variable '{var_name}' not found"))?;
        if val.is_empty() {
            bail!("Environment variable '{var_name}' is empty");
        }
        return Ok(Zeroizing::new(val));
    }

    if std::io::stdin().is_terminal() {
        let prompt_pass = Zeroizing::new(
            rpassword::prompt_password("Enter encryption passkey for SFX: ")
                .context("Failed to read passkey from terminal")?,
        );
        if prompt_pass.is_empty() {
            bail!("Passkey cannot be empty");
        }
        let confirm_pass = Zeroizing::new(
            rpassword::prompt_password("Confirm encryption passkey: ")
                .context("Failed to read passkey confirmation")?,
        );
        if *prompt_pass != *confirm_pass {
            bail!("Passkey confirmation does not match");
        }
        return Ok(prompt_pass);
    }

    bail!("Passkey required. Specify --passphrase, --passphrase-env, or --recipient.")
}

trait IsTerminalCheck {
    fn is_terminal(&self) -> bool;
}

impl IsTerminalCheck for std::io::Stdin {
    fn is_terminal(&self) -> bool {
        std::io::IsTerminal::is_terminal(self)
    }
}
