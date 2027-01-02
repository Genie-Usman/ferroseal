//! Native Tauri command handlers and standalone core execution logic for ferroseal-desktop.

use crate::state::AppState;
use crate::types::{
    ContainerInspection, DecryptRequest, DecryptSummary, EncryptRequest, EncryptSummary,
    HardwareInfoResponse, KeyPairResponse, ProgressEventPayload, QuorumReconstructRequest,
    QuorumReconstructResponse, QuorumSlotSummary, QuorumSplitRequest, QuorumSplitResponse,
    RecipientSlotSummary, RotateRequest, RotateSummary, VerifyRequest, VerifySummary,
};
use ferroseal_core::compress::CompressionAlgorithm;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{find_sfx_trailer, ContainerHeader, SlotType};
use ferroseal_core::hw::HardwareFeatures;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{
    ParallelConfig, ParallelStreamEncryptor, ParallelStreamVerifier, SyncDecryptor, SyncEncryptor,
};
use ferroseal_crypto_agility::{
    format_hybrid_public_key, format_hybrid_secret_key, parse_hybrid_public_key,
    parse_hybrid_secret_key, unwrap_from_header_with_hybrid, wrap_dek_for_hybrid_slot, HybridKem,
};
use ferroseal_local_kms::quorum::{reconstruct_secret, split_secret, RecoveryShare};
use ferroseal_local_kms::{
    format_public_key, format_secret_key, parse_public_key, parse_secret_key, ContainerRotator,
    MultiRecipientEnvelope, PassphraseProvider,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tauri::{AppHandle, Emitter, Manager, State};

pub type ProgressCallback = Arc<dyn Fn(ProgressEventPayload) + Send + Sync>;

/// Encrypt a file in the background with real-time progress events.
#[tauri::command]
pub async fn encrypt_file(
    app: AppHandle,
    state: State<'_, AppState>,
    job_id: String,
    request: EncryptRequest,
) -> Result<EncryptSummary, String> {
    let cancel_flag = state.register_job(&job_id);
    let app_handle = app.clone();
    let j_id = job_id.clone();

    let progress_cb: ProgressCallback = Arc::new(move |payload: ProgressEventPayload| {
        let _ = app_handle.emit("progress-event", payload);
    });

    let cb_clone = Arc::clone(&progress_cb);
    let resource_dir = app.path().resource_dir().ok();
    let result = tokio::task::spawn_blocking(move || {
        execute_encryption_core_with_resources(
            &j_id,
            &cancel_flag,
            request,
            Some(cb_clone),
            resource_dir.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("Task execution failed: {e}"))?;

    state.unregister_job(&job_id);

    match result {
        Ok(summary) => {
            progress_cb(ProgressEventPayload {
                job_id,
                bytes_processed: summary.bytes_encrypted,
                total_bytes: summary.bytes_encrypted,
                speed_mbps: 0.0,
                percent: 100.0,
                eta_seconds: 0,
                status: "completed".into(),
                error: None,
            });
            Ok(summary)
        }
        Err(err) => {
            let is_cancelled = err.contains("cancelled");
            progress_cb(ProgressEventPayload {
                job_id,
                bytes_processed: 0,
                total_bytes: 0,
                speed_mbps: 0.0,
                percent: 0.0,
                eta_seconds: 0,
                status: if is_cancelled {
                    "cancelled".into()
                } else {
                    "failed".into()
                },
                error: Some(err.clone()),
            });
            Err(err)
        }
    }
}

/// Standalone core file encryption routine.
pub fn execute_encryption_core(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    req: EncryptRequest,
    progress_cb: Option<ProgressCallback>,
) -> Result<EncryptSummary, String> {
    execute_encryption_core_with_resources(job_id, cancel_flag, req, progress_cb, None)
}

/// Core file encryption routine accepting an optional Tauri `resource_dir` for SFX stub resolution.
pub fn execute_encryption_core_with_resources(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    req: EncryptRequest,
    progress_cb: Option<ProgressCallback>,
    resource_dir: Option<&Path>,
) -> Result<EncryptSummary, String> {
    let in_path = PathBuf::from(&req.input_path);
    if !in_path.exists() || !in_path.is_file() {
        return Err(format!("Input file not found: {}", req.input_path));
    }

    let in_len = in_path
        .metadata()
        .map(|m| m.len())
        .map_err(|e| format!("Failed to read input file metadata: {e}"))?;

    let out_path = req
        .output_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if req.is_sfx {
                let stem = in_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("payload");
                let ext = if cfg!(windows) { "exe" } else { "bin" };
                in_path.with_file_name(format!("{stem}_protected.{ext}"))
            } else {
                PathBuf::from(format!("{}.epkg", req.input_path))
            }
        });

    // 1. Resolve cipher suite
    let cipher_suite = match req.cipher.to_lowercase().as_str() {
        "aes256gcm" | "aes-256-gcm" => CipherSuite::Aes256Gcm,
        "chacha20poly1305" | "chacha" => CipherSuite::ChaCha20Poly1305,
        _ => HardwareFeatures::detect().recommended_cipher(),
    };

    // 2. Generate random DEK
    let dek = SecretKey::generate();
    let mut recipient_slots = Vec::new();

    // Wrap for Passphrase if supplied
    let (legacy_wrapped, legacy_salt) = if let Some(ref pass) = req.passphrase {
        if !pass.is_empty() {
            let slot = MultiRecipientEnvelope::wrap_for_passphrase(
                &dek,
                pass,
                req.kdf_memory_kib,
                req.kdf_iterations,
                req.kdf_parallelism,
            )
            .map_err(|e| format!("Passphrase key wrapping failed: {e}"))?;
            let salt = slot.kdf_salt;
            let wrapped = slot.wrapped_dek.clone();
            recipient_slots.push(slot);
            (wrapped, salt)
        } else {
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            (Vec::new(), salt)
        }
    } else {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        (Vec::new(), salt)
    };

    // Wrap for Keyfile if supplied
    if let Some(ref key_path_str) = req.key_file_path {
        let key_bytes = std::fs::read(key_path_str)
            .map_err(|e| format!("Failed to read keyfile at '{key_path_str}': {e}"))?;
        let key_hex = hex::encode(key_bytes);
        let slot = MultiRecipientEnvelope::wrap_for_passphrase(
            &dek,
            &key_hex,
            req.kdf_memory_kib,
            req.kdf_iterations,
            req.kdf_parallelism,
        )
        .map_err(|e| format!("Keyfile wrapping failed: {e}"))?;
        recipient_slots.push(slot);
    }

    // Wrap for Asymmetric Public Key Recipients (X25519 or Hybrid X25519 + ML-KEM-768)
    for recipient_str in &req.recipients {
        let trimmed = recipient_str.trim();
        let slot = if trimmed.starts_with("epkg-pq-pub:") {
            let pq_pk = parse_hybrid_public_key(trimmed)
                .map_err(|e| format!("Invalid Hybrid Post-Quantum public key: {e}"))?;
            wrap_dek_for_hybrid_slot(&dek, &pq_pk)
                .map_err(|e| format!("Hybrid Post-Quantum key wrapping failed: {e}"))?
        } else {
            let pk = parse_public_key(trimmed)
                .map_err(|e| format!("Invalid recipient public key '{trimmed}': {e}"))?;
            MultiRecipientEnvelope::wrap_for_x25519(&dek, &pk)
                .map_err(|e| format!("Public key wrapping failed for '{trimmed}': {e}"))?
        };
        recipient_slots.push(slot);
    }

    if recipient_slots.is_empty() {
        return Err(
            "At least one credential (passphrase, keyfile, or recipient public key) is required"
                .into(),
        );
    }

    // 3. Construct header
    let mut header = ContainerHeader::new(
        cipher_suite,
        req.chunk_size,
        legacy_wrapped,
        legacy_salt,
        req.kdf_memory_kib,
        req.kdf_iterations,
        req.kdf_parallelism,
    );
    header.set_recipients(recipient_slots.clone());

    let compression = match req.compress.to_lowercase().as_str() {
        "none" => CompressionAlgorithm::None,
        _ => CompressionAlgorithm::Zstd,
    };
    header.set_compression(compression, req.compress_level);

    // 4. Resolve Native SFX Stub if explicitly requested via `req.is_sfx`
    let stub_bytes_opt = if req.is_sfx {
        if let Some(orig_name) = in_path.file_name().and_then(|n| n.to_str()) {
            header.set_custom_metadata("sfx_filename", orig_name);
        }
        Some(resolve_sfx_stub_bytes(req.sfx_gui, resource_dir)?)
    } else {
        None
    };

    // 5. Refuse destructive in-place overwrite and stream into a sibling temp file
    ensure_distinct_output_path(&in_path, &out_path)?;
    let in_file = File::open(&in_path)
        .map_err(|e| format!("Failed to open input file '{}': {e}", in_path.display()))?;
    let mut temp_out = create_sibling_temp_file(&out_path)?;

    let bytes_encrypted = {
        let mut reader = ProgressCancelReader::new(
            BufReader::with_capacity(req.chunk_size as usize, in_file),
            job_id.to_string(),
            in_len,
            Arc::clone(cancel_flag),
            progress_cb,
            if stub_bytes_opt.is_some() {
                "packing_sfx"
            } else {
                "encrypting"
            },
        );

        let mut writer = BufWriter::with_capacity(req.chunk_size as usize + 16, temp_out.as_file_mut());

        // If packing SFX, write the canonical stub executable first
        if let Some(ref stub_bytes) = stub_bytes_opt {
            use std::io::Write;
            writer
                .write_all(stub_bytes)
                .map_err(|e| format!("Failed to write SFX launcher stub: {e}"))?;
        }

        let parallel_cfg = req.threads.map(|t| ParallelConfig {
            num_workers: t,
            channel_capacity: t * 2,
        });

        let enc_result = if req.threads == Some(1) {
            SyncEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header)
        } else {
            ParallelStreamEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header, parallel_cfg)
        };

        let bytes_encrypted = enc_result.map_err(|e| format!("Encryption streaming failed: {e}"))?;

        // If packing SFX, append the 64-byte SFX trailer
        if let Some(ref stub_bytes) = stub_bytes_opt {
            use std::io::Write;
            writer
                .flush()
                .map_err(|e| format!("Failed to flush stream: {e}"))?;

            let current_len = writer
                .get_ref()
                .metadata()
                .map(|m| m.len())
                .unwrap_or(stub_bytes.len() as u64 + bytes_encrypted);
            let stub_len = stub_bytes.len() as u64;
            let payload_len = current_len.saturating_sub(stub_len);

            const SFX_MAGIC: &[u8; 8] = b"EPKGSFX\0";
            let original_filename = in_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "payload.exe".to_string());

            let mut trailer = [0u8; 64];
            trailer[0..8].copy_from_slice(&stub_len.to_le_bytes());
            trailer[8..16].copy_from_slice(&payload_len.to_le_bytes());
            let masked_name =
                ferroseal_core::format::mask_sfx_filename(&original_filename, &header.kdf_salt);
            trailer[16..56].copy_from_slice(&masked_name);
            trailer[56..64].copy_from_slice(SFX_MAGIC);

            writer
                .write_all(&trailer)
                .map_err(|e| format!("Failed to write SFX trailer: {e}"))?;
        }

        use std::io::Write;
        writer
            .flush()
            .map_err(|e| format!("Failed to flush encrypted output: {e}"))?;

        bytes_encrypted
    };

    temp_out.persist(&out_path).map_err(|e| {
        format!(
            "Failed to finalize output file '{}': {}",
            out_path.display(),
            e.error
        )
    })?;

    #[cfg(unix)]
    if stub_bytes_opt.is_some() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o755));
    }

    let total_size = std::fs::metadata(&out_path)
        .map(|m| m.len())
        .unwrap_or(bytes_encrypted);

    Ok(EncryptSummary {
        input_path: in_path.display().to_string(),
        output_path: out_path.display().to_string(),
        bytes_encrypted: total_size,
        cipher_suite: format!("{cipher_suite:?}"),
        compression: format!("{compression:?}"),
        file_id: hex::encode(header.file_id),
        recipient_count: recipient_slots.len(),
    })
}

/// Locate `ferroseal-sfx` (terminal) or `ferroseal-sfx-gui` (native GUI) stub binary.
///
/// Always prefers Tauri's resolved `resource_dir`, bundled/installed release stubs
/// (`sfx-stubs/` or `target/release/`), and only falls back to `target/debug/` in dev builds.
fn resolve_sfx_stub_bytes(gui_mode: bool, resource_dir: Option<&Path>) -> Result<Vec<u8>, String> {
    let bin_base = if gui_mode {
        "ferroseal-sfx-gui"
    } else {
        "ferroseal-sfx"
    };
    let stub_name = if cfg!(windows) {
        format!("{bin_base}.exe")
    } else {
        bin_base.to_string()
    };

    let mut candidates = Vec::new();
    // 1. Official Tauri v2 resolved resource directory (Windows, macOS .app, Linux .deb/AppImage)
    if let Some(res_dir) = resource_dir {
        candidates.push(res_dir.join("sfx-stubs").join(&stub_name));
        candidates.push(res_dir.join(&stub_name));
    }
    if let Some(appdir) = std::env::var_os("APPDIR") {
        candidates.push(
            PathBuf::from(appdir)
                .join("usr/lib/FerroSeal/sfx-stubs")
                .join(&stub_name),
        );
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let is_dev_dir = dir
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("debug") || n.eq_ignore_ascii_case("deps"));
            // 2. Relative Tauri resource directories (for standalone/portable invocations)
            candidates.push(dir.join("sfx-stubs").join(&stub_name));
            candidates.push(dir.join("resources").join("sfx-stubs").join(&stub_name));
            candidates.push(dir.join("../Resources/sfx-stubs").join(&stub_name));
            candidates.push(dir.join("../lib/FerroSeal/sfx-stubs").join(&stub_name));
            if !is_dev_dir {
                candidates.push(dir.join(&stub_name));
                candidates.push(dir.join(format!("../{stub_name}")));
            }
        }
    }

    // 3. Workspace-relative stub lookup strictly gated to debug builds (blocks CWD binary planting CWE-426/427 in release)
    #[cfg(debug_assertions)]
    {
        for prefix in ["", "../", "../../", "../../../"] {
            candidates.push(PathBuf::from(format!("{prefix}target/release/{stub_name}")));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join(&stub_name));
                candidates.push(dir.join(format!("../{stub_name}")));
            }
        }
        for prefix in ["", "../", "../../", "../../../"] {
            candidates.push(PathBuf::from(format!("{prefix}target/debug/{stub_name}")));
        }
    }

    for candidate in candidates {
        if candidate.exists() && candidate.is_file() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                return Ok(bytes);
            }
        }
    }

    Err(format!(
        "Could not locate '{stub_name}' launcher stub binary. Build it with `cargo build --release -p {bin_base}`."
    ))
}

/// Decrypt a file in the background with real-time progress events.
#[tauri::command]
pub async fn decrypt_file(
    app: AppHandle,
    state: State<'_, AppState>,
    job_id: String,
    request: DecryptRequest,
) -> Result<DecryptSummary, String> {
    let cancel_flag = state.register_job(&job_id);
    let app_handle = app.clone();
    let j_id = job_id.clone();

    let progress_cb: ProgressCallback = Arc::new(move |payload: ProgressEventPayload| {
        let _ = app_handle.emit("progress-event", payload);
    });

    let cb_clone = Arc::clone(&progress_cb);
    let result = tokio::task::spawn_blocking(move || {
        execute_decryption_core(&j_id, &cancel_flag, request, Some(cb_clone))
    })
    .await
    .map_err(|e| format!("Task execution failed: {e}"))?;

    state.unregister_job(&job_id);

    match result {
        Ok(summary) => {
            progress_cb(ProgressEventPayload {
                job_id,
                bytes_processed: summary.bytes_decrypted,
                total_bytes: summary.bytes_decrypted,
                speed_mbps: 0.0,
                percent: 100.0,
                eta_seconds: 0,
                status: "completed".into(),
                error: None,
            });
            Ok(summary)
        }
        Err(err) => {
            let is_cancelled = err.contains("cancelled");
            progress_cb(ProgressEventPayload {
                job_id,
                bytes_processed: 0,
                total_bytes: 0,
                speed_mbps: 0.0,
                percent: 0.0,
                eta_seconds: 0,
                status: if is_cancelled {
                    "cancelled".into()
                } else {
                    "failed".into()
                },
                error: Some(err.clone()),
            });
            Err(err)
        }
    }
}

/// Standalone core file decryption routine.
pub fn execute_decryption_core(
    job_id: &str,
    cancel_flag: &Arc<AtomicBool>,
    req: DecryptRequest,
    progress_cb: Option<ProgressCallback>,
) -> Result<DecryptSummary, String> {
    let in_path = PathBuf::from(&req.input_path);
    if !in_path.exists() || !in_path.is_file() {
        return Err(format!("Input file not found: {}", req.input_path));
    }

    let in_len = in_path
        .metadata()
        .map(|m| m.len())
        .map_err(|e| format!("Failed to read container metadata: {e}"))?;

    let mut in_file = File::open(&in_path)
        .map_err(|e| format!("Failed to open container file '{}': {e}", in_path.display()))?;

    let sfx_info = find_sfx_trailer(&mut in_file, in_len);
    let payload_offset = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[0..8].try_into().unwrap()))
        .unwrap_or(0);
    let payload_len = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[8..16].try_into().unwrap()))
        .unwrap_or(in_len);

    in_file
        .seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("Failed to seek to payload offset: {e}"))?;
    let mut header_reader = BufReader::new(in_file);

    let header = ContainerHeader::read_from(&mut header_reader, None)
        .map_err(|e| format!("Failed to parse container header: {e}"))?;

    let out_path = req.output_path.map(PathBuf::from).unwrap_or_else(|| {
        if let Some((_, ref trailer)) = sfx_info {
            let resolved_name = header
                .get_custom_metadata("sfx_filename")
                .map(ferroseal_core::format::sanitize_sfx_filename)
                .unwrap_or_else(|| {
                    let masked_name: [u8; 40] = trailer[16..56].try_into().unwrap_or([0u8; 40]);
                    ferroseal_core::format::unmask_sfx_filename(&masked_name, &header.kdf_salt)
                });
            if let Some(parent) = in_path.parent() {
                parent.join(format!("decrypted_{resolved_name}"))
            } else {
                PathBuf::from(format!("decrypted_{resolved_name}"))
            }
        } else {
            let mut p = in_path.clone();
            if p.extension().is_some_and(|ext| ext == "epkg") {
                p.set_extension("decrypted");
            } else {
                p.set_extension("dec");
            }
            p
        }
    });

    // 1. Resolve secret key (X25519 or Hybrid ML-KEM-768) / passphrase / keyfile
    let mut secret_key_bytes = None;
    let mut hybrid_secret_key = None;
    if let Some(ref sec_str) = req.secret_key {
        let trimmed = sec_str.trim();
        if trimmed.contains("epkg-pq-sec:") {
            let pq_sk = parse_hybrid_secret_key(trimmed)
                .map_err(|e| format!("Invalid Hybrid Post-Quantum secret key format: {e}"))?;
            hybrid_secret_key = Some(pq_sk);
        } else {
            let sk =
                parse_secret_key(trimmed).map_err(|e| format!("Invalid secret key format: {e}"))?;
            secret_key_bytes = Some(sk);
        }
    }

    let mut keyfile_passphrase = None;
    if let Some(ref kf_path) = req.key_file_path {
        let kf_bytes = std::fs::read(kf_path)
            .map_err(|e| format!("Failed to read keyfile '{kf_path}': {e}"))?;
        keyfile_passphrase = Some(hex::encode(kf_bytes));
    }

    let pass_to_try = req.passphrase.as_deref().or(keyfile_passphrase.as_deref());

    let mut parsed_shares = Vec::new();
    for raw in &req.shares {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let share = RecoveryShare::parse_armored(trimmed)
                .map_err(|e| format!("Invalid recovery share: {e}"))?;
            parsed_shares.push(share);
        }
    }
    let shares_opt = if parsed_shares.is_empty() {
        None
    } else {
        Some(parsed_shares.as_slice())
    };

    // 2. Unlock DEK (Hybrid PQC -> X25519 / Quorum / Passphrase)
    let dek = if let Some(ref pq_sk) = hybrid_secret_key {
        unwrap_from_header_with_hybrid(&header, pq_sk).or_else(|_| {
            MultiRecipientEnvelope::unwrap_from_header(
                &header,
                pass_to_try,
                secret_key_bytes.as_ref(),
                shares_opt,
            )
        })
    } else {
        MultiRecipientEnvelope::unwrap_from_header(
            &header,
            pass_to_try,
            secret_key_bytes.as_ref(),
            shares_opt,
        )
    }
    .map_err(|e| format!("Authentication/Decryption failure (incorrect passphrase/key or corrupt container): {e}"))?;

    // 3. Refuse destructive in-place overwrite, rewind already-open handle, and decrypt into sibling temp file
    ensure_distinct_output_path(&in_path, &out_path)?;
    let mut in_file_full = header_reader.into_inner();
    in_file_full
        .seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("Failed to seek payload in reader: {e}"))?;

    let mut temp_out = create_sibling_temp_file(&out_path)?;

    {
        let mut reader = ProgressCancelReader::new(
            BufReader::new(in_file_full.take(payload_len)),
            job_id.to_string(),
            payload_len,
            Arc::clone(cancel_flag),
            progress_cb,
            "decrypting",
        );

        let mut writer = BufWriter::new(temp_out.as_file_mut());

        SyncDecryptor::decrypt(&mut reader, &mut writer, &dek)
            .map_err(|e| format!("Decryption authentication failed: {e}"))?;

        use std::io::Write;
        writer
            .flush()
            .map_err(|e| format!("Failed to flush decrypted output: {e}"))?;
    }

    temp_out.persist(&out_path).map_err(|e| {
        format!(
            "Failed to finalize decrypted output file '{}': {}",
            out_path.display(),
            e.error
        )
    })?;

    let out_len = out_path.metadata().map(|m| m.len()).unwrap_or(0);

    Ok(DecryptSummary {
        input_path: in_path.display().to_string(),
        output_path: out_path.display().to_string(),
        bytes_decrypted: out_len,
        cipher_suite: format!("{:?}", header.cipher_suite),
        compression: format!("{:?}", header.compression),
    })
}

/// Inspect an `.epkg` container non-decryptingly.
#[tauri::command]
pub fn inspect_container(path: String) -> Result<ContainerInspection, String> {
    let p = Path::new(&path);
    if !p.exists() || !p.is_file() {
        return Err(format!("Container file '{path}' not found"));
    }

    let file_size = p.metadata().map(|m| m.len()).unwrap_or(0);
    let mut file = File::open(p).map_err(|e| format!("Failed to open file: {e}"))?;

    let sfx_info = find_sfx_trailer(&mut file, file_size);
    let payload_offset = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[0..8].try_into().unwrap()))
        .unwrap_or(0);

    file.seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("Failed to seek to container payload: {e}"))?;
    let mut reader = BufReader::new(file);

    let header = ContainerHeader::read_from(&mut reader, None)
        .map_err(|e| format!("Failed to parse container header: {e}"))?;

    let recipient_slots = header
        .recipients
        .iter()
        .map(|s| {
            let slot_type_str = match s.slot_type {
                SlotType::Passphrase => "Passphrase (Argon2id)",
                SlotType::X25519 => "X25519 (ECDH)",
                SlotType::HybridPqc => "Post-Quantum Hybrid (ML-KEM-768 + X25519)",
                SlotType::QuorumRecovery => "Shamir's Quorum Recovery (M-of-N)",
            };
            RecipientSlotSummary {
                slot_id: hex::encode(s.recipient_id.as_slice()),
                slot_type: slot_type_str.into(),
                recipient_id: hex::encode(s.recipient_id.as_slice()),
            }
        })
        .collect();

    let quorum_slot = header.quorum_slots.first().map(|q| QuorumSlotSummary {
        slot_id: hex::encode(q.slot_id.as_slice()),
        threshold_m: q.threshold_m,
        total_shares_n: q.total_shares_n,
    });

    let created_at = None;

    Ok(ContainerInspection {
        file_path: path,
        file_size,
        file_id: hex::encode(header.file_id),
        version: header.version,
        cipher_suite: format!("{:?}", header.cipher_suite),
        compression_algorithm: format!("{:?}", header.compression),
        compression_level: header.compression_level,
        chunk_size: header.chunk_size,
        kdf_memory_kib: header.kdf_memory_kib,
        kdf_iterations: header.kdf_iterations,
        kdf_parallelism: header.kdf_parallelism,
        recipient_slots,
        quorum_slot,
        created_at,
        key_identifier: header.key_identifier,
        custom_metadata: header.custom_metadata,
    })
}

/// Generate a fresh X25519 keypair for multi-recipient slot encryption.
#[tauri::command]
pub fn generate_keypair() -> Result<KeyPairResponse, String> {
    let (sk, pk) = MultiRecipientEnvelope::generate_x25519_keypair();
    Ok(KeyPairResponse {
        public_key: format_public_key(&pk),
        secret_key: format_secret_key(&sk),
    })
}

/// Generate a fresh Hybrid Post-Quantum keypair (`X25519 + ML-KEM-768` / NIST FIPS 203).
#[tauri::command]
pub fn generate_pq_keypair() -> Result<KeyPairResponse, String> {
    let (pk, sk) = HybridKem::generate_keypair();
    let sk_formatted = format_hybrid_secret_key(&sk);
    Ok(KeyPairResponse {
        public_key: format_hybrid_public_key(&pk),
        secret_key: sk_formatted.as_str().to_string(),
    })
}

/// Verify cryptographic integrity of an `.epkg` container without writing plaintext to disk.
#[tauri::command]
pub async fn verify_container(request: VerifyRequest) -> Result<VerifySummary, String> {
    tokio::task::spawn_blocking(move || execute_verification_core(request))
        .await
        .map_err(|e| format!("Verification task failed: {e}"))?
}

/// Standalone zero-disk-write container verification routine.
pub fn execute_verification_core(req: VerifyRequest) -> Result<VerifySummary, String> {
    let in_path = PathBuf::from(&req.input_path);
    if !in_path.exists() || !in_path.is_file() {
        return Err(format!("Container file not found: {}", req.input_path));
    }

    let in_len = in_path
        .metadata()
        .map(|m| m.len())
        .map_err(|e| format!("Failed to read container metadata: {e}"))?;

    let mut in_file =
        File::open(&in_path).map_err(|e| format!("Failed to open container file: {e}"))?;
    let sfx_info = find_sfx_trailer(&mut in_file, in_len);
    let payload_offset = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[0..8].try_into().unwrap()))
        .unwrap_or(0);
    let payload_len = sfx_info
        .as_ref()
        .map(|(_, t)| u64::from_le_bytes(t[8..16].try_into().unwrap()))
        .unwrap_or(in_len);

    in_file
        .seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("Failed to seek container payload: {e}"))?;
    let mut header_reader = BufReader::new(in_file);
    let header = ContainerHeader::read_from(&mut header_reader, None)
        .map_err(|e| format!("Failed to parse container header: {e}"))?;

    let mut secret_key_bytes = None;
    let mut hybrid_secret_key = None;
    if let Some(ref sec_str) = req.secret_key {
        let trimmed = sec_str.trim();
        if !trimmed.is_empty() {
            if trimmed.contains("epkg-pq-sec:") {
                hybrid_secret_key = Some(
                    parse_hybrid_secret_key(trimmed)
                        .map_err(|e| format!("Invalid Hybrid PQ secret key: {e}"))?,
                );
            } else {
                secret_key_bytes = Some(
                    parse_secret_key(trimmed)
                        .map_err(|e| format!("Invalid X25519 secret key: {e}"))?,
                );
            }
        }
    }

    let mut parsed_shares = Vec::new();
    for raw in &req.shares {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            parsed_shares.push(
                RecoveryShare::parse_armored(trimmed)
                    .map_err(|e| format!("Invalid recovery share: {e}"))?,
            );
        }
    }
    let shares_opt = if parsed_shares.is_empty() {
        None
    } else {
        Some(parsed_shares.as_slice())
    };
    let pass_opt = req.passphrase.as_deref().filter(|s| !s.is_empty());

    let dek = if let Some(ref pq_sk) = hybrid_secret_key {
        unwrap_from_header_with_hybrid(&header, pq_sk).or_else(|_| {
            MultiRecipientEnvelope::unwrap_from_header(
                &header,
                pass_opt,
                secret_key_bytes.as_ref(),
                shares_opt,
            )
        })
    } else {
        MultiRecipientEnvelope::unwrap_from_header(
            &header,
            pass_opt,
            secret_key_bytes.as_ref(),
            shares_opt,
        )
    }
    .map_err(|e| format!("Credential verification failed: {e}"))?;

    let mut verify_file =
        File::open(&in_path).map_err(|e| format!("Failed to reopen container: {e}"))?;
    verify_file
        .seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("Failed to seek payload: {e}"))?;
    let mut reader = BufReader::new(verify_file.take(payload_len));

    let report = ParallelStreamVerifier::verify(&mut reader, &dek, None)
        .map_err(|e| format!("Integrity verification failed: {e}"))?;

    Ok(VerifySummary {
        file_path: req.input_path,
        valid: report.valid,
        container_version: report.container_version,
        total_chunks: report.total_chunks,
        ciphertext_bytes: report.ciphertext_bytes,
        cipher_suite: format!("{:?}", report.cipher),
        compression: format!("{:?}", report.compression),
        file_id: report.file_id,
    })
}

/// Rotate the passphrase of an `.epkg` container without re-encrypting payload chunks.
#[tauri::command]
pub async fn rotate_container(request: RotateRequest) -> Result<RotateSummary, String> {
    tokio::task::spawn_blocking(move || execute_rotation_core(request))
        .await
        .map_err(|e| format!("Rotation task failed: {e}"))?
}

/// Standalone header-only key rotation routine.
pub fn execute_rotation_core(req: RotateRequest) -> Result<RotateSummary, String> {
    let input_path = PathBuf::from(&req.input_path);
    if !input_path.exists() || !input_path.is_file() {
        return Err(format!("Container file not found: {}", req.input_path));
    }
    if req.old_passphrase.is_empty() || req.new_passphrase.is_empty() {
        return Err("Both current and new passphrases are required".into());
    }

    let unverified_header = {
        let in_file =
            File::open(&input_path).map_err(|e| format!("Failed to open container: {e}"))?;
        let mut reader = BufReader::new(in_file);
        ContainerHeader::read_from(&mut reader, None)
            .map_err(|e| format!("Failed to parse container header: {e}"))?
    };

    let old_provider = PassphraseProvider::new(
        &req.old_passphrase,
        unverified_header.kdf_salt,
        unverified_header.kdf_memory_kib,
        unverified_header.kdf_iterations,
        unverified_header.kdf_parallelism,
    )
    .map_err(|e| format!("Failed to derive current KEK: {e}"))?;

    let new_provider = PassphraseProvider::new_with_fresh_salt(
        &req.new_passphrase,
        unverified_header.kdf_memory_kib,
        unverified_header.kdf_iterations,
        unverified_header.kdf_parallelism,
    )
    .map_err(|e| format!("Failed to derive new KEK: {e}"))?;

    let final_dest = req
        .output_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| input_path.clone());

    // Always route through a sibling NamedTempFile so input_path == final_dest
    // never truncates the source container and failed rotations leave no partial output.
    let dest_parent = final_dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp_file = tempfile::NamedTempFile::new_in(dest_parent)
        .map_err(|e| format!("Failed to create temp file: {e}"))?;

    let (new_header, bytes_copied) = {
        let in_file =
            File::open(&input_path).map_err(|e| format!("Failed to open container: {e}"))?;
        let mut reader = BufReader::new(in_file);
        let mut writer = BufWriter::new(temp_file.as_file_mut());
        let res = ContainerRotator::rotate(&mut reader, &mut writer, &old_provider, &new_provider)
            .map_err(|e| format!("Key rotation failed: {e}"))?;
        writer
            .flush()
            .map_err(|e| format!("Failed to flush rotated container: {e}"))?;
        res
    };
    temp_file
        .persist(&final_dest)
        .map_err(|e| format!("Failed to replace container atomically: {}", e.error))?;

    Ok(RotateSummary {
        input_path: req.input_path,
        output_path: final_dest.display().to_string(),
        chunk_bytes_copied: bytes_copied,
        new_key_identifier: new_header.key_identifier,
    })
}

/// Split a 32-byte secret (or freshly generated random secret) into M-of-N Shamir recovery shares.
#[tauri::command]
pub fn quorum_split(request: QuorumSplitRequest) -> Result<QuorumSplitResponse, String> {
    if request.threshold_m < 2 {
        return Err("Threshold M must be at least 2".into());
    }
    if request.total_shares_n < request.threshold_m {
        return Err(format!(
            "Total shares N ({}) cannot be less than threshold M ({})",
            request.total_shares_n, request.threshold_m
        ));
    }

    let secret = if let Some(ref hex_str) = request.secret_hex {
        let trimmed = hex_str.trim();
        if trimmed.is_empty() {
            *SecretKey::generate().as_bytes()
        } else {
            let bytes = hex::decode(trimmed).map_err(|e| format!("Invalid hex secret: {e}"))?;
            if bytes.len() != 32 {
                return Err(format!(
                    "Secret must be exactly 32 bytes (64 hex chars), got {} bytes",
                    bytes.len()
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
    } else {
        *SecretKey::generate().as_bytes()
    };

    let mut slot_id = [0u8; 16];
    OsRng.fill_bytes(&mut slot_id);

    let shares = split_secret(
        &secret,
        slot_id,
        request.threshold_m,
        request.total_shares_n,
    )
    .map_err(|e| format!("Shamir split failed: {e}"))?;

    let armored: Vec<String> = shares
        .iter()
        .map(RecoveryShare::to_armored_string)
        .collect();

    Ok(QuorumSplitResponse {
        threshold_m: request.threshold_m,
        total_shares_n: request.total_shares_n,
        secret_hex: hex::encode(secret),
        shares: armored,
    })
}

/// Reconstruct a 32-byte secret from M valid armored Shamir recovery shares.
#[tauri::command]
pub fn quorum_reconstruct(
    request: QuorumReconstructRequest,
) -> Result<QuorumReconstructResponse, String> {
    let mut parsed = Vec::new();
    for raw in &request.shares {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            parsed.push(
                RecoveryShare::parse_armored(trimmed)
                    .map_err(|e| format!("Failed to parse share: {e}"))?,
            );
        }
    }

    if parsed.len() < 2 {
        return Err("At least 2 valid recovery shares are required".into());
    }

    let secret = reconstruct_secret(&parsed, None)
        .map_err(|e| format!("Failed to reconstruct secret: {e}"))?;

    Ok(QuorumReconstructResponse {
        secret_hex: hex::encode(secret),
        shares_used: parsed.len(),
    })
}

/// Cancel an active streaming job.
#[tauri::command]
pub fn cancel_job(state: State<'_, AppState>, job_id: String) -> Result<bool, String> {
    Ok(state.cancel_job(&job_id))
}

/// Detect CPU hardware cryptographic acceleration features.
#[tauri::command]
pub fn get_hardware_info() -> Result<HardwareInfoResponse, String> {
    let hw = HardwareFeatures::detect();
    let cores = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);

    Ok(HardwareInfoResponse {
        aes_ni: hw.has_aes_ni,
        avx2: hw.has_avx2,
        neon: hw.has_arm_crypto,
        recommended_cipher: format!("{:?}", hw.recommended_cipher()),
        cpu_cores: cores,
    })
}

/// Progress and cancellation tracking wrapper around a `Read` stream with EWMA speed smoothing.
pub struct ProgressCancelReader<R: Read> {
    inner: R,
    job_id: String,
    total_bytes: u64,
    bytes_read: u64,
    last_bytes_read: u64,
    last_emit: Instant,
    smoothed_speed: f64,
    cancel_flag: Arc<AtomicBool>,
    progress_cb: Option<ProgressCallback>,
    operation: &'static str,
}

impl<R: Read> ProgressCancelReader<R> {
    pub fn new(
        inner: R,
        job_id: String,
        total_bytes: u64,
        cancel_flag: Arc<AtomicBool>,
        progress_cb: Option<ProgressCallback>,
        operation: &'static str,
    ) -> Self {
        let now = Instant::now();
        Self {
            inner,
            job_id,
            total_bytes,
            bytes_read: 0,
            last_bytes_read: 0,
            last_emit: now,
            smoothed_speed: 0.0,
            cancel_flag,
            progress_cb,
            operation,
        }
    }

    fn maybe_emit_progress(&mut self) {
        let delta_secs = self.last_emit.elapsed().as_secs_f64();
        if delta_secs >= 0.15 {
            let delta_bytes = self.bytes_read.saturating_sub(self.last_bytes_read);
            let instant_speed = if delta_secs > 0.01 {
                (delta_bytes as f64 / (1024.0 * 1024.0)) / delta_secs
            } else {
                0.0
            };

            self.smoothed_speed = if self.smoothed_speed == 0.0 {
                instant_speed
            } else {
                0.65 * self.smoothed_speed + 0.35 * instant_speed
            };

            let percent = if self.total_bytes > 0 {
                (self.bytes_read as f64 / self.total_bytes as f64) * 100.0
            } else {
                0.0
            };

            let remaining_bytes = self.total_bytes.saturating_sub(self.bytes_read);
            let eta_seconds = if self.smoothed_speed > 0.01 {
                ((remaining_bytes as f64 / (1024.0 * 1024.0)) / self.smoothed_speed) as u64
            } else {
                0
            };

            if let Some(ref cb) = self.progress_cb {
                cb(ProgressEventPayload {
                    job_id: self.job_id.clone(),
                    bytes_processed: self.bytes_read,
                    total_bytes: self.total_bytes,
                    speed_mbps: (self.smoothed_speed * 100.0).round() / 100.0,
                    percent: (percent * 10.0).round() / 10.0,
                    eta_seconds,
                    status: self.operation.to_string(),
                    error: None,
                });
            }

            self.last_bytes_read = self.bytes_read;
            self.last_emit = Instant::now();
        }
    }
}

impl<R: Read> Read for ProgressCancelReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel_flag.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("Operation cancelled by user"));
        }

        let n = self.inner.read(buf)?;
        self.bytes_read += n as u64;
        self.maybe_emit_progress();
        Ok(n)
    }
}

/// Open native file picker dialog and return absolute path.
#[tauri::command]
pub async fn select_file(
    title: Option<String>,
    filter_name: Option<String>,
    filter_extensions: Option<Vec<String>>,
) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        if let Some(t) = title {
            dialog = dialog.set_title(&t);
        }
        if let (Some(name), Some(exts)) = (filter_name, filter_extensions) {
            let ext_slices: Vec<&str> = exts.iter().map(|s| s.as_str()).collect();
            dialog = dialog.add_filter(&name, &ext_slices);
        }
        let picked = dialog.pick_file();
        Ok(picked.map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("Dialog error: {e}"))?
}

/// Open native save file picker dialog and return absolute path.
#[tauri::command]
pub async fn select_save_file(
    title: Option<String>,
    default_name: Option<String>,
    filter_name: Option<String>,
    filter_extensions: Option<Vec<String>>,
) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        if let Some(t) = title {
            dialog = dialog.set_title(&t);
        }
        if let Some(d) = default_name {
            dialog = dialog.set_file_name(&d);
        }
        if let (Some(name), Some(exts)) = (filter_name, filter_extensions) {
            let ext_slices: Vec<&str> = exts.iter().map(|s| s.as_str()).collect();
            dialog = dialog.add_filter(&name, &ext_slices);
        }
        let picked = dialog.save_file();
        Ok(picked.map(|p| p.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| format!("Dialog error: {e}"))?
}

/// Query metadata for a given path.
#[tauri::command]
pub fn get_file_info(path: String) -> Result<crate::types::FileInfoResponse, String> {
    let clean = path.trim().trim_matches('"').trim_matches('\'').to_string();
    let p = Path::new(&clean);
    let exists = p.exists();
    let is_dir = p.is_dir();
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| clean.clone());
    let size_bytes = if exists && !is_dir {
        p.metadata().map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };

    Ok(crate::types::FileInfoResponse {
        path: clean,
        name,
        size_bytes,
        is_dir,
        exists,
    })
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if !a.exists() || !b.exists() {
        return false;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    false
}

fn ensure_distinct_output_path(input: &Path, output: &Path) -> Result<(), String> {
    if paths_refer_to_same_file(input, output) {
        return Err(format!(
            "Refusing to overwrite input file '{}' in place. Choose a different output path.",
            input.display()
        ));
    }
    Ok(())
}

fn create_sibling_temp_file(output: &Path) -> Result<tempfile::NamedTempFile, String> {
    let dest_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::NamedTempFile::new_in(dest_parent)
        .map_err(|e| format!("Failed to create temporary file near '{}': {e}", output.display()))
}

/// Resolve an untrusted path into an existing, canonical, local filesystem directory.
///
/// Defends against arbitrary executable launch (`calc.exe\x`), browser URI launch
/// (`https://evil.com/x`), and Windows UNC NTLM credential leaks (`\\attacker\share\x`).
fn resolve_safe_local_folder(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
    {
        return Err("Refusing to open non-local, URI, or network UNC path".into());
    }

    let canon = std::fs::canonicalize(Path::new(trimmed))
        .map_err(|e| format!("Path does not exist or cannot be resolved: {e}"))?;

    #[cfg(target_os = "windows")]
    let canon = {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if rest.len() >= 2
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest.as_bytes()[1] == b':'
            {
                PathBuf::from(rest)
            } else {
                return Err("Refusing to open UNC or device namespace path".into());
            }
        } else if s.starts_with(r"\\") {
            return Err("Refusing to open UNC network share path".into());
        } else {
            canon
        }
    };

    let folder = if canon.is_dir() {
        canon
    } else {
        canon
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| "Unable to determine containing local folder".to_string())?
    };

    if !folder.exists() || !folder.is_dir() {
        return Err("Resolved destination is not an existing local directory".into());
    }

    Ok(folder)
}

/// Open containing directory in native file explorer.
#[tauri::command]
pub fn open_in_folder(path: String) -> Result<(), String> {
    let folder = resolve_safe_local_folder(&path)?;

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("explorer");
        cmd.arg(&folder);
        cmd.creation_flags(0x08000000);
        cmd.spawn()
            .map_err(|e| format!("Failed to open folder: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&folder)
            .spawn()
            .map_err(|e| format!("Failed to open folder: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&folder)
            .spawn()
            .map_err(|e| format!("Failed to open folder: {e}"))?;
    }

    Ok(())
}

/// Check whether the application is running in portable standalone mode.
#[tauri::command]
pub fn is_portable_mode() -> bool {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(name) = exe.file_name() {
            let name_str = name.to_string_lossy().to_lowercase();
            if name_str.contains("portable") || name_str.contains("ferroseal") {
                return true;
            }
        }
        if let Some(parent) = exe.parent() {
            if parent.join("README.txt").exists() {
                return true;
            }
        }
    }
    std::env::var("EPKG_PORTABLE").is_ok()
}

/// Open an external HTTP(S) URL in the user's default browser without any console window flash.
#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("Only valid http:// or https:// URLs may be opened".into());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("explorer");
        cmd.arg(trimmed);
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        cmd.spawn()
            .map_err(|e| format!("Failed to open URL: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("Failed to open URL: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("Failed to open URL: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_safe_local_folder_blocks_exec_uri_and_unc() {
        // Must reject URI schemes, UNC paths, and synthetic executable-as-parent tricks
        for bad in [
            "",
            "https://evil.com/x",
            "http://example.com/a/b",
            r"\\attacker\share\file.txt",
            "//attacker/share/file.txt",
            r"C:\Windows\System32\calc.exe\nonexistent_child",
            "/bin/sh/nonexistent_child",
        ] {
            assert!(
                resolve_safe_local_folder(bad).is_err(),
                "expected unsafe path '{bad}' to be rejected"
            );
        }

        // Must accept real local files and return their existing parent directory
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.epkg");
        std::fs::write(&file, b"ok").unwrap();

        let resolved_from_file = resolve_safe_local_folder(file.to_str().unwrap()).unwrap();
        assert!(resolved_from_file.is_dir());

        let resolved_from_dir = resolve_safe_local_folder(dir.path().to_str().unwrap()).unwrap();
        assert_eq!(resolved_from_file, resolved_from_dir);
    }

    #[test]
    fn test_ensure_distinct_output_path_rejects_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("important.epkg");
        std::fs::write(&file, b"precious").unwrap();

        assert!(ensure_distinct_output_path(&file, &file).is_err());

        let other = dir.path().join("important.out");
        assert!(ensure_distinct_output_path(&file, &other).is_ok());
    }
}
