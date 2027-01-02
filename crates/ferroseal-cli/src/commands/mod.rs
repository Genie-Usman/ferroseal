//! Subcommand implementations and shared recipient/identity helpers for `ferroseal-cli`.

pub mod decrypt;
pub mod encrypt;
pub mod info;
pub mod inspect;
pub mod keygen;
pub mod pack;
pub mod pack_module;
pub mod quorum;
pub mod rotate;
pub mod verify;

use anyhow::{Context, Result};
use ferroseal_core::format::{ContainerHeader, RecipientSlot};
use ferroseal_core::memory::SecretKey;
use ferroseal_crypto_agility::{
    parse_hybrid_public_key, parse_hybrid_secret_key, unwrap_from_header_with_hybrid,
    wrap_dek_for_hybrid_slot, HybridPublicKey, HybridSecretKey,
};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Parsed public recipient key (classical X25519 or Hybrid X25519 + ML-KEM-768).
#[derive(Debug, Clone)]
pub enum ParsedRecipient {
    /// Classical X25519 32-byte public key.
    X25519([u8; 32]),
    /// Hybrid Post-Quantum X25519 + ML-KEM-768 public key.
    HybridPqc(HybridPublicKey),
}

/// Parsed private identity key (classical X25519 or Hybrid X25519 + ML-KEM-768).
pub enum ParsedIdentity {
    /// Classical X25519 32-byte secret key (zeroized on drop).
    X25519(Zeroizing<[u8; 32]>),
    /// Hybrid Post-Quantum X25519 + ML-KEM-768 secret key.
    HybridPqc(HybridSecretKey),
}

/// Parse a recipient public key string (`epkg-pq-pub:<hex>`, `epkg-pub:<hex>`, or 32-byte hex).
pub fn parse_recipient_str(raw: &str) -> Result<ParsedRecipient> {
    let trimmed = raw.trim();
    if trimmed.starts_with("epkg-pq-pub:") {
        let pk = parse_hybrid_public_key(trimmed)
            .context("Failed to parse Hybrid Post-Quantum recipient public key")?;
        return Ok(ParsedRecipient::HybridPqc(pk));
    }

    let pk = ferroseal_local_kms::parse_public_key(trimmed).context(
        "Failed to parse recipient public key (expected 'epkg-pub:<hex>' or 'epkg-pq-pub:<hex>')",
    )?;
    Ok(ParsedRecipient::X25519(pk))
}

/// Collect and parse recipients from inline `--recipient` arguments and `--recipient-file` paths.
pub fn collect_recipients(inline: &[String], files: &[PathBuf]) -> Result<Vec<ParsedRecipient>> {
    let mut parsed = Vec::new();

    for item in inline {
        parsed.push(parse_recipient_str(item)?);
    }

    for path in files {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read recipient file: {:?}", path))?;
        let mut found_any = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            parsed.push(
                parse_recipient_str(trimmed)
                    .with_context(|| format!("Invalid recipient key in file {:?}", path))?,
            );
            found_any = true;
        }
        if !found_any {
            anyhow::bail!("Recipient file {:?} contains no public keys", path);
        }
    }

    Ok(parsed)
}

/// Wrap a container DEK into a `RecipientSlot` for either a classical or hybrid PQ recipient.
pub fn wrap_recipient_slot(dek: &SecretKey, recipient: &ParsedRecipient) -> Result<RecipientSlot> {
    match recipient {
        ParsedRecipient::X25519(pk) => {
            ferroseal_local_kms::MultiRecipientEnvelope::wrap_for_x25519(dek, pk)
                .context("Failed to wrap DEK for X25519 recipient")
        }
        ParsedRecipient::HybridPqc(pk) => wrap_dek_for_hybrid_slot(dek, pk)
            .context("Failed to wrap DEK for Hybrid Post-Quantum recipient"),
    }
}

/// Parse an identity file containing either a Hybrid PQ (`epkg-pq-sec:`) or X25519 (`epkg-sec:`) secret key.
pub fn parse_identity_file(path: &Path) -> Result<ParsedIdentity> {
    warn_if_insecure_secret_file(path);
    let content = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read identity file: {:?}", path))?,
    );
    parse_identity_str(&content)
        .with_context(|| format!("Failed to parse identity file: {:?}", path))
}

/// Parse an identity key string containing either a Hybrid PQ (`epkg-pq-sec:`) or X25519 (`epkg-sec:`) secret key.
pub fn parse_identity_str(content: &str) -> Result<ParsedIdentity> {
    let has_pq_secret = content.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.starts_with("epkg-pq-sec:")
    });

    if has_pq_secret {
        let sk = parse_hybrid_secret_key(content)?;
        return Ok(ParsedIdentity::HybridPqc(sk));
    }

    let sk = ferroseal_local_kms::parse_secret_key(content)?;
    Ok(ParsedIdentity::X25519(Zeroizing::new(sk)))
}

/// Check whether two paths resolve to the same existing file on disk.
pub fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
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

/// Refuse destructive in-place operations where `input` and `output` refer to the same file.
pub fn ensure_distinct_output(input: &Path, output: &Path) -> Result<()> {
    if paths_refer_to_same_file(input, output) {
        anyhow::bail!(
            "Refusing to overwrite input file '{}' in place; specify a different output path",
            input.display()
        );
    }
    Ok(())
}

/// Warn on stderr if a Unix secret file (keyfile or identity) is readable by group or others.
pub fn warn_if_insecure_secret_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                eprintln!(
                    "Warning: secret file '{}' has permissive mode {:04o}; recommend `chmod 600`",
                    path.display(),
                    mode
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Create or truncate a secret output file with owner-only `0600` permissions on Unix
/// (including tightening permissions via `fchmod` if the destination file already existed).
pub fn create_secret_file(path: &Path) -> Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("Failed to create secret file: {:?}", path))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to enforce 0600 permissions on {:?}", path))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::create(path)
            .with_context(|| format!("Failed to create secret file: {:?}", path))
    }
}

/// Create a sibling temporary file in the same directory as `output` for atomic replacement.
pub fn create_sibling_temp_file(output: &Path) -> Result<tempfile::NamedTempFile> {
    let dest_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::NamedTempFile::new_in(dest_parent)
        .with_context(|| format!("Failed to create temporary output file near {:?}", output))
}

/// Unwrap the DEK from a container header using any combination of hybrid PQ identity,
/// classical X25519 identity, Shamir quorum shares, or passphrase.
pub fn unwrap_dek_from_header(
    header: &ContainerHeader,
    passphrase: Option<&str>,
    identity: Option<&ParsedIdentity>,
    shares: Option<&[ferroseal_local_kms::quorum::RecoveryShare]>,
) -> Result<SecretKey> {
    if let Some(ParsedIdentity::HybridPqc(pq_sk)) = identity {
        if let Ok(dek) = unwrap_from_header_with_hybrid(header, pq_sk) {
            return Ok(dek);
        }
    }

    let classical_sk = match identity {
        Some(ParsedIdentity::X25519(sk)) => Some(&**sk),
        _ => None,
    };

    ferroseal_local_kms::MultiRecipientEnvelope::unwrap_from_header(
        header,
        passphrase,
        classical_sk,
        shares,
    )
    .context("Failed to unwrap DEK — incorrect passphrase/identity key or corrupted container")
}
