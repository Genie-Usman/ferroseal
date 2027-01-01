//! Key generation command implementation (X25519 and Hybrid X25519 + ML-KEM-768).

use crate::cli::KeygenArgs;
use anyhow::{Context, Result};
use colored::Colorize;
use ferroseal_crypto_agility::{format_hybrid_public_key, format_hybrid_secret_key, HybridKem};
use ferroseal_local_kms::{format_public_key, format_secret_key, MultiRecipientEnvelope};
use std::fs::File;
use std::io::Write;
use zeroize::Zeroizing;

/// Execute the keygen subcommand.
pub fn execute(args: KeygenArgs, json_mode: bool) -> Result<()> {
    let (algorithm, label, pk_str, sk_str) = if args.pq {
        let (pk, sk) = HybridKem::generate_keypair();
        (
            "x25519-ml-kem-768-hybrid",
            "Hybrid Post-Quantum (X25519 + ML-KEM-768)",
            format_hybrid_public_key(&pk),
            format_hybrid_secret_key(&sk),
        )
    } else {
        let (sk, pk) = MultiRecipientEnvelope::generate_x25519_keypair();
        (
            "x25519",
            "X25519",
            format_public_key(&pk),
            Zeroizing::new(format_secret_key(&sk)),
        )
    };

    if let Some(ref pub_path) = args.pub_output {
        let mut pub_file = File::create(pub_path)
            .with_context(|| format!("Failed to create public key file: {:?}", pub_path))?;
        writeln!(
            pub_file,
            "# FerroSeal (.epkg) Public Recipient Key ({label})"
        )?;
        writeln!(pub_file, "{pk_str}")?;
        pub_file.flush()?;
    }

    if let Some(ref out_path) = args.output {
        let mut file = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(out_path)
            }
            #[cfg(not(unix))]
            {
                File::create(out_path)
            }
        }
        .with_context(|| format!("Failed to create identity file: {:?}", out_path))?;

        writeln!(file, "# FerroSeal (.epkg) Private Identity Key ({label})")?;
        writeln!(file, "# Public Key: {pk_str}")?;
        writeln!(file, "{}", sk_str.as_str())?;
        file.flush()?;

        if json_mode {
            let json = serde_json::json!({
                "status": "success",
                "algorithm": algorithm,
                "public_key": pk_str,
                "identity_file": out_path.display().to_string(),
                "public_key_file": args.pub_output.as_ref().map(|p| p.display().to_string()),
            });
            println!("{json}");
        } else {
            println!(
                "{} Generated {} identity keypair",
                "✔".green().bold(),
                label.bold()
            );
            println!("  Public Key:    {}", pk_str.cyan().bold());
            println!("  Identity File: {}", out_path.display().to_string().bold());
            if let Some(ref pub_path) = args.pub_output {
                println!("  Public File:   {}", pub_path.display().to_string().bold());
            }
        }
    } else if json_mode {
        let json = serde_json::json!({
            "status": "success",
            "algorithm": algorithm,
            "public_key": pk_str,
            "secret_key": sk_str.as_str(),
            "public_key_file": args.pub_output.as_ref().map(|p| p.display().to_string()),
        });
        println!("{json}");
    } else {
        println!("{} Generated {} Keypair:", "✔".green().bold(), label.bold());
        println!("  Public Key:   {}", pk_str.cyan().bold());
        println!("  Private Key:  {}", sk_str.as_str().yellow().bold());
    }

    Ok(())
}
