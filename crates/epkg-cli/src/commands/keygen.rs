//! Key generation command implementation.

use crate::cli::KeygenArgs;
use anyhow::{Context, Result};
use colored::Colorize;
use epkg_local_kms::{format_public_key, format_secret_key, MultiRecipientEnvelope};
use std::fs::File;
use std::io::Write;

/// Execute the keygen subcommand.
pub fn execute(args: KeygenArgs, json_mode: bool) -> Result<()> {
    let (sk, pk) = MultiRecipientEnvelope::generate_x25519_keypair();
    let pk_str = format_public_key(&pk);
    let sk_str = format_secret_key(&sk);

    if let Some(ref out_path) = args.output {
        let mut file = File::create(out_path)
            .with_context(|| format!("Failed to create identity file: {:?}", out_path))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(out_path, std::fs::Permissions::from_mode(0o600));
        }

        writeln!(file, "# EPKG Private Identity Key")?;
        writeln!(file, "# Public Key: {pk_str}")?;
        writeln!(file, "{sk_str}")?;
        file.flush()?;

        if json_mode {
            let json = serde_json::json!({
                "status": "success",
                "public_key": pk_str,
                "identity_file": out_path.display().to_string(),
            });
            println!("{json}");
        } else {
            println!("{} Generated identity keypair", "✔".green().bold());
            println!("  Public Key:   {}", pk_str.cyan().bold());
            println!("  Identity File: {}", out_path.display().to_string().bold());
        }
    } else if json_mode {
        let json = serde_json::json!({
            "status": "success",
            "public_key": pk_str,
            "secret_key": sk_str,
        });
        println!("{json}");
    } else {
        println!("{} Generated X25519 Keypair:", "✔".green().bold());
        println!("  Public Key:   {}", pk_str.cyan().bold());
        println!("  Private Key:  {}", sk_str.yellow().bold());
    }

    Ok(())
}
