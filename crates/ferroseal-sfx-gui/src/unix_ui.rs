//! Lightweight native OS dialog launcher for macOS (`osascript`) and Linux (`zenity`/`kdialog`).
//!
//! Avoids heavy GUI runtimes so release SFX stubs stay ~1.5 MB and remain 100% MIT OR Apache-2.0.

use crate::MAX_ATTEMPTS;
use ferroseal_sfx::{EphemeralSandbox, SfxPayload};
use std::process::Command;
use zeroize::Zeroizing;

pub(crate) fn show_error_box(message: &str) {
    #[cfg(target_os = "macos")]
    {
        let escaped = message.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display alert \"FerroSeal — Error\" message \"{escaped}\" as critical buttons {{\"OK\"}}"
        );
        if Command::new("osascript")
            .args(["-e", &script])
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if Command::new("zenity")
            .args([
                "--error",
                "--title=FerroSeal — Error",
                &format!("--text={message}"),
            ])
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
        if Command::new("kdialog")
            .args(["--title", "FerroSeal — Error", "--error", message])
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
    }

    eprintln!("FerroSeal SFX Error: {message}");
}

fn prompt_native_passkey(prompt_text: &str) -> Option<Zeroizing<String>> {
    #[cfg(target_os = "macos")]
    {
        let escaped = prompt_text.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "text returned of (display dialog \"{escaped}\" with title \"FerroSeal — Unlock Protected Application\" default answer \"\" with hidden answer buttons {{\"Cancel\", \"Unlock\"}} default button \"Unlock\")"
        );
        if let Ok(output) = Command::new("osascript").args(["-e", &script]).output() {
            if output.status.success() {
                let raw = String::from_utf8_lossy(&output.stdout);
                let pass = raw.trim_end_matches(['\r', '\n']).to_string();
                return Some(Zeroizing::new(pass));
            }
            return None;
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(output) = Command::new("zenity")
            .args([
                "--password",
                "--title=FerroSeal — Unlock Protected Application",
            ])
            .output()
        {
            if output.status.success() {
                let raw = String::from_utf8_lossy(&output.stdout);
                let pass = raw.trim_end_matches(['\r', '\n']).to_string();
                return Some(Zeroizing::new(pass));
            }
            return None;
        }

        if let Ok(output) = Command::new("kdialog")
            .args([
                "--title",
                "FerroSeal — Unlock Protected Application",
                "--password",
                prompt_text,
            ])
            .output()
        {
            if output.status.success() {
                let raw = String::from_utf8_lossy(&output.stdout);
                let pass = raw.trim_end_matches(['\r', '\n']).to_string();
                return Some(Zeroizing::new(pass));
            }
            return None;
        }
    }

    // Headless / fallback prompt
    eprintln!("FerroSeal — Unlock Protected Application ({prompt_text})");
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_ok() {
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if !trimmed.is_empty() {
            return Some(Zeroizing::new(trimmed));
        }
    }
    None
}

pub(crate) fn run(payload_opt: Option<SfxPayload>) -> Option<(EphemeralSandbox, String)> {
    let Some(payload) = payload_opt else {
        show_error_box(
            "FerroSeal native GUI SFX stub — attach an executable with: ferroseal pack --gui <app>",
        );
        return None;
    };

    let size_mb = payload.file_len as f64 / (1024.0 * 1024.0);
    let mut attempts = 0u32;

    while attempts < MAX_ATTEMPTS {
        let prompt = if attempts == 0 {
            format!(
                "Enter passkey or private key to unlock this protected application ({size_mb:.2} MB):"
            )
        } else {
            let rem = MAX_ATTEMPTS.saturating_sub(attempts);
            format!(
                "Authentication failed ({rem} {} remaining). Enter passkey or private key:",
                if rem == 1 { "attempt" } else { "attempts" }
            )
        };

        let Some(pass) = prompt_native_passkey(&prompt) else {
            return None;
        };
        if pass.is_empty() {
            attempts += 1;
            continue;
        }

        match payload.unlock_dek(&pass) {
            Ok(dek) => {
                let target_filename = payload.target_filename();
                match EphemeralSandbox::decrypt_from_payload_into_sandbox(
                    &payload,
                    &dek,
                    &target_filename,
                    None,
                    |_, _| {},
                ) {
                    Ok(sb) => return Some((sb, target_filename)),
                    Err(e) => {
                        show_error_box(&e);
                        return None;
                    }
                }
            }
            Err(_) => {
                attempts += 1;
            }
        }
    }

    show_error_box("Access Denied: Maximum passkey attempts exceeded.");
    None
}
