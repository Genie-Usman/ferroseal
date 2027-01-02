//! Lightweight native OS dialog launcher for macOS (`osascript`) and Linux (`zenity`/`kdialog`).
//!
//! Avoids heavy GUI runtimes so release SFX stubs stay ~1.3 MB and remain 100% MIT OR Apache-2.0.
//! Uses `on run argv` for AppleScript safety, `--no-markup` for Zenity Pango safety,
//! `$DISPLAY`/`$WAYLAND_DISPLAY` detection, `Zeroizing` stdout buffers, and `rpassword`
//! no-echo fallback on headless terminals.

use crate::MAX_ATTEMPTS;
use ferroseal_sfx::{EphemeralSandbox, SfxPayload};
use std::process::Command;
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(target_os = "macos"))]
fn has_graphical_session() -> bool {
    std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

pub(crate) fn show_error_box(message: &str) {
    #[cfg(target_os = "macos")]
    {
        // Pass message via `argv` rather than string interpolation into AppleScript source
        let script = "on run argv\ndisplay alert \"FerroSeal — Error\" message (item 1 of argv) as critical buttons {\"OK\"}\nend run";
        if Command::new("osascript")
            .args(["-e", script, "--", message])
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
    }

    #[cfg(not(target_os = "macos"))]
    if has_graphical_session() {
        if Command::new("zenity")
            .args([
                "--error",
                "--no-markup",
                "--title=FerroSeal — Error",
                &format!("--text={message}"),
            ])
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
        if Command::new("kdialog")
            .args(["--title", "FerroSeal — Error", "--error", "--", message])
            .status()
            .is_ok_and(|s| s.success())
        {
            return;
        }
    }

    eprintln!("FerroSeal SFX Error: {message}");
}

/// Extract UTF-8 passkey from command stdout while zeroizing the raw `Vec<u8>` buffer in-place.
fn extract_zeroized_stdout(mut stdout: Vec<u8>) -> Zeroizing<String> {
    while stdout.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        stdout.pop();
    }
    match String::from_utf8(stdout) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let mut raw = err.into_bytes();
            let lossy = Zeroizing::new(String::from_utf8_lossy(&raw).into_owned());
            raw.zeroize();
            lossy
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_headless_error(stderr_text: &str) -> bool {
    stderr_text.contains("-1713") || stderr_text.contains("No user interaction allowed")
}

fn prompt_native_passkey(prompt_text: &str, title_suffix: &str) -> Option<Zeroizing<String>> {
    #[cfg(target_os = "macos")]
    {
        let script = "on run argv\ntext returned of (display dialog (item 1 of argv) with title \"FerroSeal — Unlock Protected Application\" default answer \"\" with hidden answer buttons {\"Cancel\", \"Unlock\"} default button \"Unlock\")\nend run";
        if let Ok(output) = Command::new("osascript")
            .args(["-e", script, "--", prompt_text])
            .output()
        {
            if output.status.success() {
                return Some(extract_zeroized_stdout(output.stdout));
            }
            let mut raw = output.stdout;
            raw.zeroize();
            // Over SSH or headless macOS sessions, osascript fails with error -1713
            // ("No user interaction allowed"); fall through to TTY rpassword prompt instead of Cancel.
            let stderr_text = String::from_utf8_lossy(&output.stderr);
            if !is_macos_headless_error(&stderr_text) {
                return None;
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    if has_graphical_session() {
        let title = if title_suffix.is_empty() {
            "FerroSeal — Unlock Protected Application".to_string()
        } else {
            format!("FerroSeal — {title_suffix}")
        };
        // Prefer `--forms --add-password` so custom prompt & remaining-attempts text is shown
        // (`zenity --password` drops `--text`); fall back to `--password` if `--forms` fails.
        if let Ok(output) = Command::new("zenity")
            .args([
                "--forms",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={prompt_text}"),
                "--add-password=Passkey",
            ])
            .output()
        {
            if output.status.success() {
                return Some(extract_zeroized_stdout(output.stdout));
            }
            let mut raw = output.stdout;
            raw.zeroize();
            // Exit code 1/5 = user Cancel or timeout; other failures fall through to kdialog/TTY
            if matches!(output.status.code(), Some(1 | 5)) {
                return None;
            }
        }

        if let Ok(output) = Command::new("kdialog")
            .args(["--title", &title, "--password", "--", prompt_text])
            .output()
        {
            if output.status.success() {
                return Some(extract_zeroized_stdout(output.stdout));
            }
            let mut raw = output.stdout;
            raw.zeroize();
            return None;
        }
    }

    // Headless / no-GUI fallback: use no-echo terminal prompt (`rpassword`) into Zeroizing<String>
    let _ = title_suffix;
    let prompt_label = format!("FerroSeal ({prompt_text}): ");
    rpassword::prompt_password(prompt_label)
        .ok()
        .map(Zeroizing::new)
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
        let (prompt, title_suffix) = if attempts == 0 {
            (
                format!(
                    "Enter passkey or private key to unlock this protected application ({size_mb:.2} MB):"
                ),
                String::new(),
            )
        } else {
            let rem = MAX_ATTEMPTS.saturating_sub(attempts);
            let unit = if rem == 1 { "attempt" } else { "attempts" };
            (
                format!(
                    "Authentication failed ({rem} {unit} remaining). Enter passkey or private key:"
                ),
                format!("Authentication Failed ({rem} {unit} left)"),
            )
        };

        let pass = prompt_native_passkey(&prompt, &title_suffix)?;
        if pass.is_empty() {
            attempts += 1;
            continue;
        }

        let dek_res = payload.unlock_dek(&pass);
        drop(pass);

        match dek_res {
            Ok(dek) => {
                let target_filename = payload.target_filename();
                let sb_res = EphemeralSandbox::decrypt_from_payload_into_sandbox(
                    &payload,
                    &dek,
                    &target_filename,
                    None,
                    |_, _| {},
                );
                drop(dek);
                match sb_res {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_zeroized_stdout_trims_newlines_and_handles_invalid_utf8() {
        let s = extract_zeroized_stdout(b"my-passkey\r\n".to_vec());
        assert_eq!(s.as_str(), "my-passkey");

        let s2 = extract_zeroized_stdout(b"secret\n".to_vec());
        assert_eq!(s2.as_str(), "secret");

        let lossy = extract_zeroized_stdout(vec![b'a', 0xFF, b'b', b'\n']);
        assert!(lossy.starts_with('a') && lossy.ends_with('b'));
    }

    #[test]
    fn test_macos_headless_error_classification() {
        assert!(is_macos_headless_error(
            "execution error: No user interaction allowed. (-1713)"
        ));
        assert!(is_macos_headless_error("error -1713"));
        assert!(!is_macos_headless_error(
            "execution error: User canceled. (-128)"
        ));
    }
}
