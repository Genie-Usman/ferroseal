//! `ferroseal-sfx-gui`: Lightweight Native OS GUI Self-Decrypting Executable (SFX) Launcher.
//!
//! Launches with zero console window on Windows using a pure Win32 dark-mode dialog
//! (no heavy GUI runtime, ~1.5 MB stripped release stub, 100% MIT OR Apache-2.0),
//! or native OS dialogs (`osascript` / `zenity` / `kdialog`) on macOS and Linux.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
mod unix_ui;
#[cfg(windows)]
mod win_ui;

use ferroseal_sfx::{parse_passphrase_and_forward_args, EphemeralSandbox, SfxPayload};

pub(crate) const MAX_ATTEMPTS: u32 = 5;

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let arg_slice = args.get_mut(1..).unwrap_or(&mut []);
    let (passphrase_arg, forwarded_args) = parse_passphrase_and_forward_args(arg_slice);

    // 1. Discover embedded SFX payload in O(1) memory (header only)
    let payload_opt = match SfxPayload::load_from_current_exe() {
        Ok(p) => p,
        Err(err) => {
            show_fatal_error(&err);
            std::process::exit(1);
        }
    };

    // 2. Non-interactive CLI override (--passphrase / -p) for automation & testing
    if let (Some(pass), Some(payload)) = (passphrase_arg, payload_opt.as_ref()) {
        let dek_res = payload.unlock_dek(&pass);
        drop(pass);
        let Ok(dek) = dek_res else {
            eprintln!("Access Denied: Incorrect passkey provided via arguments.");
            std::process::exit(1);
        };
        let target_filename = payload.target_filename();
        let sandbox = match EphemeralSandbox::decrypt_from_payload_into_sandbox(
            payload,
            &dek,
            &target_filename,
            None,
            |_, _| {},
        ) {
            Ok(sb) => sb,
            Err(e) => {
                drop(dek);
                eprintln!("{e}");
                std::process::exit(1);
            }
        };
        // Zeroize DEK and release payload before spawning child / calling process::exit
        drop(dek);
        drop(payload_opt);
        let exit_code = sandbox.execute_and_wait(&forwarded_args).unwrap_or(1);
        drop(sandbox);
        std::process::exit(exit_code);
    }

    // 3. Run lightweight native OS unlock dialog
    #[cfg(windows)]
    let unlocked = win_ui::run(payload_opt);
    #[cfg(not(windows))]
    let unlocked = unix_ui::run(payload_opt);

    // 4. Execute unlocked application & zero-shred temporary sandbox on exit
    if let Some((sandbox, target_filename)) = unlocked {
        let exit_code = match sandbox.execute_and_wait(&forwarded_args) {
            Ok(code) => code,
            Err(e) => {
                show_fatal_error(&format!("Failed to start '{target_filename}': {e}"));
                drop(sandbox);
                std::process::exit(1);
            }
        };
        drop(sandbox);
        std::process::exit(exit_code);
    }
}

fn show_fatal_error(message: &str) {
    #[cfg(windows)]
    win_ui::show_error_box(message);
    #[cfg(not(windows))]
    unix_ui::show_error_box(message);
}
