//! `ferroseal-sfx-gui`: Native Slint GUI Self-Decrypting Executable (SFX) Launcher Stub.
//!
//! Launches with zero console window on Windows, authenticates passkeys or
//! X25519 / Hybrid ML-KEM-768 private keys in a responsive background thread,
//! decrypts into an isolated ephemeral sandbox, executes the target application,
//! and zero-shreds the temporary payload immediately on exit.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ferroseal_sfx::{parse_passphrase_and_forward_args, EphemeralSandbox, SfxPayload};
use slint::{ComponentHandle, SharedString};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

slint::include_modules!();

const MAX_ATTEMPTS: u32 = 5;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (passphrase_arg, forwarded_args) = parse_passphrase_and_forward_args(&args[1..]);

    // 1. Discover embedded SFX payload
    let payload_opt = match SfxPayload::load_from_current_exe() {
        Ok(p) => p,
        Err(err) => {
            show_fatal_error_dialog(&err);
            std::process::exit(1);
        }
    };

    // 2. Non-interactive CLI override (--passphrase / -p) for automation & testing
    if let (Some(pass), Some(payload)) = (passphrase_arg, payload_opt.as_ref()) {
        let pass = Zeroizing::new(pass);
        let Ok(dek) = payload.unlock_dek(&pass) else {
            eprintln!("Access Denied: Incorrect passkey provided via arguments.");
            std::process::exit(1);
        };
        let target_filename = payload.target_filename();
        let sandbox = match EphemeralSandbox::decrypt_into_sandbox(
            &payload.container_bytes,
            &dek,
            &target_filename,
            |_, _| {},
        ) {
            Ok(sb) => sb,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        };
        drop(payload_opt);
        let exit_code = sandbox.execute_and_wait(&forwarded_args).unwrap_or(1);
        drop(sandbox);
        std::process::exit(exit_code);
    }

    // 3. Build Slint Unlock Window
    let ui = match UnlockWindow::new() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("Failed to initialize FerroSeal Slint launcher UI: {e}");
            std::process::exit(1);
        }
    };

    let Some(payload) = payload_opt else {
        ui.set_is_preview(true);
        ui.set_app_subtitle(SharedString::from("No embedded payload attached"));
        ui.set_cipher_badge(SharedString::from("Slint SFX Stub"));
        ui.set_size_badge(SharedString::from("Ready"));
        ui.on_cancel_requested(|| {
            let _ = slint::quit_event_loop();
        });
        let _ = ui.run();
        return;
    };

    let cipher_label = format!(
        "{:?}{}",
        payload.header.cipher_suite,
        if payload.header.compression != ferroseal_core::compress::CompressionAlgorithm::None {
            format!(" • {:?}", payload.header.compression)
        } else {
            String::new()
        }
    );
    let size_label = format!("{:.2} MB", payload.file_len as f64 / (1024.0 * 1024.0));
    ui.set_app_subtitle(SharedString::from(
        "Authenticated .epkg Protected Application",
    ));
    ui.set_cipher_badge(SharedString::from(cipher_label));
    ui.set_size_badge(SharedString::from(size_label));

    let payload_shared = Arc::new(payload);
    let sandbox_slot: Arc<Mutex<Option<(EphemeralSandbox, String)>>> = Arc::new(Mutex::new(None));
    let attempts_counter = Arc::new(Mutex::new(0u32));

    let ui_weak = ui.as_weak();
    let payload_for_cb = Arc::clone(&payload_shared);
    let sandbox_for_cb = Arc::clone(&sandbox_slot);
    let attempts_for_cb = Arc::clone(&attempts_counter);

    ui.on_unlock_requested(move |raw_passkey| {
        let passkey = Zeroizing::new(raw_passkey.to_string());
        if passkey.is_empty() {
            return;
        }

        if let Some(win) = ui_weak.upgrade() {
            win.set_is_busy(true);
            win.set_error_text(SharedString::from(""));
            win.set_status_text(SharedString::from(
                "Deriving key (Argon2id / PQC) and authenticating header...",
            ));
            win.set_progress(0.15);
        }

        let weak_worker = ui_weak.clone();
        let payload_ref = Arc::clone(&payload_for_cb);
        let sandbox_ref = Arc::clone(&sandbox_for_cb);
        let attempts_ref = Arc::clone(&attempts_for_cb);

        std::thread::spawn(move || {
            let dek = match payload_ref.unlock_dek(&passkey) {
                Ok(k) => k,
                Err(_) => {
                    let remaining = {
                        let mut count = attempts_ref
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *count += 1;
                        MAX_ATTEMPTS.saturating_sub(*count)
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = weak_worker.upgrade() {
                            win.set_is_busy(false);
                            win.set_progress(0.0);
                            win.set_passkey(SharedString::from(""));
                            if remaining == 0 {
                                win.set_error_text(SharedString::from(
                                    "Access Denied: Maximum passkey attempts exceeded.",
                                ));
                                let _ = slint::quit_event_loop();
                            } else {
                                win.set_error_text(SharedString::from(format!(
                                    "Authentication failed — incorrect passkey or key. ({remaining} {} remaining)",
                                    if remaining == 1 { "attempt" } else { "attempts" }
                                )));
                            }
                        }
                    });
                    return;
                }
            };

            let target_filename = payload_ref.target_filename();
            let weak_prog = weak_worker.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = weak_prog.upgrade() {
                    win.set_status_text(SharedString::from(
                        "Decrypting and verifying AEAD chunk tags...",
                    ));
                    win.set_progress(0.25);
                }
            });

            let mut last_pct: u32 = 25;
            let sandbox_res = EphemeralSandbox::decrypt_into_sandbox(
                &payload_ref.container_bytes,
                &dek,
                &target_filename,
                |done, total| {
                    if total == 0 {
                        return;
                    }
                    let pct = 25 + ((done.saturating_mul(70)) / total) as u32;
                    if pct > last_pct {
                        last_pct = pct;
                        let frac = (pct as f32) / 100.0;
                        let weak_p = weak_worker.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(win) = weak_p.upgrade() {
                                win.set_progress(frac);
                            }
                        });
                    }
                },
            );

            match sandbox_res {
                Ok(sb) => {
                    if let Ok(mut guard) = sandbox_ref.lock() {
                        *guard = Some((sb, target_filename));
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = weak_worker.upgrade() {
                            win.set_progress(1.0);
                            win.set_status_text(SharedString::from("Launching application..."));
                            let _ = win.hide();
                        }
                        let _ = slint::quit_event_loop();
                    });
                }
                Err(e) => {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = weak_worker.upgrade() {
                            win.set_is_busy(false);
                            win.set_progress(0.0);
                            win.set_error_text(SharedString::from(e));
                        }
                    });
                }
            }
        });
    });

    ui.on_cancel_requested(|| {
        let _ = slint::quit_event_loop();
    });

    let _ = ui.run();
    drop(ui);

    // Release encrypted container bytes from RAM before launching the target app
    drop(payload_shared);

    // 4. Execute unlocked application & zero-shred temp sandbox on exit
    let unlocked = sandbox_slot.lock().ok().and_then(|mut guard| guard.take());

    if let Some((sandbox, target_filename)) = unlocked {
        let exit_code = match sandbox.execute_and_wait(&forwarded_args) {
            Ok(code) => code,
            Err(e) => {
                show_fatal_error_dialog(&format!("Failed to start '{target_filename}': {e}"));
                drop(sandbox);
                std::process::exit(1);
            }
        };
        drop(sandbox);
        std::process::exit(exit_code);
    }
}

fn show_fatal_error_dialog(message: &str) {
    if let Ok(win) = UnlockWindow::new() {
        win.set_is_preview(true);
        win.set_app_subtitle(SharedString::from("Unable to open protected payload"));
        win.set_cipher_badge(SharedString::from("Error"));
        win.set_size_badge(SharedString::from("Fail-Closed"));
        win.set_error_text(SharedString::from(message));
        win.on_cancel_requested(|| {
            let _ = slint::quit_event_loop();
        });
        let _ = win.run();
    } else {
        eprintln!("FerroSeal SFX Error: {message}");
    }
}
