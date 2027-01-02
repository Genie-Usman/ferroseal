//! `ferroseal-sfx`: Terminal Self-Decrypting Executable (SFX) Launcher Stub.

use colored::Colorize;
use ferroseal_sfx::{parse_passphrase_and_forward_args, EphemeralSandbox, SfxPayload};
use indicatif::{ProgressBar, ProgressStyle};
use std::io::{stdin, stdout, IsTerminal, Write};
use zeroize::Zeroizing;

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let is_interactive = stdin().is_terminal();

    // 1. Discover embedded SFX payload (O(1) memory — header only)
    let payload = match SfxPayload::load_from_current_exe() {
        Ok(Some(p)) => p,
        Ok(None) => {
            print_stub_info();
            pause_if_interactive(is_interactive);
            std::process::exit(0);
        }
        Err(e) => exit_with_error(&e, is_interactive),
    };

    // 2. Authenticate Passkey / Private Identity Key (zeroizes secret CLI args in-place)
    let arg_slice = args.get_mut(1..).unwrap_or(&mut []);
    let (passphrase_arg, forwarded_args) = parse_passphrase_and_forward_args(arg_slice);

    let dek = match passphrase_arg {
        Some(pass) => {
            let spinner = create_spinner("Verifying passkey...");
            let res = payload.unlock_dek(&pass);
            drop(pass);
            spinner.finish_and_clear();
            match res {
                Ok(k) => k,
                Err(_) => exit_with_error(
                    "Access Denied: Incorrect passkey provided via arguments.",
                    is_interactive,
                ),
            }
        }
        None => {
            println!();
            println!(
                "  {}",
                "┌──────────────────────────────────────────────────────────┐".dimmed()
            );
            println!(
                "  │  {}                         │",
                "🔒 Protected Application".bold().cyan()
            );
            println!(
                "  │  Package:   {:<42} │",
                "Encrypted Container (.epkg)".dimmed()
            );
            println!(
                "  │  Size:      {:<42} │",
                format!("{:.2} MB", payload.file_len as f64 / (1024.0 * 1024.0)).dimmed()
            );
            println!(
                "  {}",
                "└──────────────────────────────────────────────────────────┘".dimmed()
            );
            println!();

            let max_attempts = if is_interactive { 3 } else { 1 };
            let mut attempts = 0;
            let mut resolved = None;

            while attempts < max_attempts {
                attempts += 1;
                let pass = match rpassword::prompt_password("  Enter passkey: ") {
                    Ok(p) if !p.is_empty() => Zeroizing::new(p),
                    Ok(_) => {
                        eprintln!("  {} Passkey cannot be empty.\n", "✖".red().bold());
                        continue;
                    }
                    Err(e) => {
                        exit_with_error(&format!("Failed to read passkey: {e}"), is_interactive);
                    }
                };

                let spinner = create_spinner("Verifying passkey...");
                let res = payload.unlock_dek(&pass);
                spinner.finish_and_clear();

                match res {
                    Ok(k) => {
                        resolved = Some(k);
                        break;
                    }
                    Err(_) => {
                        let remaining = max_attempts - attempts;
                        if remaining > 0 {
                            eprintln!(
                                "  {} Access Denied: Incorrect passkey. ({} {} remaining)\n",
                                "✖".red().bold(),
                                remaining,
                                if remaining == 1 {
                                    "attempt"
                                } else {
                                    "attempts"
                                }
                            );
                            std::thread::sleep(std::time::Duration::from_millis(1000));
                        } else {
                            exit_with_error(
                                "Access Denied: Maximum passkey attempts exceeded.",
                                is_interactive,
                            );
                        }
                    }
                }
            }

            resolved.unwrap_or_else(|| {
                exit_with_error("Access Denied: Incorrect passkey.", is_interactive)
            })
        }
    };

    let target_filename = payload.target_filename();

    // 3. Stream-decrypt directly from disk into ephemeral sandbox (O(1) RAM)
    let pb = ProgressBar::new(payload.payload_len);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  {spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}) {msg}")
            .unwrap()
            .progress_chars("━╾─"),
    );
    pb.set_message("Decrypting payload...");

    let sandbox = match EphemeralSandbox::decrypt_from_payload_into_sandbox(
        &payload,
        &dek,
        &target_filename,
        None,
        |done, _| pb.set_position(done),
    ) {
        Ok(sb) => sb,
        Err(e) => {
            drop(dek);
            pb.finish_and_clear();
            exit_with_error(&e, is_interactive);
        }
    };

    // Explicitly zeroize DEK and release payload handles BEFORE executing child / exiting
    drop(dek);
    drop(payload);

    pb.finish_and_clear();
    println!("  {} Passkey verified!", "✔".green().bold());
    println!(
        "  {} Launching {}...",
        "🚀".cyan().bold(),
        target_filename.bold()
    );
    println!();

    // 4. Execute target binary and zero-shred on exit (handled by EphemeralSandbox::drop)
    let exit_code = match sandbox.execute_and_wait(&forwarded_args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!(
                "\n  {} Failed to start '{}':",
                "✖ Execution Error:".red().bold(),
                target_filename
            );
            eprintln!("    Reason: {e}");
            #[cfg(windows)]
            eprintln!(
                "    Note: If this application requires Administrator rights, ensure you accept the UAC prompt."
            );
            drop(sandbox);
            pause_if_interactive(is_interactive);
            std::process::exit(1);
        }
    };

    drop(sandbox);

    if exit_code != 0 && is_interactive {
        eprintln!("\n  Application finished with exit code: {exit_code}");
        pause_if_interactive(is_interactive);
    }

    std::process::exit(exit_code);
}

fn create_spinner(msg: &str) -> ProgressBar {
    let spinner = ProgressBar::new_spinner();
    spinner.set_style(
        ProgressStyle::default_spinner()
            .template("  {spinner:.green} {msg}")
            .unwrap(),
    );
    spinner.enable_steady_tick(std::time::Duration::from_millis(80));
    spinner.set_message(msg.to_string());
    spinner
}

fn print_stub_info() {
    println!(
        "{}",
        "ferroseal-sfx: Self-Decrypting Executable Launcher Stub"
            .green()
            .bold()
    );
    println!(
        "This binary is an SFX stub. Use `ferroseal pack` (or `ferroseal pack --gui` for the native GUI stub) to attach an encrypted application payload."
    );
}

fn exit_with_error(msg: &str, is_interactive: bool) -> ! {
    eprintln!("\n{} {msg}", "✖ Error:".red().bold());
    pause_if_interactive(is_interactive);
    std::process::exit(1);
}

fn pause_if_interactive(is_interactive: bool) {
    if is_interactive {
        print!("\nPress Enter to exit...");
        let _ = stdout().flush();
        let mut buffer = String::new();
        let _ = stdin().read_line(&mut buffer);
    }
}
