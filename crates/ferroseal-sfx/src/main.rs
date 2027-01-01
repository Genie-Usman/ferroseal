//! `ferroseal-sfx`: Self-Decrypting Executable (SFX) Launcher Stub.

use colored::Colorize;
use ferroseal_core::format::{find_sfx_trailer, ContainerHeader};
use ferroseal_core::stream::SyncDecryptor;
use ferroseal_local_kms::MultiRecipientEnvelope;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{stdin, stdout, Cursor, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroize;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let is_interactive = stdin().is_terminal();

    // 1. Locate current executable
    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            exit_with_error(
                &format!("Failed to locate current executable: {e}"),
                is_interactive,
            );
        }
    };

    let mut file = match File::open(&current_exe) {
        Ok(f) => f,
        Err(e) => {
            exit_with_error(
                &format!("Failed to open '{current_exe:?}': {e}"),
                is_interactive,
            );
        }
    };

    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            exit_with_error(&format!("Failed to read metadata: {e}"), is_interactive);
        }
    };

    // 2. Read SFX Trailer (using robust discovery)
    let (_trailer_offset, trailer) = match find_sfx_trailer(&mut file, file_len) {
        Some(t) => t,
        None => {
            print_stub_info();
            pause_if_interactive(is_interactive);
            std::process::exit(0);
        }
    };

    let payload_offset_bytes: [u8; 8] = match trailer[0..8].try_into() {
        Ok(b) => b,
        Err(_) => exit_with_error(
            "Corrupted SFX trailer: invalid payload offset.",
            is_interactive,
        ),
    };
    let payload_len_bytes: [u8; 8] = match trailer[8..16].try_into() {
        Ok(b) => b,
        Err(_) => exit_with_error(
            "Corrupted SFX trailer: invalid payload length.",
            is_interactive,
        ),
    };
    let payload_offset = u64::from_le_bytes(payload_offset_bytes);
    let payload_len = u64::from_le_bytes(payload_len_bytes);
    let masked_filename: [u8; 40] = trailer[16..56].try_into().unwrap_or([0u8; 40]);

    // Validate trailer bounds against the actual executable size to prevent OOM DoS
    let end_offset = match payload_offset.checked_add(payload_len) {
        Some(end) if end <= file_len => end,
        _ => exit_with_error(
            "Corrupted SFX trailer: payload bounds exceed executable size.",
            is_interactive,
        ),
    };
    let _ = end_offset;
    let payload_len_usize = match usize::try_from(payload_len) {
        Ok(n) => n,
        Err(_) => exit_with_error("SFX payload exceeds addressable memory.", is_interactive),
    };

    // 3. Read encrypted container payload
    if let Err(e) = file.seek(SeekFrom::Start(payload_offset)) {
        exit_with_error(&format!("Failed to seek to payload: {e}"), is_interactive);
    }

    let mut container_bytes = vec![0u8; payload_len_usize];
    if let Err(e) = file.read_exact(&mut container_bytes) {
        exit_with_error(&format!("Failed to read payload: {e}"), is_interactive);
    }

    // 4. Parse Container Header directly from the full payload buffer (supports headers > 1 KiB)
    let header = match ContainerHeader::read_from(&mut Cursor::new(&container_bytes), None) {
        Ok(h) => h,
        Err(e) => {
            exit_with_error(&format!("Corrupted container header: {e}"), is_interactive);
        }
    };

    // 5. Authenticate Passkey (Interactive 3-attempt retry loop)
    let (passphrase_arg, forwarded_args) = parse_passphrase_and_forward_args(&args[1..]);

    let (dek, target_filename) = match passphrase_arg {
        Some(pass) => {
            let spinner = ProgressBar::new_spinner();
            spinner.set_style(
                ProgressStyle::default_spinner()
                    .template("  {spinner:.green} {msg}")
                    .unwrap(),
            );
            spinner.enable_steady_tick(std::time::Duration::from_millis(80));
            spinner.set_message("Verifying passkey...");
            let res = MultiRecipientEnvelope::unwrap_from_header(&header, Some(&pass), None, None);
            spinner.finish_and_clear();
            match res {
                Ok(k) => {
                    let name = ferroseal_core::format::unmask_sfx_filename(
                        &masked_filename,
                        &header.kdf_salt,
                    );
                    (k, name)
                }
                Err(_) => {
                    exit_with_error(
                        "Access Denied: Incorrect passkey provided via arguments.",
                        is_interactive,
                    );
                }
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
                format!("{:.2} MB", file_len as f64 / (1024.0 * 1024.0)).dimmed()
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
                    Ok(p) => {
                        if p.is_empty() {
                            eprintln!("  {} Passkey cannot be empty.\n", "✖".red().bold());
                            continue;
                        }
                        p
                    }
                    Err(e) => {
                        exit_with_error(&format!("Failed to read passkey: {e}"), is_interactive);
                    }
                };

                let spinner = ProgressBar::new_spinner();
                spinner.set_style(
                    ProgressStyle::default_spinner()
                        .template("  {spinner:.green} {msg}")
                        .unwrap(),
                );
                spinner.enable_steady_tick(std::time::Duration::from_millis(80));
                spinner.set_message("Verifying passkey...");

                let res =
                    MultiRecipientEnvelope::unwrap_from_header(&header, Some(&pass), None, None);
                spinner.finish_and_clear();

                match res {
                    Ok(k) => {
                        let name = ferroseal_core::format::unmask_sfx_filename(
                            &masked_filename,
                            &header.kdf_salt,
                        );
                        resolved = Some((k, name));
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

            match resolved {
                Some(r) => r,
                None => exit_with_error("Access Denied: Incorrect passkey.", is_interactive),
            }
        }
    };

    let pb = ProgressBar::new(container_bytes.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  {spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}) {msg}")
            .unwrap()
            .progress_chars("━╾─"),
    );
    pb.set_message("Decrypting payload...");

    let mut decrypted_payload = Vec::new();
    let reader = Cursor::new(&container_bytes);
    let mut progress_reader = pb.wrap_read(reader);

    if let Err(e) = SyncDecryptor::decrypt(&mut progress_reader, &mut decrypted_payload, &dek) {
        pb.finish_and_clear();
        exit_with_error(
            &format!("Decryption failed (integrity tag mismatch): {e}"),
            is_interactive,
        );
    }

    // Wipe encrypted container bytes from memory
    container_bytes.zeroize();

    pb.finish_and_clear();
    println!("  {} Passkey verified!", "✔".green().bold());
    println!(
        "  {} Launching {}...",
        "🚀".cyan().bold(),
        target_filename.bold()
    );
    println!();

    // 6. Write to isolated temporary execution sandbox
    let temp_dir = match tempfile::Builder::new().prefix("epkg_sfx_").tempdir() {
        Ok(d) => d,
        Err(e) => {
            exit_with_error(
                &format!("Failed to create sandbox directory: {e}"),
                is_interactive,
            );
        }
    };

    let target_path: PathBuf = temp_dir.path().join(&target_filename);
    let mut out_file = match File::create(&target_path) {
        Ok(f) => f,
        Err(e) => {
            exit_with_error(&format!("Failed to extract payload: {e}"), is_interactive);
        }
    };

    if let Err(e) = out_file.write_all(&decrypted_payload) {
        exit_with_error(&format!("Failed to write payload: {e}"), is_interactive);
    }
    let _ = out_file.flush();
    drop(out_file);

    // Immediately zeroize memory buffer in launcher RAM
    decrypted_payload.zeroize();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o700));
    }

    // 7. Execute the decrypted application with Kernel Job Object binding
    #[cfg(windows)]
    let job_guard = JobObjectGuard::new();

    let exit_code = match execute_target_process(
        &target_path,
        temp_dir.path(),
        &forwarded_args,
        #[cfg(windows)]
        job_guard.as_ref(),
    ) {
        Ok(code) => code,
        Err(e) => {
            eprintln!(
                "\n  {} Failed to start '{}':",
                "✖ Execution Error:".red().bold(),
                target_filename
            );
            eprintln!("    Reason: {e}");
            #[cfg(windows)]
            eprintln!("    Note: If this application requires Administrator rights, ensure you accept the UAC prompt.");
            secure_shred_file(&target_path);
            pause_if_interactive(is_interactive);
            std::process::exit(1);
        }
    };

    // 8. Secure shredding and sandbox cleanup
    secure_shred_file(&target_path);
    drop(temp_dir);

    if exit_code != 0 && is_interactive {
        eprintln!("\n  Application finished with exit code: {exit_code}");
        pause_if_interactive(is_interactive);
    }

    std::process::exit(exit_code);
}

#[cfg(windows)]
struct JobObjectGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl JobObjectGuard {
    fn new() -> Option<Self> {
        use windows_sys::Win32::System::JobObjects::*;
        // SAFETY: Win32 `CreateJobObjectW` accepts null security attributes and name pointers,
        // and `SetInformationJobObject` receives a valid pointer and byte size to our zero-initialized struct.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() || (handle as usize) == 0 {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let res = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if res == 0 {
                windows_sys::Win32::Foundation::CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
    }

    fn assign_process(&self, process_handle: windows_sys::Win32::Foundation::HANDLE) {
        if !self.handle.is_null() && !process_handle.is_null() && (process_handle as usize) != 0 {
            // SAFETY: Both `self.handle` (owned Job Object) and `process_handle` (spawned child process)
            // have been checked non-null and are valid Win32 handles for the duration of this call.
            unsafe {
                windows_sys::Win32::System::JobObjects::AssignProcessToJobObject(
                    self.handle,
                    process_handle,
                );
            }
        }
    }
}

#[cfg(windows)]
impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() && (self.handle as usize) != 0 {
            // SAFETY: `self.handle` is an owned non-null Win32 Job Object handle closed exactly once on drop.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

fn secure_shred_file(path: &Path) {
    if let Ok(mut f) = File::options().write(true).open(path) {
        if let Ok(meta) = f.metadata() {
            let len = meta.len() as usize;
            let zeros = vec![0u8; len.min(1024 * 1024)];
            let mut written = 0;
            while written < len {
                let to_write = (len - written).min(zeros.len());
                if f.write_all(&zeros[..to_write]).is_err() {
                    break;
                }
                written += to_write;
            }
            let _ = f.flush();
        }
    }
    let _ = std::fs::remove_file(path);
}

#[cfg(windows)]
fn execute_target_process(
    target_path: &Path,
    working_dir: &Path,
    args: &[String],
    job_guard: Option<&JobObjectGuard>,
) -> std::io::Result<i32> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };

    let spawn_shellexecute = |verb_str: &str| -> std::io::Result<i32> {
        let verb: Vec<u16> = std::ffi::OsStr::new(verb_str)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let file: Vec<u16> = target_path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let dir: Vec<u16> = working_dir
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let params_str = args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        let params: Vec<u16> = std::ffi::OsStr::new(&params_str)
            .encode_wide()
            .chain(Some(0))
            .collect();

        // SAFETY: `SHELLEXECUTEINFOW` is a C-compatible POD Win32 struct where all-zeroes is valid.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpDirectory = dir.as_ptr();
        if !args.is_empty() {
            info.lpParameters = params.as_ptr();
        }
        info.nShow = 1; // SW_SHOWNORMAL

        // SAFETY: All wide-string buffers (`verb`, `file`, `dir`, `params`) are NUL-terminated
        // and outlive the `ShellExecuteExW` call; `info.cbSize` is initialized accurately.
        let success = unsafe { ShellExecuteExW(&mut info) };
        if success == FALSE {
            return Err(std::io::Error::last_os_error());
        }

        if !info.hProcess.is_null() && (info.hProcess as usize) != 0 {
            if let Some(guard) = job_guard {
                guard.assign_process(info.hProcess);
            }
            // SAFETY: `info.hProcess` is a valid non-null process handle returned by `ShellExecuteExW`
            // with `SEE_MASK_NOCLOSEPROCESS`, so waiting, reading its exit code, and closing it once is safe.
            unsafe {
                WaitForSingleObject(info.hProcess, INFINITE);
                let mut code: u32 = 0;
                GetExitCodeProcess(info.hProcess, &mut code);
                CloseHandle(info.hProcess);
                Ok(code as i32)
            }
        } else {
            // Process launched in an elevated / separate shell context (success without waitable handle)
            std::thread::sleep(std::time::Duration::from_millis(500));
            Ok(0)
        }
    };

    // 1. Try standard Command spawn first
    match Command::new(target_path)
        .current_dir(working_dir)
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
    {
        Ok(mut child) => {
            if let Some(guard) = job_guard {
                guard.assign_process(child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE);
            }
            let status = child.wait()?;
            Ok(status.code().unwrap_or(0))
        }
        Err(e) if matches!(e.raw_os_error(), Some(740 | 4551 | 4556)) => {
            // Elevation required or SAC application control policy block -> Elevate via ShellExecuteExW with verb "runas"
            spawn_shellexecute("runas")
        }
        Err(_) => {
            // Fallback to ShellExecuteExW with "open" verb, or "runas" if blocked
            spawn_shellexecute("open").or_else(|_| spawn_shellexecute("runas"))
        }
    }
}

#[cfg(not(windows))]
fn execute_target_process(
    target_path: &Path,
    working_dir: &Path,
    args: &[String],
) -> std::io::Result<i32> {
    let mut child = Command::new(target_path)
        .current_dir(working_dir)
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()?;

    let status = child.wait()?;
    Ok(status.code().unwrap_or(0))
}

fn print_stub_info() {
    println!(
        "{}",
        "ferroseal-sfx: Self-Decrypting Executable Launcher Stub"
            .green()
            .bold()
    );
    println!(
        "This binary is an SFX stub. Use `ferroseal pack` to attach an encrypted application payload."
    );
}

#[cfg(windows)]
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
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

fn parse_passphrase_and_forward_args(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut pass = None;
    let mut forwarded = Vec::new();
    let mut i = 0;

    while i < args.len() {
        if (args[i] == "--sfx-passphrase" || args[i] == "-p") && i + 1 < args.len() {
            pass = Some(args[i + 1].clone());
            i += 2;
            continue;
        } else if let Some(stripped) = args[i].strip_prefix("--sfx-passphrase=") {
            pass = Some(stripped.to_string());
            i += 1;
            continue;
        } else if args[i] == "--sfx-passphrase-env" && i + 1 < args.len() {
            if let Ok(env_val) = std::env::var(&args[i + 1]) {
                pass = Some(env_val);
            }
            i += 2;
            continue;
        }
        forwarded.push(args[i].clone());
        i += 1;
    }

    (pass, forwarded)
}
