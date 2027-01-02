//! Shared runtime for FerroSeal Self-Decrypting Executable (SFX) launchers.
//!
//! Handles SFX trailer discovery, `O(1)` constant-memory payload streaming,
//! multi-recipient DEK unwrapping (Passphrase, X25519, Hybrid ML-KEM-768),
//! streaming authenticated decryption into an isolated temporary sandbox,
//! process execution with Windows Job Object binding, and zero-footprint file
//! shredding on exit.

use ferroseal_core::crypto::derive_header_mac_key;
use ferroseal_core::format::{
    find_sfx_trailer, sanitize_sfx_filename, unmask_sfx_filename, ContainerHeader,
};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncDecryptor;
use ferroseal_crypto_agility::{parse_hybrid_secret_key, unwrap_from_header_with_hybrid};
use ferroseal_local_kms::{parse_secret_key, MultiRecipientEnvelope};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

/// Thread-safe positional reader over a bounded slice `[pos, end)` of a shared [`SfxPayload`].
///
/// Uses lock-free `pread` (`FileExt::read_at`) on Unix and a mutex-guarded seek/read on Windows
/// so concurrent `&SfxPayload` callers never race on the kernel's shared file offset.
struct PositionalSliceReader<'a> {
    #[cfg(unix)]
    file: &'a File,
    #[cfg(windows)]
    file: &'a Mutex<File>,
    pos: u64,
    end: u64,
}

impl Read for PositionalSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.end - self.pos;
        let max_len = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let slice = &mut buf[..max_len];

        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            self.file.read_at(slice, self.pos)?
        };
        #[cfg(windows)]
        let n = {
            let mut guard = self
                .file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.seek(SeekFrom::Start(self.pos))?;
            guard.read(slice)?
        };

        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

/// Authenticated header metadata key storing the full original SFX target filename.
pub const SFX_METADATA_FILENAME_KEY: &str = "sfx_filename";

/// Discovered and bounds-validated SFX payload embedded inside an executable.
///
/// Holds only the parsed header, retained open file handle (avoiding path-reopen TOCTOU),
/// and byte offsets — preserving `O(1)` streaming memory usage even for multi-GB payloads.
pub struct SfxPayload {
    /// Retained open handle to the executable containing the embedded `.epkg` container.
    #[cfg(unix)]
    exe_file: File,
    /// Retained open handle guarded by a mutex on Windows so concurrent reads never race kernel offsets.
    #[cfg(windows)]
    exe_file: Mutex<File>,
    /// Path to the executable containing the embedded `.epkg` container.
    pub exe_path: PathBuf,
    /// Total executable size in bytes.
    pub file_len: u64,
    /// Byte offset where the embedded `.epkg` container starts.
    pub payload_offset: u64,
    /// Encrypted container payload size in bytes.
    pub payload_len: u64,
    /// Masked 40-byte original filename from the 64-byte SFX trailer.
    pub masked_filename: [u8; 40],
    /// Parsed container header for metadata display & key unwrapping.
    pub header: ContainerHeader,
}

impl SfxPayload {
    /// Discover an embedded `.epkg` payload from the currently executing binary.
    ///
    /// Returns `Ok(None)` when running as an unpacked launcher stub.
    ///
    /// # Errors
    /// Returns an error string if the binary cannot be read or the trailer/header is malformed.
    pub fn load_from_current_exe() -> Result<Option<Self>, String> {
        let current_exe = std::env::current_exe()
            .map_err(|e| format!("Failed to locate current executable: {e}"))?;
        Self::load_from_path(&current_exe)
    }

    /// Discover an embedded `.epkg` payload from a specific binary path in `O(1)` memory.
    ///
    /// # Errors
    /// Returns an error string if the file cannot be read or trailer bounds/header are invalid.
    pub fn load_from_path(exe_path: &Path) -> Result<Option<Self>, String> {
        let mut file = File::open(exe_path)
            .map_err(|e| format!("Failed to open '{}': {e}", exe_path.display()))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("Failed to read metadata: {e}"))?
            .len();

        let Some((_trailer_offset, trailer)) = find_sfx_trailer(&mut file, file_len) else {
            return Ok(None);
        };

        let payload_offset_bytes: [u8; 8] = trailer[0..8]
            .try_into()
            .map_err(|_| "Corrupted SFX trailer: invalid payload offset.".to_string())?;
        let payload_len_bytes: [u8; 8] = trailer[8..16]
            .try_into()
            .map_err(|_| "Corrupted SFX trailer: invalid payload length.".to_string())?;

        let payload_offset = u64::from_le_bytes(payload_offset_bytes);
        let payload_len = u64::from_le_bytes(payload_len_bytes);
        let masked_filename: [u8; 40] = trailer[16..56].try_into().unwrap_or([0u8; 40]);

        // Validate trailer bounds against actual executable size
        match payload_offset.checked_add(payload_len) {
            Some(end) if payload_len > 0 && end <= file_len => {}
            _ => {
                return Err(
                    "Corrupted SFX trailer: payload bounds exceed executable size.".to_string(),
                );
            }
        }

        file.seek(SeekFrom::Start(payload_offset))
            .map_err(|e| format!("Failed to seek to payload: {e}"))?;

        let header = {
            let mut header_reader = BufReader::new((&file).take(payload_len));
            ContainerHeader::read_from(&mut header_reader, None)
                .map_err(|e| format!("Corrupted container header: {e}"))?
        };

        Ok(Some(Self {
            #[cfg(unix)]
            exe_file: file,
            #[cfg(windows)]
            exe_file: Mutex::new(file),
            exe_path: exe_path.to_path_buf(),
            file_len,
            payload_offset,
            payload_len,
            masked_filename,
            header,
        }))
    }

    /// Create an independent, race-free positional reader over the embedded `.epkg` container bytes.
    fn payload_reader(&self) -> PositionalSliceReader<'_> {
        PositionalSliceReader {
            file: &self.exe_file,
            pos: self.payload_offset,
            end: self.payload_offset.saturating_add(self.payload_len),
        }
    }

    /// Resolve the original protected filename, preferring authenticated header metadata
    /// (`sfx_filename`, covered by the Header-MAC) and falling back to the masked trailer.
    #[must_use]
    pub fn target_filename(&self) -> String {
        if let Some(auth_name) = self.header.get_custom_metadata(SFX_METADATA_FILENAME_KEY) {
            let safe = sanitize_sfx_filename(auth_name);
            if !safe.is_empty() {
                return safe;
            }
        }
        let name = unmask_sfx_filename(&self.masked_filename, &self.header.kdf_salt);
        sanitize_sfx_filename(&name)
    }

    /// Attempt to unwrap the container DEK using a passkey or private identity key
    /// (`epkg-sec:...` for X25519 or `epkg-pq-sec:...` for Hybrid ML-KEM-768),
    /// and immediately verify the container `Header-MAC` before returning the DEK.
    ///
    /// # Errors
    /// Returns an authentication failure message if credentials do not match any slot
    /// or the Header-MAC verification fails.
    pub fn unlock_dek(&self, credential: &str) -> Result<SecretKey, String> {
        let has_key_line = |prefix: &str| {
            credential.lines().any(|line| {
                let t = line.trim();
                !t.is_empty() && !t.starts_with('#') && t.starts_with(prefix)
            })
        };

        let dek = if has_key_line("epkg-pq-sec:") {
            let pq_sk = parse_hybrid_secret_key(credential)
                .map_err(|e| format!("Invalid Hybrid PQ private key: {e}"))?;
            unwrap_from_header_with_hybrid(&self.header, &pq_sk).map_err(|_| {
                "Access Denied: Private key does not match any Hybrid PQC slot.".to_string()
            })?
        } else if has_key_line("epkg-sec:") {
            let sk = parse_secret_key(credential)
                .map_err(|e| format!("Invalid X25519 private key: {e}"))?;
            MultiRecipientEnvelope::unwrap_from_header(&self.header, None, Some(&sk), None)
                .map_err(|_| {
                    "Access Denied: Private key does not match any X25519 slot.".to_string()
                })?
        } else {
            MultiRecipientEnvelope::unwrap_from_header(&self.header, Some(credential), None, None)
                .map_err(|_| {
                    "Access Denied: Incorrect passkey or corrupted container.".to_string()
                })?
        };

        // Fail closed immediately on tampered header / custom_metadata before callers
        // read `target_filename()` or create sandbox files.
        let mac_key = derive_header_mac_key(&dek);
        let mut verify_reader = BufReader::new(self.payload_reader());
        ContainerHeader::read_from(&mut verify_reader, Some(&mac_key)).map_err(|_| {
            "Access Denied: Container header authentication (Header-MAC) failed.".to_string()
        })?;

        Ok(dek)
    }
}

struct ProgressReader<'a, R, F> {
    inner: R,
    read_bytes: u64,
    total_bytes: u64,
    cancel_flag: Option<&'a AtomicBool>,
    on_progress: F,
}

impl<R: Read, F: FnMut(u64, u64)> Read for ProgressReader<'_, R, F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(flag) = self.cancel_flag {
            if flag.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("Operation cancelled by user"));
            }
        }
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.read_bytes = self.read_bytes.saturating_add(n as u64);
            (self.on_progress)(self.read_bytes, self.total_bytes);
        }
        Ok(n)
    }
}

/// Authenticated decrypted sandbox ready for execution.
///
/// Automatically zero-shreds the decrypted executable and deletes the temporary
/// sandbox directory when dropped.
pub struct EphemeralSandbox {
    _temp_dir: tempfile::TempDir,
    target_path: PathBuf,
}

impl EphemeralSandbox {
    /// Stream-decrypt an embedded `.epkg` container directly from disk into a fresh
    /// temporary sandbox file in `O(1)` constant memory with optional cancellation and progress updates.
    ///
    /// # Errors
    /// Returns an error message on authentication failure, tampering, cancellation, or I/O error.
    pub fn decrypt_from_payload_into_sandbox<F>(
        payload: &SfxPayload,
        dek: &SecretKey,
        target_filename: &str,
        cancel_flag: Option<&AtomicBool>,
        on_progress: F,
    ) -> Result<Self, String>
    where
        F: FnMut(u64, u64),
    {
        let bounded_reader = BufReader::new(payload.payload_reader());

        Self::decrypt_reader_into_sandbox(
            bounded_reader,
            payload.payload_len,
            dek,
            target_filename,
            cancel_flag,
            on_progress,
        )
    }

    /// Stream-decrypt from any `Read` source into an isolated temporary sandbox file.
    ///
    /// # Errors
    /// Returns an error message on authentication failure, tampering, cancellation, or I/O error.
    pub fn decrypt_reader_into_sandbox<R, F>(
        reader: R,
        total_bytes: u64,
        dek: &SecretKey,
        target_filename: &str,
        cancel_flag: Option<&AtomicBool>,
        on_progress: F,
    ) -> Result<Self, String>
    where
        R: Read,
        F: FnMut(u64, u64),
    {
        let temp_dir = tempfile::Builder::new()
            .prefix("ferroseal_sfx_")
            .tempdir()
            .map_err(|e| format!("Failed to create sandbox directory: {e}"))?;

        let safe_name = sanitize_sfx_filename(target_filename);
        let target_path = temp_dir.path().join(&safe_name);

        let out_file = {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&target_path)
                .map_err(|e| format!("Failed to create sandbox payload file: {e}"))?
        };
        let mut writer = BufWriter::new(out_file);

        let mut progress_reader = ProgressReader {
            inner: reader,
            read_bytes: 0,
            total_bytes,
            cancel_flag,
            on_progress,
        };

        let dec_res = SyncDecryptor::decrypt(&mut progress_reader, &mut writer, dek);
        drop(writer);

        if let Err(e) = dec_res {
            secure_shred_file(&target_path);
            if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Err("Decryption cancelled by user.".to_string());
            }
            return Err(format!("Decryption failed (integrity tag mismatch): {e}"));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to set sandbox executable permissions: {e}"))?;
        }

        Ok(Self {
            _temp_dir: temp_dir,
            target_path,
        })
    }

    /// Return the path to the decrypted payload inside the ephemeral sandbox.
    #[must_use]
    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    /// Execute the decrypted target executable, wait until it closes, and return its exit code.
    ///
    /// # Errors
    /// Returns an `std::io::Error` if the target process cannot be spawned.
    pub fn execute_and_wait(&self, forwarded_args: &[String]) -> std::io::Result<i32> {
        let working_dir = self.target_path.parent().unwrap_or_else(|| Path::new("."));

        #[cfg(windows)]
        let job_guard = JobObjectGuard::new();

        execute_target_process(
            &self.target_path,
            working_dir,
            forwarded_args,
            #[cfg(windows)]
            job_guard.as_ref(),
        )
    }
}

impl Drop for EphemeralSandbox {
    fn drop(&mut self) {
        secure_shred_file(&self.target_path);
    }
}

/// Parse optional `--ferroseal-passphrase` / `--passphrase` flags before an optional `--`
/// boundary (or fall back to `FERROSEAL_SFX_PASSPHRASE` / `FERROSEAL_SFX_KEY` env vars),
/// zeroizing secret CLI strings in-place and returning remaining forwarded args.
///
/// Short `-p` is intentionally NOT intercepted so wrapped CLI applications using `-p <port>`
/// receive their arguments untouched.
#[must_use]
pub fn parse_passphrase_and_forward_args(
    args: &mut [String],
) -> (Option<Zeroizing<String>>, Vec<String>) {
    let mut pass = None;
    let mut forwarded = Vec::new();
    let mut i = 0;

    while i < args.len() {
        if args[i] == "--" {
            // Everything after `--` belongs strictly to the wrapped application
            forwarded.extend(args[i + 1..].iter().cloned());
            break;
        }
        if (args[i] == "--ferroseal-passphrase" || args[i] == "--passphrase") && i + 1 < args.len()
        {
            pass = Some(Zeroizing::new(std::mem::take(&mut args[i + 1])));
            args[i].zeroize();
            i += 2;
        } else if let Some(val) = args[i]
            .strip_prefix("--ferroseal-passphrase=")
            .or_else(|| args[i].strip_prefix("--passphrase="))
        {
            pass = Some(Zeroizing::new(val.to_string()));
            args[i].zeroize();
            i += 1;
        } else {
            forwarded.push(args[i].clone());
            i += 1;
        }
    }

    if pass.is_none() {
        if let Ok(env_pass) = std::env::var("FERROSEAL_SFX_PASSPHRASE")
            .or_else(|_| std::env::var("FERROSEAL_SFX_KEY"))
        {
            if !env_pass.is_empty() {
                pass = Some(Zeroizing::new(env_pass));
            }
        }
    }

    (pass, forwarded)
}

/// Best-effort overwrite of a file with zeros + `sync_all()` before unlinking from disk.
pub fn secure_shred_file(path: &Path) {
    if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
        if let Ok(meta) = f.metadata() {
            let len: u64 = meta.len();
            let buf_len = usize::try_from(len.min(1024 * 1024)).unwrap_or(1024 * 1024);
            let zeros = vec![0u8; buf_len];
            let mut written: u64 = 0;
            while written < len {
                let remaining = len - written;
                let to_write = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(0);
                if to_write == 0 || f.write_all(&zeros[..to_write]).is_err() {
                    break;
                }
                written += to_write as u64;
            }
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
}

#[cfg(windows)]
struct JobObjectGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl JobObjectGuard {
    fn new() -> Option<Self> {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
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
                (&raw const info).cast(),
                u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                    .unwrap_or(0),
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

/// RAII guard that temporarily ignores `SIGINT` / `CTRL_C_EVENT` in the parent wrapper while
/// the child process runs, so pressing Ctrl+C terminates the child cleanly and allows
/// [`EphemeralSandbox::drop`] to shred the temporary decrypted payload before exit.
struct ParentCtrlCIgnoreGuard {
    #[cfg(unix)]
    prev_handler: libc::sighandler_t,
    #[cfg(windows)]
    installed: bool,
}

impl ParentCtrlCIgnoreGuard {
    fn enter() -> Self {
        #[cfg(unix)]
        {
            // SAFETY: Standard POSIX `signal(SIGINT, SIG_IGN)` saves previous disposition.
            let prev_handler = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
            Self { prev_handler }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            // SAFETY: Passing `None` with `1` (TRUE) instructs Windows to ignore Ctrl+C in this
            // parent wrapper process while child console processes still receive it normally.
            let ok = unsafe { SetConsoleCtrlHandler(None, 1) };
            Self { installed: ok != 0 }
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self {}
        }
    }
}

impl Drop for ParentCtrlCIgnoreGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: Restores the previous `SIGINT` disposition returned by `libc::signal`.
            unsafe {
                libc::signal(libc::SIGINT, self.prev_handler);
            }
        }
        #[cfg(windows)]
        if self.installed {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            // SAFETY: Restores default Ctrl+C handling in this process.
            unsafe {
                let _ = SetConsoleCtrlHandler(None, 0);
            }
        }
    }
}

#[cfg(windows)]
fn execute_target_process(
    target_path: &Path,
    working_dir: &Path,
    args: &[String],
    job_guard: Option<&JobObjectGuard>,
) -> std::io::Result<i32> {
    let _ctrl_c_guard = ParentCtrlCIgnoreGuard::enter();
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
        info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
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
        let success = unsafe { ShellExecuteExW(&raw mut info) };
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
                GetExitCodeProcess(info.hProcess, &raw mut code);
                CloseHandle(info.hProcess);
                #[allow(clippy::cast_possible_wrap)]
                let exit_code = code as i32;
                Ok(exit_code)
            }
        } else {
            std::thread::sleep(std::time::Duration::from_millis(500));
            Ok(0)
        }
    };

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
                guard.assign_process(
                    child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE
                );
            }
            let status = child.wait()?;
            Ok(status.code().unwrap_or(0))
        }
        // Elevation required (ERROR_ELEVATION_REQUIRED = 740) -> invoke UAC "runas" explicitly
        Err(e) if matches!(e.raw_os_error(), Some(740)) => spawn_shellexecute("runas"),
        // Non-PE documents/associations -> try ShellExecuteEx "open" without auto-escalating to Admin
        Err(e) if matches!(e.raw_os_error(), Some(193 | 216 | 1155)) => spawn_shellexecute("open"),
        Err(e) => Err(e),
    }
}

#[cfg(not(windows))]
fn execute_target_process(
    target_path: &Path,
    working_dir: &Path,
    args: &[String],
) -> std::io::Result<i32> {
    let _ctrl_c_guard = ParentCtrlCIgnoreGuard::enter();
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

#[cfg(test)]
mod tests {
    use super::*;
    use ferroseal_core::crypto::CipherSuite;
    use ferroseal_core::format::{mask_sfx_filename, DEFAULT_CHUNK_SIZE, SFX_MAGIC};
    use ferroseal_core::stream::SyncEncryptor;
    use ferroseal_crypto_agility::{format_hybrid_secret_key, wrap_dek_for_hybrid_slot, HybridKem};
    use ferroseal_local_kms::{format_secret_key, KmsProvider, PassphraseProvider};
    use std::io::Cursor;

    fn build_mock_sfx_file(
        path: &Path,
        plaintext: &[u8],
        original_filename: &str,
        passphrase: Option<&str>,
        x25519_pk: Option<&[u8; 32]>,
        hybrid_pk: Option<&ferroseal_crypto_agility::HybridPublicKey>,
    ) {
        let dek = SecretKey::generate();
        let mut recipients = Vec::new();
        let mut legacy_salt = [0x11u8; 16];
        let mut legacy_wrapped = Vec::new();

        if let Some(pass) = passphrase {
            let kms = PassphraseProvider::new_with_fresh_salt(pass, 1024, 1, 1).unwrap();
            legacy_salt = kms.salt;
            legacy_wrapped = kms.wrap_key(&dek).unwrap();
            let slot = MultiRecipientEnvelope::wrap_for_passphrase(&dek, pass, 1024, 1, 1).unwrap();
            recipients.push(slot);
        }
        if let Some(pk) = x25519_pk {
            recipients.push(MultiRecipientEnvelope::wrap_for_x25519(&dek, pk).unwrap());
        }
        if let Some(hpk) = hybrid_pk {
            recipients.push(wrap_dek_for_hybrid_slot(&dek, hpk).unwrap());
        }

        let mut header = ContainerHeader::new(
            CipherSuite::Aes256Gcm,
            DEFAULT_CHUNK_SIZE,
            legacy_wrapped,
            legacy_salt,
            1024,
            1,
            1,
        );
        header.recipients = recipients;
        header.set_custom_metadata(SFX_METADATA_FILENAME_KEY, original_filename);

        let stub = b"MOCK_NATIVE_STUB_BINARY_BYTES";
        let mut out = File::create(path).unwrap();
        out.write_all(stub).unwrap();

        let mut enc_buf = Vec::new();
        SyncEncryptor::encrypt(&mut Cursor::new(plaintext), &mut enc_buf, &dek, &mut header)
            .unwrap();
        out.write_all(&enc_buf).unwrap();

        let mut trailer = [0u8; 64];
        trailer[0..8].copy_from_slice(&(stub.len() as u64).to_le_bytes());
        trailer[8..16].copy_from_slice(&(enc_buf.len() as u64).to_le_bytes());
        trailer[16..56].copy_from_slice(&mask_sfx_filename(original_filename, &header.kdf_salt));
        trailer[56..64].copy_from_slice(SFX_MAGIC);
        out.write_all(&trailer).unwrap();
    }

    #[test]
    fn test_sfx_payload_load_unlock_stream_decrypt_and_shred() {
        let dir = tempfile::tempdir().unwrap();
        let sfx_path = dir.path().join("packed.exe");
        let plaintext = b"Secret application payload bytes 1234567890!";
        let long_name = "very_long_application_installer_filename_over_forty_chars_v2.exe";

        let (x_sk, x_pk) = MultiRecipientEnvelope::generate_x25519_keypair();
        let (h_pk, h_sk) = HybridKem::generate_keypair();

        build_mock_sfx_file(
            &sfx_path,
            plaintext,
            long_name,
            Some("correct-horse-battery"),
            Some(&x_pk),
            Some(&h_pk),
        );

        let payload = SfxPayload::load_from_path(&sfx_path).unwrap().unwrap();
        assert_eq!(payload.target_filename(), long_name);

        // Unlock via passphrase, X25519, Hybrid ML-KEM-768, AND multi-line commented identity file
        let dek_pass = payload.unlock_dek("correct-horse-battery").unwrap();
        let dek_x25519 = payload.unlock_dek(&format_secret_key(&x_sk)).unwrap();
        let dek_hybrid = payload
            .unlock_dek(&format_hybrid_secret_key(&h_sk))
            .unwrap();
        let commented_identity = format!(
            "# FerroSeal Identity File\n# Public Key: ...\n{}\n",
            format_hybrid_secret_key(&h_sk).as_str()
        );
        let dek_commented = payload.unlock_dek(&commented_identity).unwrap();
        assert_eq!(dek_pass, dek_x25519);
        assert_eq!(dek_pass, dek_hybrid);
        assert_eq!(dek_pass, dek_commented);
        assert!(payload.unlock_dek("wrong-pass").is_err());

        // Concurrent multi-threaded `&SfxPayload` access must never race kernel file offsets
        let payload_arc = std::sync::Arc::new(payload);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = std::sync::Arc::clone(&payload_arc);
                let expected = plaintext.to_vec();
                std::thread::spawn(move || {
                    let dek = p.unlock_dek("correct-horse-battery").unwrap();
                    let sb = EphemeralSandbox::decrypt_from_payload_into_sandbox(
                        &p,
                        &dek,
                        &p.target_filename(),
                        None,
                        |_, _| {},
                    )
                    .unwrap();
                    assert_eq!(std::fs::read(sb.target_path()).unwrap(), expected);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        // Stream decrypt in O(1) memory and verify shredding on drop
        let mut progress_calls = 0usize;
        let sandbox = EphemeralSandbox::decrypt_from_payload_into_sandbox(
            &payload_arc,
            &dek_pass,
            &payload_arc.target_filename(),
            None,
            |_, _| progress_calls += 1,
        )
        .unwrap();
        assert!(progress_calls > 0);
        let extracted_path = sandbox.target_path().to_path_buf();
        assert_eq!(std::fs::read(&extracted_path).unwrap(), plaintext);
        drop(sandbox);
        assert!(
            !extracted_path.exists(),
            "Sandbox file must be shredded on drop"
        );
    }

    #[test]
    fn test_sfx_cancellation_cleans_up_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let sfx_path = dir.path().join("cancel.exe");
        let plaintext = vec![0xABu8; 256 * 1024];
        build_mock_sfx_file(
            &sfx_path,
            &plaintext,
            "app.exe",
            Some("pass123"),
            None,
            None,
        );

        let payload = SfxPayload::load_from_path(&sfx_path).unwrap().unwrap();
        let dek = payload.unlock_dek("pass123").unwrap();
        let cancel = AtomicBool::new(true);

        let res = EphemeralSandbox::decrypt_from_payload_into_sandbox(
            &payload,
            &dek,
            "app.exe",
            Some(&cancel),
            |_, _| {},
        );
        assert!(res.is_err());
    }

    #[test]
    fn test_sfx_rejects_crafted_trailer_and_parses_args() {
        let dir = tempfile::tempdir().unwrap();
        let crafted = dir.path().join("crafted.exe");
        let mut bytes = vec![0u8; 128];
        let mut bad_trailer = [0u8; 64];
        bad_trailer[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        bad_trailer[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        bad_trailer[56..64].copy_from_slice(SFX_MAGIC);
        bytes.extend_from_slice(&bad_trailer);
        std::fs::write(&crafted, bytes).unwrap();

        assert!(SfxPayload::load_from_path(&crafted).unwrap().is_none());

        let mut args = vec![
            "--passphrase".to_string(),
            "secret".to_string(),
            "-p".to_string(),
            "8080".to_string(),
            "--".to_string(),
            "--passphrase".to_string(),
            "app-arg".to_string(),
        ];
        let (pass, fwd) = parse_passphrase_and_forward_args(&mut args);
        assert_eq!(pass.as_deref().map(String::as_str), Some("secret"));
        assert!(args[1].is_empty(), "secret arg must be zeroized/taken");
        assert_eq!(fwd, vec!["-p", "8080", "--passphrase", "app-arg"]);
    }
}
