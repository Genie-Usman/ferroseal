//! Shared runtime for FerroSeal Self-Decrypting Executable (SFX) launchers.
//!
//! Handles SFX trailer discovery, bounds-checked payload loading, multi-recipient
//! DEK unwrapping (Passphrase, X25519, Hybrid ML-KEM-768), streaming authenticated
//! decryption into an isolated temporary sandbox, process execution with Windows
//! Job Object binding, and zero-footprint file shredding on exit.

use ferroseal_core::format::{find_sfx_trailer, unmask_sfx_filename, ContainerHeader};
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncDecryptor;
use ferroseal_crypto_agility::{parse_hybrid_secret_key, unwrap_from_header_with_hybrid};
use ferroseal_local_kms::{parse_secret_key, MultiRecipientEnvelope};
use std::fs::File;
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

/// Loaded and bounds-validated SFX payload embedded inside the current executable.
pub struct SfxPayload {
    /// Total executable size in bytes.
    pub file_len: u64,
    /// Encrypted container payload size in bytes.
    pub payload_len: u64,
    /// Masked 40-byte original filename from the 64-byte SFX trailer.
    pub masked_filename: [u8; 40],
    /// Parsed (unverified) container header for metadata display & key unwrapping.
    pub header: ContainerHeader,
    /// Raw encrypted `.epkg` container bytes held in zeroizing memory.
    pub container_bytes: Zeroizing<Vec<u8>>,
}

impl SfxPayload {
    /// Discover and load an embedded `.epkg` payload from the currently executing binary.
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

    /// Discover and load an embedded `.epkg` payload from a specific binary path.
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

        // Validate trailer bounds against actual executable size to prevent OOM DoS
        match payload_offset.checked_add(payload_len) {
            Some(end) if end <= file_len => {}
            _ => {
                return Err(
                    "Corrupted SFX trailer: payload bounds exceed executable size.".to_string(),
                );
            }
        }

        let payload_len_usize = usize::try_from(payload_len)
            .map_err(|_| "SFX payload exceeds addressable memory.".to_string())?;

        file.seek(SeekFrom::Start(payload_offset))
            .map_err(|e| format!("Failed to seek to payload: {e}"))?;

        let mut container_bytes = Zeroizing::new(vec![0u8; payload_len_usize]);
        file.read_exact(&mut container_bytes)
            .map_err(|e| format!("Failed to read payload: {e}"))?;

        let header = ContainerHeader::read_from(&mut Cursor::new(&*container_bytes), None)
            .map_err(|e| format!("Corrupted container header: {e}"))?;

        Ok(Some(Self {
            file_len,
            payload_len,
            masked_filename,
            header,
            container_bytes,
        }))
    }

    /// Unmask the original protected filename using the container KDF salt.
    #[must_use]
    pub fn target_filename(&self) -> String {
        let name = unmask_sfx_filename(&self.masked_filename, &self.header.kdf_salt);
        if name.trim().is_empty() {
            "payload.bin".to_string()
        } else {
            name
        }
    }

    /// Attempt to unwrap the container DEK using a passkey or private identity key
    /// (`epkg-sec:...` for X25519 or `epkg-pq-sec:...` for Hybrid ML-KEM-768).
    ///
    /// # Errors
    /// Returns an authentication failure message if credentials do not match any slot.
    pub fn unlock_dek(&self, credential: &str) -> Result<SecretKey, String> {
        let trimmed = credential.trim();
        if trimmed.starts_with("epkg-pq-sec:") {
            let pq_sk = parse_hybrid_secret_key(trimmed)
                .map_err(|e| format!("Invalid Hybrid PQ private key: {e}"))?;
            return unwrap_from_header_with_hybrid(&self.header, &pq_sk).map_err(|_| {
                "Access Denied: Private key does not match any Hybrid PQC slot.".into()
            });
        }
        if trimmed.starts_with("epkg-sec:") {
            let sk = parse_secret_key(trimmed)
                .map_err(|e| format!("Invalid X25519 private key: {e}"))?;
            return MultiRecipientEnvelope::unwrap_from_header(&self.header, None, Some(&sk), None)
                .map_err(|_| "Access Denied: Private key does not match any X25519 slot.".into());
        }

        MultiRecipientEnvelope::unwrap_from_header(&self.header, Some(credential), None, None)
            .map_err(|_| "Access Denied: Incorrect passkey or corrupted container.".into())
    }
}

struct ProgressReader<R, F> {
    inner: R,
    read_bytes: u64,
    total_bytes: u64,
    on_progress: F,
}

impl<R: Read, F: FnMut(u64, u64)> Read for ProgressReader<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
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
    /// Stream-decrypt an authenticated `.epkg` container directly into a fresh
    /// temporary sandbox file with progress updates.
    ///
    /// # Errors
    /// Returns an error message on authentication failure, tampering, or I/O error.
    pub fn decrypt_into_sandbox<F>(
        container_bytes: &[u8],
        dek: &SecretKey,
        target_filename: &str,
        on_progress: F,
    ) -> Result<Self, String>
    where
        F: FnMut(u64, u64),
    {
        let temp_dir = tempfile::Builder::new()
            .prefix("ferroseal_sfx_")
            .tempdir()
            .map_err(|e| format!("Failed to create sandbox directory: {e}"))?;

        // Sanitize filename to prevent directory traversal from untrusted trailers
        let safe_name = Path::new(target_filename)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("payload.bin");
        let target_path = temp_dir.path().join(safe_name);

        let out_file = File::create(&target_path)
            .map_err(|e| format!("Failed to create sandbox payload file: {e}"))?;
        let mut writer = BufWriter::new(out_file);

        let mut progress_reader = ProgressReader {
            inner: Cursor::new(container_bytes),
            read_bytes: 0,
            total_bytes: container_bytes.len() as u64,
            on_progress,
        };

        let dec_res = SyncDecryptor::decrypt(&mut progress_reader, &mut writer, dek);
        drop(writer);

        if let Err(e) = dec_res {
            secure_shred_file(&target_path);
            return Err(format!("Decryption failed (integrity tag mismatch): {e}"));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&target_path, std::fs::Permissions::from_mode(0o700));
        }

        Ok(Self {
            _temp_dir: temp_dir,
            target_path,
        })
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

/// Parse optional `--passphrase` / `-p` flag from launcher arguments and return remaining forwarded args.
#[must_use]
pub fn parse_passphrase_and_forward_args(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut pass = None;
    let mut forwarded = Vec::new();
    let mut i = 0;

    while i < args.len() {
        if (args[i] == "--passphrase" || args[i] == "-p") && i + 1 < args.len() {
            pass = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(val) = args[i].strip_prefix("--passphrase=") {
            pass = Some(val.to_string());
            i += 1;
        } else {
            forwarded.push(args[i].clone());
            i += 1;
        }
    }

    (pass, forwarded)
}

/// Overwrite a file with zeros and remove it from disk.
pub fn secure_shred_file(path: &Path) {
    if let Ok(mut f) = File::options().write(true).open(path) {
        if let Ok(meta) = f.metadata() {
            let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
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
        Err(e) if matches!(e.raw_os_error(), Some(740 | 4551 | 4556)) => {
            spawn_shellexecute("runas")
        }
        Err(_) => spawn_shellexecute("open").or_else(|_| spawn_shellexecute("runas")),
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
