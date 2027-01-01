//! Pack command: packages an application into a single standalone Self-Decrypting Executable (SFX).

use crate::cli::{CipherArg, PackArgs};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use ferroseal_core::crypto::CipherSuite;
use ferroseal_core::format::{ContainerHeader, DEFAULT_CHUNK_SIZE, SFX_MAGIC};
use ferroseal_core::hw::HardwareFeatures;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::SyncEncryptor;
use ferroseal_local_kms::{KmsProvider, PassphraseProvider};
use indicatif::{ProgressBar, ProgressStyle};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

/// Execute the pack subcommand.
pub fn execute(args: PackArgs, json_mode: bool, quiet_mode: bool) -> Result<()> {
    if !args.input.exists() {
        bail!("Input file '{:?}' not found", args.input);
    }

    // 1. Resolve cipher suite
    let cipher_suite = match args.cipher {
        CipherArg::Auto => HardwareFeatures::detect().recommended_cipher(),
        CipherArg::Aes256Gcm => CipherSuite::Aes256Gcm,
        CipherArg::ChaCha20Poly1305 => CipherSuite::ChaCha20Poly1305,
    };

    // 2. Resolve Passphrase
    let passphrase =
        resolve_passphrase(args.passphrase.as_deref(), args.passphrase_env.as_deref())?;

    // 3. Encrypt target input into an in-memory .epkg container with progress bar
    let in_file = File::open(&args.input)
        .with_context(|| format!("Failed to open input file: {:?}", args.input))?;
    let in_len = in_file.metadata().map(|m| m.len()).unwrap_or(0);

    let pb = if quiet_mode || json_mode {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(in_len);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, eta {eta}) {msg}")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb.set_message("Encrypting payload...");
        pb
    };

    let dek = SecretKey::generate();
    let kms_provider = PassphraseProvider::new_with_fresh_salt(
        &passphrase,
        args.kdf_memory_kib,
        args.kdf_iterations,
        args.kdf_parallelism,
    )
    .context("Failed to initialize Argon2id KDF provider")?;

    let wrapped_dek = kms_provider
        .wrap_key(&dek)
        .context("Failed to wrap DEK under derived KEK")?;

    let mut header = ContainerHeader::new(
        cipher_suite,
        DEFAULT_CHUNK_SIZE,
        wrapped_dek,
        kms_provider.salt,
        args.kdf_memory_kib,
        args.kdf_iterations,
        args.kdf_parallelism,
    );

    let compression = match args.compress {
        crate::cli::CompressArg::None => ferroseal_core::compress::CompressionAlgorithm::None,
        crate::cli::CompressArg::Zstd => ferroseal_core::compress::CompressionAlgorithm::Zstd,
    };
    header.set_compression(compression, args.compress_level);

    for tag in &args.tags {
        if let Some((k, v)) = tag.split_once('=') {
            header.set_custom_metadata(k.trim(), v.trim());
        } else {
            header.set_custom_metadata(tag.trim(), "true");
        }
    }

    // Check if Inno Setup wrapper mode was requested
    if args.inno {
        return execute_inno_pack(
            &args,
            in_file,
            in_len,
            &passphrase,
            &dek,
            &mut header,
            json_mode,
            quiet_mode,
        );
    }

    // 4. Locate SFX Stub Binary
    let stub_bytes = resolve_stub_bytes(args.stub.as_deref())?;
    let stub_len = stub_bytes.len() as u64;

    // 5. Setup output destination
    let output_path = args.output.unwrap_or_else(|| {
        let stem = args.input.file_stem().unwrap_or_default().to_string_lossy();
        #[cfg(windows)]
        let ext = "exe";
        #[cfg(not(windows))]
        let ext = "bin";
        PathBuf::from(format!("{stem}_protected.{ext}"))
    });

    let out_file = File::create(&output_path)
        .with_context(|| format!("Failed to create output file: {:?}", output_path))?;
    let mut out_writer = BufWriter::new(out_file);

    // 6. Write Canonical Untampered Stub
    out_writer
        .write_all(&stub_bytes)
        .context("Failed to write SFX launcher stub")?;

    // 7. Stream Encrypt payload directly into output file (Constant Memory O(1))
    let parallel_cfg = args
        .threads
        .map(|t| ferroseal_core::stream::ParallelConfig {
            num_workers: t,
            channel_capacity: t * 2,
        });

    let reader = BufReader::new(in_file);
    let mut progress_reader = pb.wrap_read(reader);

    if args.threads == Some(1) {
        SyncEncryptor::encrypt(&mut progress_reader, &mut out_writer, &dek, &mut header)
    } else {
        ferroseal_core::stream::ParallelStreamEncryptor::encrypt(
            &mut progress_reader,
            &mut out_writer,
            &dek,
            &mut header,
            parallel_cfg,
        )
    }
    .context("Payload encryption failed")?;

    out_writer.flush()?;

    let current_len = out_writer
        .get_ref()
        .metadata()
        .map(|m| m.len())
        .unwrap_or(0);
    let payload_len = current_len.saturating_sub(stub_len);

    // 8. Build and write 64-Byte SFX Trailer
    let original_filename = args
        .input
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "payload.exe".to_string());

    let mut trailer = [0u8; 64];
    trailer[0..8].copy_from_slice(&stub_len.to_le_bytes());
    trailer[8..16].copy_from_slice(&payload_len.to_le_bytes());

    let masked_name =
        ferroseal_core::format::mask_sfx_filename(&original_filename, &kms_provider.salt);
    trailer[16..56].copy_from_slice(&masked_name);
    trailer[56..64].copy_from_slice(SFX_MAGIC);

    out_writer.write_all(&trailer)?;
    out_writer.flush()?;
    drop(out_writer);

    pb.finish_and_clear();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&output_path, std::fs::Permissions::from_mode(0o755));
    }

    let total_sfx_size = stub_len + payload_len + 64;

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "pack_sfx",
            "input": args.input.display().to_string(),
            "output": output_path.display().to_string(),
            "payload_size": payload_len,
            "sfx_size": total_sfx_size,
            "cipher_suite": format!("{:?}", cipher_suite),
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Self-Decrypting Executable created: {} ({:.2} MB)",
            "✔".green().bold(),
            output_path.display().to_string().bold(),
            total_sfx_size as f64 / (1024.0 * 1024.0)
        );
        println!(
            "  Target payload '{}' is protected with {:?} + Argon2id.",
            original_filename.cyan(),
            cipher_suite
        );
    }

    Ok(())
}

fn resolve_stub_bytes(custom_stub: Option<&Path>) -> Result<Vec<u8>> {
    if let Some(path) = custom_stub {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Failed to read custom SFX stub from {:?}", path))?;
        return Ok(bytes);
    }

    // Attempt to locate ferroseal-sfx executable next to current binary or in target dirs
    let mut candidates = Vec::new();

    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            #[cfg(windows)]
            candidates.push(dir.join("ferroseal-sfx.exe"));
            #[cfg(not(windows))]
            candidates.push(dir.join("ferroseal-sfx"));
        }
    }

    #[cfg(windows)]
    {
        candidates.push(PathBuf::from("target/release/ferroseal-sfx.exe"));
        candidates.push(PathBuf::from("target/debug/ferroseal-sfx.exe"));
        candidates.push(PathBuf::from("../target/release/ferroseal-sfx.exe"));
        candidates.push(PathBuf::from("../target/debug/ferroseal-sfx.exe"));
    }
    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("target/release/ferroseal-sfx"));
        candidates.push(PathBuf::from("target/debug/ferroseal-sfx"));
        candidates.push(PathBuf::from("../target/release/ferroseal-sfx"));
        candidates.push(PathBuf::from("../target/debug/ferroseal-sfx"));
    }

    for candidate in candidates {
        if candidate.exists() {
            if let Ok(bytes) = std::fs::read(&candidate) {
                return Ok(bytes);
            }
        }
    }

    bail!("Could not locate 'ferroseal-sfx' launcher stub binary. Build it first with `cargo build -p ferroseal-sfx` or pass --stub <path>.")
}

fn resolve_passphrase(passphrase_arg: Option<&str>, env_var_arg: Option<&str>) -> Result<String> {
    if let Some(pass) = passphrase_arg {
        return Ok(pass.to_string());
    }

    if let Some(var_name) = env_var_arg {
        let val = std::env::var(var_name)
            .with_context(|| format!("Environment variable '{var_name}' not found"))?;
        return Ok(val);
    }

    if std::io::stdin().is_terminal() {
        let prompt_pass = rpassword::prompt_password("Enter encryption passkey for SFX: ")
            .context("Failed to read passkey from terminal")?;
        if prompt_pass.is_empty() {
            bail!("Passkey cannot be empty");
        }
        let confirm_pass = rpassword::prompt_password("Confirm encryption passkey: ")
            .context("Failed to read passkey confirmation")?;
        if prompt_pass != confirm_pass {
            bail!("Passkey confirmation does not match");
        }
        return Ok(prompt_pass);
    }

    bail!("Passkey required. Specify --passphrase or --passphrase-env.")
}

trait IsTerminalCheck {
    fn is_terminal(&self) -> bool;
}

impl IsTerminalCheck for std::io::Stdin {
    fn is_terminal(&self) -> bool {
        std::io::IsTerminal::is_terminal(self)
    }
}

/// Locate Inno Setup Compiler (`ISCC.exe`) on the host system.
fn find_iscc_compiler() -> Option<PathBuf> {
    let candidates = [
        "C:\\Program Files (x86)\\Inno Setup 6\\ISCC.exe",
        "C:\\Program Files\\Inno Setup 6\\ISCC.exe",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local_app_data).join("Programs\\Inno Setup 6\\ISCC.exe");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Package an application into an Inno Setup single-file installer wrapper.
#[allow(clippy::too_many_arguments)]
fn execute_inno_pack(
    args: &PackArgs,
    in_file: File,
    in_len: u64,
    _passphrase: &str,
    dek: &SecretKey,
    header: &mut ContainerHeader,
    json_mode: bool,
    quiet_mode: bool,
) -> Result<()> {
    let iscc_path = find_iscc_compiler().ok_or_else(|| {
        anyhow::anyhow!("Inno Setup Compiler (ISCC.exe) not found. Install it with 'winget install JRSoftware.InnoSetup' or omit --inno.")
    })?;

    let temp_dir = tempfile::Builder::new()
        .prefix("epkg_inno_build_")
        .tempdir()
        .context("Failed to create temporary build directory for Inno Setup")?;

    let pb = if quiet_mode || json_mode {
        ProgressBar::hidden()
    } else {
        let pb = ProgressBar::new(in_len);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}) {msg}")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb.set_message("Encrypting container for Inno Setup wrapper...");
        pb
    };

    // 1. Encrypt payload to temp container
    let temp_epkg_path = temp_dir.path().join("payload.epkg");
    let epkg_file = File::create(&temp_epkg_path)?;
    let mut epkg_writer = BufWriter::new(epkg_file);

    let reader = BufReader::new(in_file);
    let mut progress_reader = pb.wrap_read(reader);

    let parallel_cfg = args
        .threads
        .map(|t| ferroseal_core::stream::ParallelConfig {
            num_workers: t,
            channel_capacity: t * 2,
        });

    if args.threads == Some(1) {
        SyncEncryptor::encrypt(&mut progress_reader, &mut epkg_writer, dek, header)
    } else {
        ferroseal_core::stream::ParallelStreamEncryptor::encrypt(
            &mut progress_reader,
            &mut epkg_writer,
            dek,
            header,
            parallel_cfg,
        )
    }
    .context("Inno payload encryption failed")?;

    epkg_writer.flush()?;
    drop(epkg_writer);
    pb.finish_and_clear();

    // 2. Locate epkg.exe to embed
    let epkg_cli_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ferroseal.exe"));

    // 3. Resolve destination output path
    let output_path = args.output.clone().unwrap_or_else(|| {
        let stem = args.input.file_stem().unwrap_or_default().to_string_lossy();
        PathBuf::from(format!("{stem}_Inno_Protected.exe"))
    });

    let app_name = args
        .input
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let target_filename = args
        .input
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let raw_out_dir = output_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("."));

    let out_dir_str = raw_out_dir.display().to_string();
    let out_dir = out_dir_str.strip_prefix(r"\\?\").unwrap_or(&out_dir_str);

    let out_filename = output_path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let epkg_cli_str = epkg_cli_exe.display().to_string();
    let epkg_cli = epkg_cli_str.strip_prefix(r"\\?\").unwrap_or(&epkg_cli_str);

    let epkg_payload_str = temp_epkg_path.display().to_string();
    let epkg_payload = epkg_payload_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&epkg_payload_str);

    // 4. Generate .iss script
    let iss_script = format!(
        r#"; Streamlined Single-Prompt Inno Setup Distribution Script (64-Bit + Zero Terminal)
#define MyAppName "{app_name}"
#define MyAppVersion "1.0.0.0"
#define MyAppPublisher "{app_name} Software LLC"
#define MyAppExeName "{target_filename}"

[Setup]
AppId={{{{E68B52D1-7A39-44F2-B2A8-3E8C9469FA71}}}}
AppName={{#MyAppName}}
AppVersion={{#MyAppVersion}}
AppPublisher={{#MyAppPublisher}}
AppCopyright=Copyright (C) 2026 {{#MyAppPublisher}}
VersionInfoVersion={{#MyAppVersion}}
VersionInfoCompany={{#MyAppPublisher}}
VersionInfoDescription={{#MyAppName}} Application Launcher
VersionInfoProductName={{#MyAppName}}
VersionInfoProductVersion={{#MyAppVersion}}
DefaultDirName={{localappdata}}\\{{#MyAppName}}
DirExistsWarning=no
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableFinishedPage=yes
DisableWelcomePage=yes
PrivilegesRequired=lowest
OutputDir={out_dir}
OutputBaseFilename={out_filename}
Compression=lzma/max
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=no
Uninstallable=no
CreateUninstallRegKey=no
UpdateUninstallLogAppName=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "{epkg_cli}"; DestDir: "{{tmp}}"; DestName: "epkg.exe"; Flags: deleteafterinstall ignoreversion
Source: "{epkg_payload}"; DestDir: "{{tmp}}"; DestName: "payload.epkg"; Flags: deleteafterinstall ignoreversion

[Code]
const
  CREATE_NO_WINDOW = $08000000;
  STARTF_USESHOWWINDOW = $00000001;
  WAIT_TIMEOUT = $00000102;
  PM_REMOVE = 1;

type
  TProcessInformation = record
    hProcess: THandle;
    hThread: THandle;
    dwProcessId: DWORD;
    dwThreadId: DWORD;
  end;

  TStartupInfo = record
    cb: DWORD;
    lpReserved: String;
    lpDesktop: String;
    lpTitle: String;
    dwX: DWORD;
    dwY: DWORD;
    dwXSize: DWORD;
    dwYSize: DWORD;
    dwXCountChars: DWORD;
    dwYCountChars: DWORD;
    dwFillAttribute: DWORD;
    dwFlags: DWORD;
    wShowWindow: Word;
    cbReserved2: Word;
    lpReserved2: Cardinal;
    hStdInput: THandle;
    hStdOutput: THandle;
    hStdError: THandle;
  end;

  TMsg = record
    hwnd: THandle;
    message: Cardinal;
    wParam: LongInt;
    lParam: LongInt;
    time: DWORD;
    pt: TPoint;
  end;

function CreateProcess(
  lpApplicationName: String;
  lpCommandLine: String;
  lpProcessAttributes: Cardinal;
  lpThreadAttributes: Cardinal;
  bInheritHandles: Boolean;
  dwCreationFlags: Cardinal;
  lpEnvironment: Cardinal;
  lpCurrentDirectory: String;
  const lpStartupInfo: TStartupInfo;
  var lpProcessInformation: TProcessInformation
): Boolean;
external 'CreateProcessW@kernel32.dll stdcall';

function WaitForSingleObject(hHandle: THandle; dwMilliseconds: DWORD): DWORD;
external 'WaitForSingleObject@kernel32.dll stdcall';

function GetExitCodeProcess(hProcess: THandle; var lpExitCode: DWORD): Boolean;
external 'GetExitCodeProcess@kernel32.dll stdcall';

function CloseHandle(hObject: THandle): Boolean;
external 'CloseHandle@kernel32.dll stdcall';

function SetEnvironmentVariable(lpName, lpValue: String): Boolean;
external 'SetEnvironmentVariableW@kernel32.dll stdcall';

function PeekMessage(var lpMsg: TMsg; hWnd: THandle; wMsgFilterMin, wMsgFilterMax, wRemoveMsg: Cardinal): Boolean;
external 'PeekMessageW@user32.dll stdcall';

function TranslateMessage(const lpMsg: TMsg): Boolean;
external 'TranslateMessage@user32.dll stdcall';

function DispatchMessage(const lpMsg: TMsg): LongInt;
external 'DispatchMessageW@user32.dll stdcall';

procedure PumpMessages;
var
  Msg: TMsg;
begin
  while PeekMessage(Msg, 0, 0, 0, PM_REMOVE) do
  begin
    TranslateMessage(Msg);
    DispatchMessage(Msg);
  end;
end;

var
  PasswordPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  PasswordPage := CreateInputQueryPage(
    wpWelcome,
    '{{#MyAppName}} - Passkey Verification',
    'Enter Passkey',
    'Please enter the decryption passkey to unlock and launch {{#MyAppName}}:'
  );
  PasswordPage.Add('Passkey:', True);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Passkey: String;
begin
  Result := True;
  if CurPageID = PasswordPage.ID then
  begin
    Passkey := PasswordPage.Values[0];
    if Passkey = '' then
    begin
      MsgBox('Passkey cannot be empty. Please enter your passkey.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function ExecHiddenNonBlocking(const ExePath, CmdParams, WorkDir: String; var ExitCode: DWORD): Boolean;
var
  SI: TStartupInfo;
  PI: TProcessInformation;
  CmdLine: String;
  WaitResult: DWORD;
begin
  Result := False;
  ExitCode := 1;
  
  SI.cb := SizeOf(SI);
  SI.dwFlags := STARTF_USESHOWWINDOW;
  SI.wShowWindow := SW_HIDE;
  
  CmdLine := '"' + ExePath + '" ' + CmdParams;
  
  if CreateProcess('', CmdLine, 0, 0, False, CREATE_NO_WINDOW, 0, WorkDir, SI, PI) then
  begin
    // Pump messages while waiting to keep UI completely responsive and never frozen
    repeat
      WaitResult := WaitForSingleObject(PI.hProcess, 30);
      PumpMessages;
      WizardForm.Refresh;
    until WaitResult <> WAIT_TIMEOUT;

    GetExitCodeProcess(PI.hProcess, ExitCode);
    CloseHandle(PI.hProcess);
    CloseHandle(PI.hThread);
    Result := (ExitCode = 0);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ExitCode: DWORD;
  LaunchCode: Integer;
  EpkgPath, EpkgContainer, TargetExe, TargetDir, Passkey, Params: String;
begin
  if CurStep = ssPostInstall then
  begin
    TargetDir := ExpandConstant('{{app}}');
    ForceDirectories(TargetDir);
    EpkgPath := ExpandConstant('{{tmp}}\\epkg.exe');
    EpkgContainer := ExpandConstant('{{tmp}}\\payload.epkg');
    TargetExe := ExpandConstant('{{app}}\\{{#MyAppExeName}}');
    Passkey := PasswordPage.Values[0];

    WizardForm.StatusLabel.Caption := 'Decrypting application payload...';
    PumpMessages;
    WizardForm.Refresh;

    Params := 'decrypt "' + EpkgContainer + '" "' + TargetExe + '" --passphrase-env FERROSEAL_SFX_PASS --quiet';

    // Pass passphrase via process environment instead of CLI arguments (prevents command injection & argv exposure)
    SetEnvironmentVariable('FERROSEAL_SFX_PASS', Passkey);
    // Execute silent non-blocking decryption
    if ExecHiddenNonBlocking(EpkgPath, Params, TargetDir, ExitCode) then
    begin
      SetEnvironmentVariable('FERROSEAL_SFX_PASS', '');
      if (ExitCode = 0) and FileExists(TargetExe) then
      begin
        DeleteFile(EpkgContainer);
        // Direct launch of application
        ShellExec('open', TargetExe, '', TargetDir, SW_SHOWNORMAL, ewNoWait, LaunchCode);
      end
      else
      begin
        MsgBox('Authentication Failed: Incorrect passkey provided.', mbCriticalError, MB_OK);
      end;
    end
    else
    begin
      MsgBox('Authentication Failed: Incorrect passkey provided.', mbCriticalError, MB_OK);
    end;
  end;
end;
"#,
        app_name = app_name,
        out_dir = out_dir,
        out_filename = out_filename,
        epkg_cli = epkg_cli,
        epkg_payload = epkg_payload,
        target_filename = target_filename,
    );

    let iss_file_path = temp_dir.path().join("installer.iss");
    std::fs::write(&iss_file_path, iss_script)?;

    // 5. Invoke ISCC compiler
    let mut iscc_cmd = std::process::Command::new(&iscc_path);
    iscc_cmd.arg(&iss_file_path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        iscc_cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let output = iscc_cmd
        .output()
        .with_context(|| format!("Failed to execute Inno Setup compiler: {:?}", iscc_path))?;

    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr);
        let out_msg = String::from_utf8_lossy(&output.stdout);
        bail!("Inno Setup compilation failed: {err_msg} {out_msg}");
    }

    if json_mode {
        let json_result = serde_json::json!({
            "status": "success",
            "operation": "pack_inno",
            "input_file": args.input.display().to_string(),
            "output_file": output_path.display().to_string(),
            "cipher_suite": format!("{:?}", header.cipher_suite),
            "custom_metadata": header.custom_metadata,
            "wrapper": "InnoSetup",
        });
        println!("{json_result}");
    } else if !quiet_mode {
        println!(
            "{} Inno Setup Self-Decrypting Executable created: {} ({:.2} MB)",
            "✔".green().bold(),
            output_path.display().to_string().bold(),
            std::fs::metadata(&output_path)
                .map(|m| m.len())
                .unwrap_or(0) as f64
                / (1024.0 * 1024.0)
        );
        println!(
            "  Target payload '{}' is protected with {:?} + Argon2id.",
            target_filename.green(),
            header.cipher_suite
        );
    }

    Ok(())
}
