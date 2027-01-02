//! `ferroseal-ffi`: Stable C-ABI Export Layer & Cross-Language Bindings.
//!
//! Provides a minimal, ABI-stable C interface with opaque pointers, integer error codes,
//! thread-local error messaging, panic guards across `extern "C"`, and strict memory
//! zeroization contracts.

#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod buffer;
pub mod error;
pub mod types;

pub use buffer::{epkg_free_buffer, epkg_zeroize_buffer};
pub use error::epkg_last_error_message;
use error::{catch_ffi_error, clear_last_error, set_last_error};
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
use ferroseal_local_kms::{
    ContainerRotator, KeyfileProvider, PassphraseProvider, DEFAULT_ITERATIONS, DEFAULT_MEMORY_KIB,
    DEFAULT_PARALLELISM,
};
use std::ffi::CStr;
use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, Seek, SeekFrom, Write};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
pub use types::{EpkgCipherSuite, EpkgErrorCode, EpkgKeyProvider, EpkgPackageArchive};
use zeroize::Zeroizing;

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if !a.exists() || !b.exists() {
        return false;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            if ma.dev() == mb.dev() && ma.ino() == mb.ino() {
                return true;
            }
        }
    }
    false
}

fn create_sibling_temp(out_path: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    let dest_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::NamedTempFile::new_in(dest_parent)
}

/// Create a local Passphrase Provider (Argon2id KEK derivation).
///
/// If `salt_ptr` is NULL, a fresh random 16-byte salt is generated and optionally written to `salt_out`.
/// If `memory_kib`, `iterations`, or `parallelism` are 0, secure defaults (64MB, 3 iterations, 4 lanes) are used.
///
/// # Safety
/// `passphrase` must be a valid null-terminated C string. `out_provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_passphrase_provider_create(
    passphrase: *const c_char,
    salt_ptr: *const u8,
    salt_out: *mut u8,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    out_provider: *mut *mut EpkgKeyProvider,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if passphrase.is_null() || out_provider.is_null() {
            set_last_error("Null pointer argument supplied to epkg_passphrase_provider_create");
            return EpkgErrorCode::ErrNullPointer;
        }

        let c_pass = match CStr::from_ptr(passphrase).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 passphrase: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let mem = if memory_kib == 0 {
            DEFAULT_MEMORY_KIB
        } else {
            memory_kib
        };
        let iter = if iterations == 0 {
            DEFAULT_ITERATIONS
        } else {
            iterations
        };
        let par = if parallelism == 0 {
            DEFAULT_PARALLELISM
        } else {
            parallelism
        };

        let provider_res = if salt_ptr.is_null() {
            PassphraseProvider::new_with_fresh_salt(c_pass, mem, iter, par)
        } else {
            let mut salt_arr = [0u8; 16];
            std::ptr::copy_nonoverlapping(salt_ptr, salt_arr.as_mut_ptr(), 16);
            PassphraseProvider::new(c_pass, salt_arr, mem, iter, par)
        };

        let provider = match provider_res {
            Ok(p) => p,
            Err(e) => {
                set_last_error(format!("Failed to create PassphraseProvider: {e}"));
                return EpkgErrorCode::ErrCrypto;
            }
        };

        if !salt_out.is_null() {
            std::ptr::copy_nonoverlapping(provider.salt.as_ptr(), salt_out, 16);
        }

        let boxed = Box::new(EpkgKeyProvider::with_passphrase(Box::new(provider), c_pass));
        *out_provider = Box::into_raw(boxed);

        EpkgErrorCode::Ok
    })
}

/// Generate a new 256-bit random keyfile and return an `EpkgKeyProvider`.
///
/// # Safety
/// `path` must be a valid null-terminated C string. `out_provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_keyfile_provider_generate(
    path: *const c_char,
    out_provider: *mut *mut EpkgKeyProvider,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if path.is_null() || out_provider.is_null() {
            set_last_error("Null pointer argument supplied to epkg_keyfile_provider_generate");
            return EpkgErrorCode::ErrNullPointer;
        }

        let c_path = match CStr::from_ptr(path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 file path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        match KeyfileProvider::generate(c_path) {
            Ok(provider) => {
                let boxed = Box::new(EpkgKeyProvider::new(Box::new(provider)));
                *out_provider = Box::into_raw(boxed);
                EpkgErrorCode::Ok
            }
            Err(e) => {
                set_last_error(format!("Failed to generate keyfile at '{c_path}': {e}"));
                EpkgErrorCode::ErrIo
            }
        }
    })
}

/// Load an existing 256-bit keyfile and return an `EpkgKeyProvider`.
///
/// # Safety
/// `path` must be a valid null-terminated C string. `out_provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_keyfile_provider_load(
    path: *const c_char,
    out_provider: *mut *mut EpkgKeyProvider,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if path.is_null() || out_provider.is_null() {
            set_last_error("Null pointer argument supplied to epkg_keyfile_provider_load");
            return EpkgErrorCode::ErrNullPointer;
        }

        let c_path = match CStr::from_ptr(path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 file path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        match KeyfileProvider::load(c_path, false) {
            Ok(provider) => {
                let boxed = Box::new(EpkgKeyProvider::new(Box::new(provider)));
                *out_provider = Box::into_raw(boxed);
                EpkgErrorCode::Ok
            }
            Err(e) => {
                set_last_error(format!("Failed to load keyfile at '{c_path}': {e}"));
                EpkgErrorCode::ErrIo
            }
        }
    })
}

/// Free an opaque `EpkgKeyProvider` handle allocated by this library.
///
/// # Safety
/// `provider` must be a valid pointer returned by an `epkg_*_provider_*` function.
#[no_mangle]
pub unsafe extern "C" fn epkg_provider_free(provider: *mut EpkgKeyProvider) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !provider.is_null() {
            let _ = Box::from_raw(provider);
        }
    }));
}

/// Encrypt an in-memory buffer into a `.epkg` container format buffer.
///
/// `cipher_suite` uses the `EpkgCipherSuite` C enum values (`1 = Aes256Gcm`, `2 = ChaCha20Poly1305`)
/// passed as an `i32` so invalid foreign values return `ErrInvalidParam` instead of Rust UB.
/// The output buffer is dynamically allocated by Rust; callers must release it via `epkg_free_buffer`.
///
/// # Safety
/// `input_ptr` must point to `input_len` valid bytes. `provider`, `out_buf_ptr`, and `out_buf_len` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_encrypt_buffer(
    input_ptr: *const u8,
    input_len: usize,
    provider: *const EpkgKeyProvider,
    cipher_suite: i32,
    chunk_size: u32,
    out_buf_ptr: *mut *mut u8,
    out_buf_len: *mut usize,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if (input_ptr.is_null() && input_len > 0)
            || provider.is_null()
            || out_buf_ptr.is_null()
            || out_buf_len.is_null()
        {
            set_last_error("Null pointer argument supplied to epkg_encrypt_buffer");
            return EpkgErrorCode::ErrNullPointer;
        }
        if input_len > isize::MAX as usize {
            set_last_error("Input buffer length exceeds isize::MAX");
            return EpkgErrorCode::ErrInvalidParam;
        }

        let Ok(suite) = EpkgCipherSuite::try_from(cipher_suite) else {
            set_last_error(format!("Invalid cipher suite code: {cipher_suite}"));
            return EpkgErrorCode::ErrInvalidParam;
        };

        let input_slice = if input_len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(input_ptr, input_len)
        };
        let kms = &(*provider).inner;

        let dek = SecretKey::generate();
        let wrapped_dek = match kms.wrap_key(&dek) {
            Ok(w) => w,
            Err(e) => {
                set_last_error(format!("Key wrapping failed: {e}"));
                return EpkgErrorCode::ErrCrypto;
            }
        };

        let actual_chunk_size = if chunk_size == 0 {
            ferroseal_core::format::DEFAULT_CHUNK_SIZE
        } else {
            chunk_size
        };

        let mut header = ContainerHeader::new(
            suite.to_internal(),
            actual_chunk_size,
            wrapped_dek,
            [0u8; 16],
            DEFAULT_MEMORY_KIB,
            DEFAULT_ITERATIONS,
            DEFAULT_PARALLELISM,
        );
        if let Some(kid) = kms.key_identifier() {
            header.set_key_identifier(kid);
        }
        kms.update_header_kdf(&mut header);

        let mut output_vec = Vec::new();
        let mut reader = Cursor::new(input_slice);

        if let Err(e) = SyncEncryptor::encrypt(&mut reader, &mut output_vec, &dek, &mut header) {
            set_last_error(format!("Streaming encryption failed: {e}"));
            return EpkgErrorCode::ErrCrypto;
        }

        let (ptr, len) = buffer::into_ffi_buffer(output_vec);
        *out_buf_len = len;
        *out_buf_ptr = ptr;

        EpkgErrorCode::Ok
    })
}

/// Decrypt an in-memory `.epkg` container format buffer into plaintext.
///
/// The output buffer is dynamically allocated by Rust; callers should zeroize it via
/// `epkg_zeroize_buffer` and release it via `epkg_free_buffer`.
///
/// # Safety
/// `input_ptr` must point to `input_len` valid bytes. `provider`, `out_buf_ptr`, and `out_buf_len` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_decrypt_buffer(
    input_ptr: *const u8,
    input_len: usize,
    provider: *const EpkgKeyProvider,
    out_buf_ptr: *mut *mut u8,
    out_buf_len: *mut usize,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if input_ptr.is_null()
            || provider.is_null()
            || out_buf_ptr.is_null()
            || out_buf_len.is_null()
        {
            set_last_error("Null pointer argument supplied to epkg_decrypt_buffer");
            return EpkgErrorCode::ErrNullPointer;
        }
        if input_len > isize::MAX as usize {
            set_last_error("Input buffer length exceeds isize::MAX");
            return EpkgErrorCode::ErrInvalidParam;
        }

        let input_slice = std::slice::from_raw_parts(input_ptr, input_len);
        let mut reader = Cursor::new(input_slice);

        // 1. Read container header
        let header = match ContainerHeader::read_from(&mut reader, None) {
            Ok(h) => h,
            Err(e) => {
                set_last_error(format!("Failed to parse container header: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        // 2. Unwrap DEK using provider
        let dek = match (*provider).unwrap_header_dek(&header) {
            Ok(d) => d,
            Err(e) => {
                set_last_error(format!("Failed to unwrap DEK: {e}"));
                return EpkgErrorCode::ErrAuthFailure;
            }
        };

        // 3. Decrypt container payload into Zeroizing buffer so partial plaintext is wiped on auth failure
        let mut full_reader = Cursor::new(input_slice);
        let mut output_vec = Zeroizing::new(Vec::new());

        if let Err(e) = SyncDecryptor::decrypt(&mut full_reader, &mut *output_vec, &dek) {
            set_last_error(format!("Decryption authentication failed: {e}"));
            return EpkgErrorCode::ErrAuthFailure;
        }

        let (ptr, len) = buffer::into_ffi_buffer(std::mem::take(&mut *output_vec));
        *out_buf_len = len;
        *out_buf_ptr = ptr;

        EpkgErrorCode::Ok
    })
}

/// Encrypt a file from `input_path` to `.epkg` container at `output_path`.
///
/// Writes to a sibling temporary file and persists atomically on full success, and refuses
/// destructive in-place overwrites where `input_path` and `output_path` refer to the same file.
///
/// # Safety
/// `input_path` and `output_path` must be non-null, valid C strings. `provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_encrypt_file(
    input_path: *const c_char,
    output_path: *const c_char,
    provider: *const EpkgKeyProvider,
    cipher_suite: i32,
    chunk_size: u32,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if input_path.is_null() || output_path.is_null() || provider.is_null() {
            set_last_error("Null pointer argument supplied to epkg_encrypt_file");
            return EpkgErrorCode::ErrNullPointer;
        }

        let Ok(suite) = EpkgCipherSuite::try_from(cipher_suite) else {
            set_last_error(format!("Invalid cipher suite code: {cipher_suite}"));
            return EpkgErrorCode::ErrInvalidParam;
        };

        let in_str = match CStr::from_ptr(input_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid input path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };
        let out_str = match CStr::from_ptr(output_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid output path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let in_path_ref = Path::new(in_str);
        let out_path_ref = Path::new(out_str);
        if paths_refer_to_same_file(in_path_ref, out_path_ref) {
            set_last_error("Input and output paths refer to the same file");
            return EpkgErrorCode::ErrInvalidParam;
        }

        let in_file = match File::open(in_path_ref) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to open input file '{in_str}': {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        let kms = &(*provider).inner;
        let dek = SecretKey::generate();
        let wrapped_dek = match kms.wrap_key(&dek) {
            Ok(w) => w,
            Err(e) => {
                set_last_error(format!("Key wrapping failed: {e}"));
                return EpkgErrorCode::ErrCrypto;
            }
        };

        let actual_chunk_size = if chunk_size == 0 {
            ferroseal_core::format::DEFAULT_CHUNK_SIZE
        } else {
            chunk_size
        };

        let mut header = ContainerHeader::new(
            suite.to_internal(),
            actual_chunk_size,
            wrapped_dek,
            [0u8; 16],
            DEFAULT_MEMORY_KIB,
            DEFAULT_ITERATIONS,
            DEFAULT_PARALLELISM,
        );
        if let Some(kid) = kms.key_identifier() {
            header.set_key_identifier(kid);
        }
        kms.update_header_kdf(&mut header);

        let mut temp_file = match create_sibling_temp(out_path_ref) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to create temporary output file: {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        let enc_res = {
            let mut reader = BufReader::new(in_file);
            let mut writer = BufWriter::new(temp_file.as_file_mut());
            let res = SyncEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header);
            if res.is_ok() {
                if let Err(e) = writer.flush() {
                    set_last_error(format!("Failed to flush encrypted output: {e}"));
                    return EpkgErrorCode::ErrIo;
                }
            }
            res
        };

        if let Err(e) = enc_res {
            set_last_error(format!("File encryption streaming failed: {e}"));
            return EpkgErrorCode::ErrCrypto;
        }

        if let Err(e) = temp_file.persist(out_path_ref) {
            set_last_error(format!(
                "Failed to finalize output file '{out_str}': {}",
                e.error
            ));
            return EpkgErrorCode::ErrIo;
        }

        EpkgErrorCode::Ok
    })
}

/// Decrypt a `.epkg` container file at `input_path` to plaintext file at `output_path`.
///
/// Writes to a sibling temporary file and persists atomically on full authentication, and
/// refuses destructive in-place overwrites where `input_path` and `output_path` refer to the same file.
///
/// # Safety
/// `input_path` and `output_path` must be non-null, valid C strings. `provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_decrypt_file(
    input_path: *const c_char,
    output_path: *const c_char,
    provider: *const EpkgKeyProvider,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if input_path.is_null() || output_path.is_null() || provider.is_null() {
            set_last_error("Null pointer argument supplied to epkg_decrypt_file");
            return EpkgErrorCode::ErrNullPointer;
        }

        let in_str = match CStr::from_ptr(input_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid input path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };
        let out_str = match CStr::from_ptr(output_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid output path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let in_path_ref = Path::new(in_str);
        let out_path_ref = Path::new(out_str);
        if paths_refer_to_same_file(in_path_ref, out_path_ref) {
            set_last_error("Input and output paths refer to the same file");
            return EpkgErrorCode::ErrInvalidParam;
        }

        let in_file = match File::open(in_path_ref) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to open container file '{in_str}': {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };
        let mut reader = BufReader::new(in_file);

        let header = match ContainerHeader::read_from(&mut reader, None) {
            Ok(h) => h,
            Err(e) => {
                set_last_error(format!("Failed to parse container header: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let dek = match (*provider).unwrap_header_dek(&header) {
            Ok(d) => d,
            Err(e) => {
                set_last_error(format!("DEK unwrap failed: {e}"));
                return EpkgErrorCode::ErrAuthFailure;
            }
        };

        // Rewind the already-open file handle to eliminate reopen TOCTOU races.
        let mut in_file = reader.into_inner();
        if let Err(e) = in_file.seek(SeekFrom::Start(0)) {
            set_last_error(format!("Failed to rewind container file: {e}"));
            return EpkgErrorCode::ErrIo;
        }

        let mut temp_file = match create_sibling_temp(out_path_ref) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to create temporary decrypted file: {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        let dec_res = {
            let mut full_reader = BufReader::new(in_file);
            let mut writer = BufWriter::new(temp_file.as_file_mut());
            let res = SyncDecryptor::decrypt(&mut full_reader, &mut writer, &dek);
            if res.is_ok() {
                if let Err(e) = writer.flush() {
                    set_last_error(format!("Failed to flush decrypted output: {e}"));
                    return EpkgErrorCode::ErrIo;
                }
            }
            res
        };

        if let Err(e) = dec_res {
            set_last_error(format!("File decryption authentication failed: {e}"));
            return EpkgErrorCode::ErrAuthFailure;
        }

        if let Err(e) = temp_file.persist(out_path_ref) {
            set_last_error(format!(
                "Failed to finalize decrypted file '{out_str}': {}",
                e.error
            ));
            return EpkgErrorCode::ErrIo;
        }

        EpkgErrorCode::Ok
    })
}

fn resolve_ffi_old_passphrase_provider_from_file(
    in_file: &mut File,
    pass: &str,
) -> std::result::Result<PassphraseProvider, (EpkgErrorCode, String)> {
    let mut peek_reader = BufReader::new(&*in_file);
    let header = ContainerHeader::read_from(&mut peek_reader, None).map_err(|e| {
        (
            EpkgErrorCode::ErrInvalidParam,
            format!("Failed to parse container header: {e}"),
        )
    })?;
    in_file.seek(SeekFrom::Start(0)).map_err(|e| {
        (
            EpkgErrorCode::ErrIo,
            format!("Failed to rewind container file: {e}"),
        )
    })?;
    let salt = if !header.wrapped_dek.is_empty() {
        header.kdf_salt
    } else if let Some(slot) = header
        .recipients
        .iter()
        .find(|s| s.slot_type == ferroseal_core::format::SlotType::Passphrase)
    {
        slot.kdf_salt
    } else {
        header.kdf_salt
    };
    PassphraseProvider::new(
        pass,
        salt,
        header.kdf_memory_kib,
        header.kdf_iterations,
        header.kdf_parallelism,
    )
    .map_err(|e| {
        (
            EpkgErrorCode::ErrCrypto,
            format!("Failed to derive current KEK: {e}"),
        )
    })
}

/// Rotate the KEK of a container file without payload re-encryption ($\mathcal{O}(1)$ header-only rotation).
///
/// # Safety
/// All pointers must be non-null and valid.
#[no_mangle]
pub unsafe extern "C" fn epkg_rotate_file(
    input_path: *const c_char,
    output_path: *const c_char,
    old_provider: *const EpkgKeyProvider,
    new_provider: *const EpkgKeyProvider,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if input_path.is_null()
            || output_path.is_null()
            || old_provider.is_null()
            || new_provider.is_null()
        {
            set_last_error("Null pointer argument supplied to epkg_rotate_file");
            return EpkgErrorCode::ErrNullPointer;
        }

        let in_str = match CStr::from_ptr(input_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid input path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };
        let out_str = match CStr::from_ptr(output_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid output path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let out_path = Path::new(out_str);
        let mut temp_file = match create_sibling_temp(out_path) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to create temporary rotated file: {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        let mut in_file = match File::open(in_str) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to open container file: {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        // Peek header on the single opened handle (no reopen TOCTOU) so passphrase providers
        // created with `salt_ptr = NULL` derive the exact KEK from the existing container's KDF.
        let dynamic_old_provider: Option<PassphraseProvider> =
            if let Some(ref pass) = (*old_provider).passphrase {
                match resolve_ffi_old_passphrase_provider_from_file(&mut in_file, pass) {
                    Ok(p) => Some(p),
                    Err((code, msg)) => {
                        set_last_error(msg);
                        return code;
                    }
                }
            } else {
                None
            };

        let rot_res = {
            let mut reader = BufReader::new(in_file);
            let mut writer = BufWriter::new(temp_file.as_file_mut());
            let old_kms: &dyn ferroseal_local_kms::KmsProvider = match dynamic_old_provider.as_ref()
            {
                Some(p) => p,
                None => &*(*old_provider).inner,
            };
            let new_kms = &*(*new_provider).inner;
            let res = ContainerRotator::rotate(&mut reader, &mut writer, old_kms, new_kms);
            if res.is_ok() {
                if let Err(e) = writer.flush() {
                    set_last_error(format!("Failed to flush rotated container: {e}"));
                    return EpkgErrorCode::ErrIo;
                }
            }
            res
        };

        if let Err(e) = rot_res {
            set_last_error(format!("Key rotation failed: {e}"));
            return EpkgErrorCode::ErrAuthFailure;
        }

        if let Err(e) = temp_file.persist(out_path) {
            set_last_error(format!(
                "Failed to replace rotated container atomically: {}",
                e.error
            ));
            return EpkgErrorCode::ErrIo;
        }

        EpkgErrorCode::Ok
    })
}

/// Open and decrypt an in-memory package archive from a `.epkg` container file.
///
/// Decrypts the container directly into memory, validates package framing, and returns an opaque `EpkgPackageArchive` handle.
/// No temporary files are written to physical disk.
///
/// # Safety
/// `container_path` must be a valid null-terminated C string. `provider` and `out_package` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_open_file(
    container_path: *const c_char,
    provider: *const EpkgKeyProvider,
    out_package: *mut *mut EpkgPackageArchive,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if container_path.is_null() || provider.is_null() || out_package.is_null() {
            set_last_error("Null pointer argument supplied to epkg_package_open_file");
            return EpkgErrorCode::ErrNullPointer;
        }

        let in_str = match CStr::from_ptr(container_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid container path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let in_file = match File::open(in_str) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to open container file '{in_str}': {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        let mut reader = BufReader::new(in_file);
        let header = match ContainerHeader::read_from(&mut reader, None) {
            Ok(h) => h,
            Err(e) => {
                set_last_error(format!("Failed to parse container header: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let dek = match (*provider).unwrap_header_dek(&header) {
            Ok(d) => d,
            Err(e) => {
                set_last_error(format!("DEK unwrap failed: {e}"));
                return EpkgErrorCode::ErrAuthFailure;
            }
        };

        let mut in_file = reader.into_inner();
        if let Err(e) = in_file.seek(SeekFrom::Start(0)) {
            set_last_error(format!("Failed to rewind container file: {e}"));
            return EpkgErrorCode::ErrIo;
        }
        let mut full_reader = BufReader::new(in_file);
        let mut decrypted_payload = Zeroizing::new(Vec::new());

        if let Err(e) = SyncDecryptor::decrypt(&mut full_reader, &mut *decrypted_payload, &dek) {
            set_last_error(format!("Decryption authentication failed: {e}"));
            return EpkgErrorCode::ErrAuthFailure;
        }

        let archive =
            match ferroseal_core::PackageArchive::parse(std::mem::take(&mut *decrypted_payload)) {
                Ok(a) => a,
                Err(e) => {
                    set_last_error(format!("Failed to parse package archive: {e}"));
                    return EpkgErrorCode::ErrInvalidParam;
                }
            };

        let boxed = Box::new(EpkgPackageArchive::new(archive));
        *out_package = Box::into_raw(boxed);

        EpkgErrorCode::Ok
    })
}

/// Open and decrypt a package archive from an in-memory `.epkg` container buffer.
///
/// # Safety
/// `container_ptr` must point to `container_len` bytes. `provider` and `out_package` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_open_buffer(
    container_ptr: *const u8,
    container_len: usize,
    provider: *const EpkgKeyProvider,
    out_package: *mut *mut EpkgPackageArchive,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if container_ptr.is_null() || provider.is_null() || out_package.is_null() {
            set_last_error("Null pointer argument supplied to epkg_package_open_buffer");
            return EpkgErrorCode::ErrNullPointer;
        }
        if container_len > isize::MAX as usize {
            set_last_error("Container buffer length exceeds isize::MAX");
            return EpkgErrorCode::ErrInvalidParam;
        }

        let container_slice = std::slice::from_raw_parts(container_ptr, container_len);
        let mut reader = Cursor::new(container_slice);

        let header = match ContainerHeader::read_from(&mut reader, None) {
            Ok(h) => h,
            Err(e) => {
                set_last_error(format!("Failed to parse container header: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let dek = match (*provider).unwrap_header_dek(&header) {
            Ok(d) => d,
            Err(e) => {
                set_last_error(format!("DEK unwrap failed: {e}"));
                return EpkgErrorCode::ErrAuthFailure;
            }
        };

        let mut full_reader = Cursor::new(container_slice);
        let mut decrypted_payload = Zeroizing::new(Vec::new());

        if let Err(e) = SyncDecryptor::decrypt(&mut full_reader, &mut *decrypted_payload, &dek) {
            set_last_error(format!("Decryption authentication failed: {e}"));
            return EpkgErrorCode::ErrAuthFailure;
        }

        let archive =
            match ferroseal_core::PackageArchive::parse(std::mem::take(&mut *decrypted_payload)) {
                Ok(a) => a,
                Err(e) => {
                    set_last_error(format!("Failed to parse package archive: {e}"));
                    return EpkgErrorCode::ErrInvalidParam;
                }
            };

        let boxed = Box::new(EpkgPackageArchive::new(archive));
        *out_package = Box::into_raw(boxed);

        EpkgErrorCode::Ok
    })
}

/// Retrieve the JSON-encoded manifest of the package archive.
///
/// # Safety
/// `package`, `out_json_ptr`, and `out_json_len` must be non-null. The returned buffer must be freed with `epkg_free_buffer`.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_list_manifest(
    package: *const EpkgPackageArchive,
    out_json_ptr: *mut *mut u8,
    out_json_len: *mut usize,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if package.is_null() || out_json_ptr.is_null() || out_json_len.is_null() {
            set_last_error("Null pointer argument supplied to epkg_package_list_manifest");
            return EpkgErrorCode::ErrNullPointer;
        }

        let archive = &(*package).inner;
        let json_bytes = match serde_json::to_vec(archive.manifest()) {
            Ok(j) => j,
            Err(e) => {
                set_last_error(format!("Failed to serialize manifest to JSON: {e}"));
                return EpkgErrorCode::ErrCrypto;
            }
        };

        let (ptr, len) = buffer::into_ffi_buffer(json_bytes);
        *out_json_len = len;
        *out_json_ptr = ptr;

        EpkgErrorCode::Ok
    })
}

/// Read an individual file entry from the package archive into memory.
///
/// # Safety
/// `package`, `relative_path`, `out_buf_ptr`, and `out_buf_len` must be non-null.
/// Callers should wipe sensitive buffers with `epkg_zeroize_buffer` and MUST release the
/// allocation with `epkg_free_buffer`.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_read_entry(
    package: *const EpkgPackageArchive,
    relative_path: *const c_char,
    out_buf_ptr: *mut *mut u8,
    out_buf_len: *mut usize,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if package.is_null()
            || relative_path.is_null()
            || out_buf_ptr.is_null()
            || out_buf_len.is_null()
        {
            set_last_error("Null pointer argument supplied to epkg_package_read_entry");
            return EpkgErrorCode::ErrNullPointer;
        }

        let path_str = match CStr::from_ptr(relative_path).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 relative path: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let archive = &(*package).inner;
        let data_slice = match archive.read_entry(path_str) {
            Ok(d) => d,
            Err(e) => {
                set_last_error(format!("Failed to read entry '{path_str}': {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        let (ptr, len) = buffer::into_ffi_buffer(data_slice.to_vec());
        *out_buf_len = len;
        *out_buf_ptr = ptr;

        EpkgErrorCode::Ok
    })
}

/// Resolve and read a Python module by dot-separated name (e.g. "mypackage.core").
///
/// # Safety
/// All pointers must be valid and non-null (except `out_rel_path_buf`, which may be NULL if unused).
#[no_mangle]
pub unsafe extern "C" fn epkg_package_read_python_module(
    package: *const EpkgPackageArchive,
    module_name: *const c_char,
    out_is_pkg: *mut bool,
    out_rel_path_buf: *mut c_char,
    rel_path_buf_len: usize,
    out_buf_ptr: *mut *mut u8,
    out_buf_len: *mut usize,
) -> EpkgErrorCode {
    catch_ffi_error(|| {
        clear_last_error();
        if package.is_null()
            || module_name.is_null()
            || out_is_pkg.is_null()
            || out_buf_ptr.is_null()
            || out_buf_len.is_null()
        {
            set_last_error("Null pointer argument supplied to epkg_package_read_python_module");
            return EpkgErrorCode::ErrNullPointer;
        }

        let mod_str = match CStr::from_ptr(module_name).to_str() {
            Ok(s) => s,
            Err(e) => {
                set_last_error(format!("Invalid UTF-8 module name: {e}"));
                return EpkgErrorCode::ErrInvalidParam;
            }
        };

        let archive = &(*package).inner;
        let (entry, is_pkg, data_slice) = match archive.read_python_module(mod_str) {
            Ok(res) => res,
            Err(e) => {
                set_last_error(format!("Module '{mod_str}' not found in package: {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };

        if !out_rel_path_buf.is_null() {
            let bytes = entry.path.as_bytes();
            if rel_path_buf_len <= bytes.len() {
                set_last_error(format!(
                    "Relative path buffer too small: need {} bytes, got {rel_path_buf_len}",
                    bytes.len() + 1
                ));
                return EpkgErrorCode::ErrBufferTooSmall;
            }
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                out_rel_path_buf.cast::<u8>(),
                bytes.len(),
            );
            *out_rel_path_buf.add(bytes.len()) = 0;
        }

        *out_is_pkg = is_pkg;

        let (ptr, len) = buffer::into_ffi_buffer(data_slice.to_vec());
        *out_buf_len = len;
        *out_buf_ptr = ptr;

        EpkgErrorCode::Ok
    })
}

/// Free an opaque `EpkgPackageArchive` handle allocated by this library.
///
/// # Safety
/// `package` must be a valid pointer returned by an `epkg_package_open_*` function.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_free(package: *mut EpkgPackageArchive) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !package.is_null() {
            let _ = Box::from_raw(package);
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_invalid_cipher_suite_returns_invalid_param_without_ub() {
        let pass = CString::new("test-passphrase-1234").unwrap();
        let mut provider: *mut EpkgKeyProvider = std::ptr::null_mut();
        // SAFETY: Valid C string and non-null out pointer.
        let rc = unsafe {
            epkg_passphrase_provider_create(
                pass.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                1024,
                1,
                1,
                &raw mut provider,
            )
        };
        assert_eq!(rc, EpkgErrorCode::Ok);
        assert!(!provider.is_null());

        let data = b"hello world";
        let mut out_ptr: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;

        for bad_cipher in [0, -1, 3, 99, i32::MAX] {
            // SAFETY: Valid pointers; testing invalid enum bit patterns safely.
            let rc = unsafe {
                epkg_encrypt_buffer(
                    data.as_ptr(),
                    data.len(),
                    provider,
                    bad_cipher,
                    0,
                    &raw mut out_ptr,
                    &raw mut out_len,
                )
            };
            assert_eq!(rc, EpkgErrorCode::ErrInvalidParam);
            assert!(out_ptr.is_null());
        }

        // SAFETY: Valid provider handle returned above.
        unsafe { epkg_provider_free(provider) };
    }

    #[test]
    fn test_ffi_file_encrypt_and_decrypt_reject_same_file_without_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret.txt");
        std::fs::write(&target, b"do not truncate me!").unwrap();

        let pass = CString::new("test-passphrase-1234").unwrap();
        let mut provider: *mut EpkgKeyProvider = std::ptr::null_mut();
        // SAFETY: Valid C string and out pointer.
        let rc = unsafe {
            epkg_passphrase_provider_create(
                pass.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                1024,
                1,
                1,
                &raw mut provider,
            )
        };
        assert_eq!(rc, EpkgErrorCode::Ok);

        let c_path = CString::new(target.to_str().unwrap()).unwrap();
        // SAFETY: Valid C string and provider handle.
        let enc_rc = unsafe {
            epkg_encrypt_file(
                c_path.as_ptr(),
                c_path.as_ptr(),
                provider,
                EpkgCipherSuite::Aes256Gcm as i32,
                0,
            )
        };
        assert_eq!(enc_rc, EpkgErrorCode::ErrInvalidParam);
        assert_eq!(std::fs::read(&target).unwrap(), b"do not truncate me!");

        // SAFETY: Valid C string and provider handle.
        let dec_rc = unsafe { epkg_decrypt_file(c_path.as_ptr(), c_path.as_ptr(), provider) };
        assert_eq!(dec_rc, EpkgErrorCode::ErrInvalidParam);
        assert_eq!(std::fs::read(&target).unwrap(), b"do not truncate me!");

        // SAFETY: Valid provider handle.
        unsafe { epkg_provider_free(provider) };
    }

    #[test]
    fn test_last_error_message_sanitizes_interior_nul_and_utf8_boundaries() {
        set_last_error("err\0🚀tail");

        // Buffer of 6 bytes (5 content bytes + NUL): "err " is 4 bytes, '🚀' is 4 bytes -> must stop at 4
        let mut small = [0x7Fi8; 6];
        // SAFETY: Valid writable 6-byte buffer.
        let written = unsafe { epkg_last_error_message(small.as_mut_ptr(), small.len()) };
        assert_eq!(written, 4);
        assert_eq!(small[4], 0);
        // SAFETY: NUL-terminated at index 4 above.
        let text = unsafe { CStr::from_ptr(small.as_ptr()) }.to_str().unwrap();
        assert_eq!(text, "err ");

        // Full buffer copies everything with interior NUL replaced by space
        let mut full = [0i8; 64];
        // SAFETY: Valid writable 64-byte buffer.
        let written_full = unsafe { epkg_last_error_message(full.as_mut_ptr(), full.len()) };
        assert!(written_full > 4);
        // SAFETY: NUL-terminated by epkg_last_error_message.
        let full_text = unsafe { CStr::from_ptr(full.as_ptr()) }.to_str().unwrap();
        assert_eq!(full_text, "err 🚀tail");
    }

    #[test]
    fn test_package_read_python_module_rejects_small_rel_path_buffer() {
        let mut builder = ferroseal_core::PackageBuilder::new("demo_pkg");
        builder.add_file("demo_pkg/__init__.py", b"VALUE = 1\n".to_vec());
        let pkg_bytes = builder.finish().unwrap();

        let pass = CString::new("pkg-pass-1234").unwrap();
        let mut provider: *mut EpkgKeyProvider = std::ptr::null_mut();
        assert_eq!(
            // SAFETY: Valid C string and out pointer.
            unsafe {
                epkg_passphrase_provider_create(
                    pass.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    1024,
                    1,
                    1,
                    &raw mut provider,
                )
            },
            EpkgErrorCode::Ok
        );

        let mut enc_ptr: *mut u8 = std::ptr::null_mut();
        let mut enc_len: usize = 0;
        assert_eq!(
            // SAFETY: Valid input slice, provider, and output pointers.
            unsafe {
                epkg_encrypt_buffer(
                    pkg_bytes.as_ptr(),
                    pkg_bytes.len(),
                    provider,
                    EpkgCipherSuite::Aes256Gcm as i32,
                    0,
                    &raw mut enc_ptr,
                    &raw mut enc_len,
                )
            },
            EpkgErrorCode::Ok
        );

        let mut archive: *mut EpkgPackageArchive = std::ptr::null_mut();
        assert_eq!(
            // SAFETY: Valid container buffer and provider handle.
            unsafe { epkg_package_open_buffer(enc_ptr, enc_len, provider, &raw mut archive) },
            EpkgErrorCode::Ok
        );

        let mod_name = CString::new("demo_pkg").unwrap();
        let mut is_pkg = false;
        let mut tiny_buf = [0i8; 4];
        let mut mod_ptr: *mut u8 = std::ptr::null_mut();
        let mut mod_len: usize = 0;
        // SAFETY: Valid archive, module name, and output pointers.
        let rc = unsafe {
            epkg_package_read_python_module(
                archive,
                mod_name.as_ptr(),
                &raw mut is_pkg,
                tiny_buf.as_mut_ptr(),
                tiny_buf.len(),
                &raw mut mod_ptr,
                &raw mut mod_len,
            )
        };
        assert_eq!(rc, EpkgErrorCode::ErrBufferTooSmall);
        assert!(mod_ptr.is_null());

        // SAFETY: Valid handles allocated above.
        unsafe {
            epkg_package_free(archive);
            epkg_free_buffer(enc_ptr, enc_len);
            epkg_provider_free(provider);
        }
    }
}
