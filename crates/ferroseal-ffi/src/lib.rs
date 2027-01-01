//! `ferroseal-ffi`: Stable C-ABI Export Layer & Cross-Language Bindings.
//!
//! Provides a minimal, ABI-stable C interface with opaque pointers, integer error codes,
//! thread-local error messaging, and strict memory zeroization contracts.

#![warn(missing_docs)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]

pub mod buffer;
pub mod error;
pub mod types;

pub use buffer::{epkg_free_buffer, epkg_zeroize_buffer};
pub use error::epkg_last_error_message;
use error::{clear_last_error, set_last_error};
use ferroseal_core::format::ContainerHeader;
use ferroseal_core::memory::SecretKey;
use ferroseal_core::stream::{SyncDecryptor, SyncEncryptor};
use ferroseal_local_kms::{
    ContainerRotator, KeyfileProvider, PassphraseProvider, DEFAULT_ITERATIONS, DEFAULT_MEMORY_KIB,
    DEFAULT_PARALLELISM,
};
use std::ffi::CStr;
use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor};
use std::os::raw::c_char;
pub use types::{EpkgCipherSuite, EpkgErrorCode, EpkgKeyProvider, EpkgPackageArchive};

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
}

/// Free an opaque `EpkgKeyProvider` handle allocated by this library.
///
/// # Safety
/// `provider` must be a valid pointer returned by an `epkg_*_provider_*` function.
#[no_mangle]
pub unsafe extern "C" fn epkg_provider_free(provider: *mut EpkgKeyProvider) {
    if !provider.is_null() {
        let _ = Box::from_raw(provider);
    }
}

/// Encrypt an in-memory buffer into a `.epkg` container format buffer.
///
/// The output buffer is dynamically allocated by Rust; callers must release it via `epkg_free_buffer`.
///
/// # Safety
/// `input_ptr` must point to `input_len` valid bytes. `provider`, `out_buf_ptr`, and `out_buf_len` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_encrypt_buffer(
    input_ptr: *const u8,
    input_len: usize,
    provider: *const EpkgKeyProvider,
    cipher_suite: EpkgCipherSuite,
    chunk_size: u32,
    out_buf_ptr: *mut *mut u8,
    out_buf_len: *mut usize,
) -> EpkgErrorCode {
    clear_last_error();
    if input_ptr.is_null() || provider.is_null() || out_buf_ptr.is_null() || out_buf_len.is_null() {
        set_last_error("Null pointer argument supplied to epkg_encrypt_buffer");
        return EpkgErrorCode::ErrNullPointer;
    }

    let input_slice = std::slice::from_raw_parts(input_ptr, input_len);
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
        cipher_suite.to_internal(),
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
}

/// Decrypt an in-memory `.epkg` container format buffer into plaintext.
///
/// The output buffer is dynamically allocated by Rust; callers must release it via `epkg_free_buffer`.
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
    clear_last_error();
    if input_ptr.is_null() || provider.is_null() || out_buf_ptr.is_null() || out_buf_len.is_null() {
        set_last_error("Null pointer argument supplied to epkg_decrypt_buffer");
        return EpkgErrorCode::ErrNullPointer;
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

    // 3. Decrypt container payload
    let mut full_reader = Cursor::new(input_slice);
    let mut output_vec = Vec::new();

    if let Err(e) = SyncDecryptor::decrypt(&mut full_reader, &mut output_vec, &dek) {
        set_last_error(format!("Decryption authentication failed: {e}"));
        return EpkgErrorCode::ErrAuthFailure;
    }

    let (ptr, len) = buffer::into_ffi_buffer(output_vec);
    *out_buf_len = len;
    *out_buf_ptr = ptr;

    EpkgErrorCode::Ok
}

/// Encrypt a file from `input_path` to `.epkg` container at `output_path`.
///
/// # Safety
/// `input_path` and `output_path` must be non-null, valid C strings. `provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_encrypt_file(
    input_path: *const c_char,
    output_path: *const c_char,
    provider: *const EpkgKeyProvider,
    cipher_suite: EpkgCipherSuite,
    chunk_size: u32,
) -> EpkgErrorCode {
    clear_last_error();
    if input_path.is_null() || output_path.is_null() || provider.is_null() {
        set_last_error("Null pointer argument supplied to epkg_encrypt_file");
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

    let in_file = match File::open(in_str) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(format!("Failed to open input file '{in_str}': {e}"));
            return EpkgErrorCode::ErrIo;
        }
    };
    let out_file = match File::create(out_str) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(format!("Failed to create output file '{out_str}': {e}"));
            return EpkgErrorCode::ErrIo;
        }
    };

    let mut reader = BufReader::new(in_file);
    let mut writer = BufWriter::new(out_file);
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
        cipher_suite.to_internal(),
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

    let enc_res = SyncEncryptor::encrypt(&mut reader, &mut writer, &dek, &mut header);
    drop(writer);
    if let Err(e) = enc_res {
        let _ = std::fs::remove_file(out_str);
        set_last_error(format!("File encryption streaming failed: {e}"));
        return EpkgErrorCode::ErrCrypto;
    }

    EpkgErrorCode::Ok
}

/// Decrypt a `.epkg` container file at `input_path` to plaintext file at `output_path`.
///
/// # Safety
/// `input_path` and `output_path` must be non-null, valid C strings. `provider` must be non-null.
#[no_mangle]
pub unsafe extern "C" fn epkg_decrypt_file(
    input_path: *const c_char,
    output_path: *const c_char,
    provider: *const EpkgKeyProvider,
) -> EpkgErrorCode {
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

    let in_file_full = match File::open(in_str) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(format!("Failed to reopen container file: {e}"));
            return EpkgErrorCode::ErrIo;
        }
    };
    let out_file = match File::create(out_str) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(format!("Failed to create decrypted output file: {e}"));
            return EpkgErrorCode::ErrIo;
        }
    };

    let mut full_reader = BufReader::new(in_file_full);
    let mut writer = BufWriter::new(out_file);

    let dec_res = SyncDecryptor::decrypt(&mut full_reader, &mut writer, &dek);
    drop(writer);
    if let Err(e) = dec_res {
        let _ = std::fs::remove_file(out_str);
        set_last_error(format!("File decryption authentication failed: {e}"));
        return EpkgErrorCode::ErrAuthFailure;
    }

    EpkgErrorCode::Ok
}

fn resolve_ffi_old_passphrase_provider(
    in_str: &str,
    pass: &str,
) -> std::result::Result<PassphraseProvider, (EpkgErrorCode, String)> {
    let peek_file = File::open(in_str).map_err(|e| {
        (
            EpkgErrorCode::ErrIo,
            format!("Failed to open container file: {e}"),
        )
    })?;
    let mut peek_reader = BufReader::new(peek_file);
    let header = ContainerHeader::read_from(&mut peek_reader, None).map_err(|e| {
        (
            EpkgErrorCode::ErrInvalidParam,
            format!("Failed to parse container header: {e}"),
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

    let out_path = std::path::Path::new(out_str);
    let dest_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut temp_file = match tempfile::NamedTempFile::new_in(dest_parent) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(format!("Failed to create temporary rotated file: {e}"));
            return EpkgErrorCode::ErrIo;
        }
    };

    // Peek header first so passphrase providers created with `salt_ptr = NULL`
    // can derive the exact KEK from the existing container's `kdf_salt` and KDF params.
    let dynamic_old_provider: Option<PassphraseProvider> =
        if let Some(ref pass) = (*old_provider).passphrase {
            match resolve_ffi_old_passphrase_provider(in_str, pass) {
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
        let in_file = match File::open(in_str) {
            Ok(f) => f,
            Err(e) => {
                set_last_error(format!("Failed to open container file: {e}"));
                return EpkgErrorCode::ErrIo;
            }
        };
        let mut reader = BufReader::new(in_file);
        let mut writer = BufWriter::new(temp_file.as_file_mut());
        let old_kms: &dyn ferroseal_local_kms::KmsProvider = match dynamic_old_provider.as_ref() {
            Some(p) => p,
            None => &*(*old_provider).inner,
        };
        let new_kms = &*(*new_provider).inner;
        let res = ContainerRotator::rotate(&mut reader, &mut writer, old_kms, new_kms);
        if res.is_ok() {
            if let Err(e) = std::io::Write::flush(&mut writer) {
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

    let in_file_full = match File::open(in_str) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(format!("Failed to reopen container file: {e}"));
            return EpkgErrorCode::ErrIo;
        }
    };
    let mut full_reader = BufReader::new(in_file_full);
    let mut decrypted_payload = Vec::new();

    if let Err(e) = SyncDecryptor::decrypt(&mut full_reader, &mut decrypted_payload, &dek) {
        set_last_error(format!("Decryption authentication failed: {e}"));
        return EpkgErrorCode::ErrAuthFailure;
    }

    let archive = match ferroseal_core::PackageArchive::parse(decrypted_payload) {
        Ok(a) => a,
        Err(e) => {
            set_last_error(format!("Failed to parse package archive: {e}"));
            return EpkgErrorCode::ErrInvalidParam;
        }
    };

    let boxed = Box::new(EpkgPackageArchive::new(archive));
    *out_package = Box::into_raw(boxed);

    EpkgErrorCode::Ok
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
    clear_last_error();
    if container_ptr.is_null() || provider.is_null() || out_package.is_null() {
        set_last_error("Null pointer argument supplied to epkg_package_open_buffer");
        return EpkgErrorCode::ErrNullPointer;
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
    let mut decrypted_payload = Vec::new();

    if let Err(e) = SyncDecryptor::decrypt(&mut full_reader, &mut decrypted_payload, &dek) {
        set_last_error(format!("Decryption authentication failed: {e}"));
        return EpkgErrorCode::ErrAuthFailure;
    }

    let archive = match ferroseal_core::PackageArchive::parse(decrypted_payload) {
        Ok(a) => a,
        Err(e) => {
            set_last_error(format!("Failed to parse package archive: {e}"));
            return EpkgErrorCode::ErrInvalidParam;
        }
    };

    let boxed = Box::new(EpkgPackageArchive::new(archive));
    *out_package = Box::into_raw(boxed);

    EpkgErrorCode::Ok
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
}

/// Read an individual file entry from the package archive into memory.
///
/// # Safety
/// `package`, `relative_path`, `out_buf_ptr`, and `out_buf_len` must be non-null.
/// The returned buffer must be freed with `epkg_free_buffer` or `epkg_zeroize_buffer`.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_read_entry(
    package: *const EpkgPackageArchive,
    relative_path: *const c_char,
    out_buf_ptr: *mut *mut u8,
    out_buf_len: *mut usize,
) -> EpkgErrorCode {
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
}

/// Resolve and read a Python module by dot-separated name (e.g. "mypackage.core").
///
/// # Safety
/// All pointers must be valid and non-null.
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

    *out_is_pkg = is_pkg;

    if !out_rel_path_buf.is_null() && rel_path_buf_len > 0 {
        let bytes = entry.path.as_bytes();
        let copy_len = bytes.len().min(rel_path_buf_len.saturating_sub(1));
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_rel_path_buf.cast::<u8>(), copy_len);
        *out_rel_path_buf.add(copy_len) = 0;
    }

    let (ptr, len) = buffer::into_ffi_buffer(data_slice.to_vec());
    *out_buf_len = len;
    *out_buf_ptr = ptr;

    EpkgErrorCode::Ok
}

/// Free an opaque `EpkgPackageArchive` handle allocated by this library.
///
/// # Safety
/// `package` must be a valid pointer returned by an `epkg_package_open_*` function.
#[no_mangle]
pub unsafe extern "C" fn epkg_package_free(package: *mut EpkgPackageArchive) {
    if !package.is_null() {
        let _ = Box::from_raw(package);
    }
}
