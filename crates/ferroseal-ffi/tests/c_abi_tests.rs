use ferroseal_ffi::*;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use tempfile::tempdir;

#[test]
fn test_c_abi_buffer_encrypt_decrypt_roundtrip() {
    // SAFETY: All C-ABI pointers are valid stack/heap allocations owned by this test and freed before return.
    unsafe {
        let pass = CString::new("PassphraseCAbi2026!").unwrap();
        let mut provider: *mut EpkgKeyProvider = ptr::null_mut();

        // 1. Create Passphrase Provider
        let code = epkg_passphrase_provider_create(
            pass.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            1024,
            1,
            1,
            &mut provider,
        );
        assert_eq!(code, EpkgErrorCode::Ok);
        assert!(!provider.is_null());

        let plaintext = b"Hello from C-ABI buffer encryption testing suite!";
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;

        // 2. Encrypt Buffer
        let enc_code = epkg_encrypt_buffer(
            plaintext.as_ptr(),
            plaintext.len(),
            provider,
            EpkgCipherSuite::Aes256Gcm as i32,
            65536,
            &mut out_ptr,
            &mut out_len,
        );
        assert_eq!(enc_code, EpkgErrorCode::Ok);
        assert!(!out_ptr.is_null());
        assert!(out_len > plaintext.len());

        let enc_slice = std::slice::from_raw_parts(out_ptr, out_len);
        assert_eq!(&enc_slice[..4], b"EPKG");

        // 3. Decrypt Buffer
        let mut dec_ptr: *mut u8 = ptr::null_mut();
        let mut dec_len: usize = 0;

        let dec_code = epkg_decrypt_buffer(out_ptr, out_len, provider, &mut dec_ptr, &mut dec_len);
        assert_eq!(dec_code, EpkgErrorCode::Ok);
        assert!(!dec_ptr.is_null());
        assert_eq!(dec_len, plaintext.len());

        let dec_slice = std::slice::from_raw_parts(dec_ptr, dec_len);
        assert_eq!(dec_slice, plaintext);

        // 4. Free Buffers and Provider
        epkg_free_buffer(out_ptr, out_len);
        epkg_free_buffer(dec_ptr, dec_len);
        epkg_provider_free(provider);
    }
}

#[test]
fn test_c_abi_file_encrypt_decrypt_and_rotate() {
    let dir = tempdir().unwrap();
    let in_path = dir.path().join("file.txt");
    let enc_path = dir.path().join("file.txt.epkg");
    let rotated_path = dir.path().join("file_rotated.txt.epkg");
    let dec_path = dir.path().join("file_dec.txt");

    let payload = b"Cryptographic cross-language file persistence.";
    std::fs::write(&in_path, payload).unwrap();

    let in_c = CString::new(in_path.to_str().unwrap()).unwrap();
    let enc_c = CString::new(enc_path.to_str().unwrap()).unwrap();
    let rotated_c = CString::new(rotated_path.to_str().unwrap()).unwrap();
    let dec_c = CString::new(dec_path.to_str().unwrap()).unwrap();

    // SAFETY: All CString pointers and output provider handles are valid for the duration of the FFI calls.
    unsafe {
        let pass1 = CString::new("InitialPass123!").unwrap();
        let pass2 = CString::new("RotatedPass456!").unwrap();

        let mut prov1: *mut EpkgKeyProvider = ptr::null_mut();
        let mut prov2: *mut EpkgKeyProvider = ptr::null_mut();

        assert_eq!(
            epkg_passphrase_provider_create(
                pass1.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                1024,
                1,
                1,
                &mut prov1
            ),
            EpkgErrorCode::Ok
        );
        assert_eq!(
            epkg_passphrase_provider_create(
                pass2.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                1024,
                1,
                1,
                &mut prov2
            ),
            EpkgErrorCode::Ok
        );

        // 1. Encrypt File
        assert_eq!(
            epkg_encrypt_file(
                in_c.as_ptr(),
                enc_c.as_ptr(),
                prov1,
                EpkgCipherSuite::Aes256Gcm as i32,
                65536
            ),
            EpkgErrorCode::Ok
        );
        assert!(enc_path.exists());

        // 2. Rotate File using a fresh salt_ptr=NULL old_provider handle (real pre-existing file workflow)
        let mut fresh_old_prov: *mut EpkgKeyProvider = ptr::null_mut();
        assert_eq!(
            epkg_passphrase_provider_create(
                pass1.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                1024,
                1,
                1,
                &mut fresh_old_prov
            ),
            EpkgErrorCode::Ok
        );
        assert_eq!(
            epkg_rotate_file(enc_c.as_ptr(), rotated_c.as_ptr(), fresh_old_prov, prov2),
            EpkgErrorCode::Ok
        );
        assert!(rotated_path.exists());
        epkg_provider_free(fresh_old_prov);

        // 3. Decrypt Rotated File with a fresh salt_ptr=NULL new_provider handle
        let mut fresh_new_prov: *mut EpkgKeyProvider = ptr::null_mut();
        assert_eq!(
            epkg_passphrase_provider_create(
                pass2.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                1024,
                1,
                1,
                &mut fresh_new_prov
            ),
            EpkgErrorCode::Ok
        );
        assert_eq!(
            epkg_decrypt_file(rotated_c.as_ptr(), dec_c.as_ptr(), fresh_new_prov),
            EpkgErrorCode::Ok
        );
        epkg_provider_free(fresh_new_prov);

        let decrypted = std::fs::read(&dec_path).unwrap();
        assert_eq!(decrypted, payload);

        epkg_provider_free(prov1);
        epkg_provider_free(prov2);
    }
}

#[test]
fn test_c_abi_null_pointer_and_error_reporting() {
    // SAFETY: Null pointers are explicitly handled by `epkg_encrypt_file`; `err_buf` is a valid 256-byte buffer.
    unsafe {
        let code = epkg_encrypt_file(
            ptr::null(),
            ptr::null(),
            ptr::null(),
            EpkgCipherSuite::Aes256Gcm as i32,
            65536,
        );
        assert_eq!(code, EpkgErrorCode::ErrNullPointer);

        let mut err_buf = [0 as c_char; 256];
        let n = epkg_last_error_message(err_buf.as_mut_ptr(), 256);
        assert!(n > 0);

        let c_msg = CStr::from_ptr(err_buf.as_ptr()).to_str().unwrap();
        assert!(c_msg.contains("Null pointer argument"));
    }
}

#[test]
fn test_c_abi_zeroize_buffer() {
    let mut secret_data = vec![0xAA; 64];
    // SAFETY: `secret_data` points to 64 valid writable bytes.
    unsafe {
        epkg_zeroize_buffer(secret_data.as_mut_ptr(), secret_data.len());
    }
    assert!(secret_data.iter().all(|&b| b == 0));
}

#[test]
fn test_c_abi_package_open_and_module_read() {
    use ferroseal_core::PackageBuilder;

    let mut builder = PackageBuilder::new("mypkg");
    builder.add_dir("mypkg");
    builder.add_file("mypkg/__init__.py", b"def get_val(): return 42".to_vec());
    builder.add_file("mypkg/math.py", b"def add(a, b): return a + b".to_vec());
    let pkg_raw = builder.finish().unwrap();

    // SAFETY: All FFI inputs are valid pointers and every returned buffer/handle is freed via its C-ABI destructor.
    unsafe {
        let pass = CString::new("PkgSecretPass123!").unwrap();
        let mut provider: *mut EpkgKeyProvider = ptr::null_mut();

        assert_eq!(
            epkg_passphrase_provider_create(
                pass.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                1024,
                1,
                1,
                &mut provider
            ),
            EpkgErrorCode::Ok
        );

        // Encrypt package buffer
        let mut enc_ptr: *mut u8 = ptr::null_mut();
        let mut enc_len: usize = 0;
        assert_eq!(
            epkg_encrypt_buffer(
                pkg_raw.as_ptr(),
                pkg_raw.len(),
                provider,
                EpkgCipherSuite::Aes256Gcm as i32,
                65536,
                &mut enc_ptr,
                &mut enc_len
            ),
            EpkgErrorCode::Ok
        );

        // Open package from memory buffer
        let mut package: *mut EpkgPackageArchive = ptr::null_mut();
        assert_eq!(
            epkg_package_open_buffer(enc_ptr, enc_len, provider, &mut package),
            EpkgErrorCode::Ok
        );
        assert!(!package.is_null());

        // Read manifest JSON
        let mut json_ptr: *mut u8 = ptr::null_mut();
        let mut json_len: usize = 0;
        assert_eq!(
            epkg_package_list_manifest(package, &mut json_ptr, &mut json_len),
            EpkgErrorCode::Ok
        );
        let json_str = std::str::from_utf8(std::slice::from_raw_parts(json_ptr, json_len)).unwrap();
        assert!(json_str.contains("mypkg/__init__.py"));
        assert!(json_str.contains("mypkg/math.py"));
        epkg_free_buffer(json_ptr, json_len);

        // Read module via Python resolution
        let mod_name = CString::new("mypkg.math").unwrap();
        let mut is_pkg: bool = false;
        let mut rel_path_buf = [0 as c_char; 256];
        let mut mod_code_ptr: *mut u8 = ptr::null_mut();
        let mut mod_code_len: usize = 0;

        assert_eq!(
            epkg_package_read_python_module(
                package,
                mod_name.as_ptr(),
                &mut is_pkg,
                rel_path_buf.as_mut_ptr(),
                256,
                &mut mod_code_ptr,
                &mut mod_code_len,
            ),
            EpkgErrorCode::Ok
        );
        assert!(!is_pkg);
        let rel_path = CStr::from_ptr(rel_path_buf.as_ptr()).to_str().unwrap();
        assert_eq!(rel_path, "mypkg/math.py");
        let mod_code = std::slice::from_raw_parts(mod_code_ptr, mod_code_len);
        assert_eq!(mod_code, b"def add(a, b): return a + b");

        epkg_free_buffer(mod_code_ptr, mod_code_len);
        epkg_package_free(package);
        epkg_free_buffer(enc_ptr, enc_len);
        epkg_provider_free(provider);
    }
}
