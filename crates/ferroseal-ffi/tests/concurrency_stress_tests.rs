use ferroseal_ffi::*;
use std::ffi::CString;
use std::ptr;
use std::thread;

#[test]
fn test_multithreaded_c_abi_concurrency_stress() {
    let thread_count = 16;
    let iterations_per_thread = 20;

    let mut handles = Vec::new();

    for thread_idx in 0..thread_count {
        let handle = thread::spawn(move || {
            let pass_str = format!("ConcurrencyPassword_Thread_{thread_idx}!");
            let pass_c = CString::new(pass_str).unwrap();

            // SAFETY: Each thread creates, uses, and frees its own isolated C-ABI provider and output buffers.
            unsafe {
                let mut provider: *mut EpkgKeyProvider = ptr::null_mut();
                let code = epkg_passphrase_provider_create(
                    pass_c.as_ptr(),
                    ptr::null(),
                    ptr::null_mut(),
                    1024,
                    1,
                    1,
                    &mut provider,
                );
                assert_eq!(code, EpkgErrorCode::Ok);
                assert!(!provider.is_null());

                for iter in 0..iterations_per_thread {
                    let payload = format!("Payload from worker {thread_idx} iteration {iter}");
                    let plain_bytes = payload.as_bytes();

                    let mut enc_ptr: *mut u8 = ptr::null_mut();
                    let mut enc_len: usize = 0;

                    let enc_code = epkg_encrypt_buffer(
                        plain_bytes.as_ptr(),
                        plain_bytes.len(),
                        provider,
                        EpkgCipherSuite::Aes256Gcm as i32,
                        65536,
                        &mut enc_ptr,
                        &mut enc_len,
                    );
                    assert_eq!(enc_code, EpkgErrorCode::Ok);

                    let mut dec_ptr: *mut u8 = ptr::null_mut();
                    let mut dec_len: usize = 0;

                    let dec_code =
                        epkg_decrypt_buffer(enc_ptr, enc_len, provider, &mut dec_ptr, &mut dec_len);
                    assert_eq!(dec_code, EpkgErrorCode::Ok);

                    let dec_slice = std::slice::from_raw_parts(dec_ptr, dec_len);
                    assert_eq!(dec_slice, plain_bytes);

                    epkg_free_buffer(enc_ptr, enc_len);
                    epkg_free_buffer(dec_ptr, dec_len);
                }

                epkg_provider_free(provider);
            }
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().unwrap();
    }
}
