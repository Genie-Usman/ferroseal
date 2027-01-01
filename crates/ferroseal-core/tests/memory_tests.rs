use ferroseal_core::memory::{PageLockedBuffer, SecretKey, ZeroizingBuffer};
use subtle::ConstantTimeEq;

#[test]
fn test_secret_key_debug_masks_content() {
    let key = SecretKey::new([0x42; 32]);
    let debug_str = format!("{key:?}");
    assert_eq!(debug_str, "SecretKey([REDACTED])");
    assert!(!debug_str.contains("42"));
}

#[test]
fn test_secret_key_constant_time_equality() {
    let key1 = SecretKey::new([0xAA; 32]);
    let key2 = SecretKey::new([0xAA; 32]);
    let key3 = SecretKey::new([0xBB; 32]);

    assert!(bool::from(key1.ct_eq(&key2)));
    assert!(!bool::from(key1.ct_eq(&key3)));
    assert_eq!(key1, key2);
    assert_ne!(key1, key3);
}

#[test]
fn test_zeroizing_buffer_operations() {
    let mut buf = ZeroizingBuffer::zeros(128);
    assert_eq!(buf.len(), 128);
    assert!(buf.iter().all(|&b| b == 0));

    buf[0] = 0xFF;
    buf[127] = 0xEE;
    assert_eq!(buf[0], 0xFF);
    assert_eq!(buf[127], 0xEE);

    buf.resize(256, 0x11);
    assert_eq!(buf.len(), 256);
    assert_eq!(buf[200], 0x11);
}

#[test]
fn test_page_locked_buffer_lifecycle() {
    let mut data = vec![0u8; 4096];
    // SAFETY: `data` stays alive and unmodified until `locked` is dropped at the end of this block.
    let locked = unsafe { PageLockedBuffer::new(data.as_mut_ptr(), data.len()) };
    // Safe creation and destruction without panic
    let debug_str = format!("{locked:?}");
    assert!(debug_str.contains("PageLockedBuffer"));
    drop(locked);
}
