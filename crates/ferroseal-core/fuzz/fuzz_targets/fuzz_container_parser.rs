#![no_main]

use ferroseal_core::{ContainerHeader, SecretKey};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::OnceLock;

fn static_mac_key() -> &'static [u8; 32] {
    static MAC_KEY: OnceLock<[u8; 32]> = OnceLock::new();
    MAC_KEY.get_or_init(|| {
        let dek = SecretKey::new([0x24u8; 32]);
        ferroseal_core::derive_header_mac_key(&dek)
    })
}

fuzz_target!(|data: &[u8]| {
    // Parsing untrusted bytes without a MAC key (inspect path) must never panic
    let mut unverified = Cursor::new(data);
    let _ = ContainerHeader::read_from(&mut unverified, None);

    // Parsing untrusted bytes with Header-MAC verification enabled must never panic
    let mut verified = Cursor::new(data);
    let _ = ContainerHeader::read_from(&mut verified, Some(static_mac_key()));
});
