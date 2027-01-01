#![no_main]

use libfuzzer_sys::fuzz_target;
use ferroseal_core::{ContainerHeader, SecretKey};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let dek = SecretKey::generate();
    let mac_key = ferroseal_core::derive_header_mac_key(&dek);
    let mut cursor = Cursor::new(data);

    // Parsing completely random/arbitrary bytes must never panic
    let _ = ContainerHeader::read_from(&mut cursor, Some(&mac_key));
});
