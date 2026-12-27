#![no_main]

use gateaegis_tls::{decrypt_encrypted_pkcs8_der, is_encrypted_pkcs8_pem};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 8 * 1024 {
        return;
    }
    let _ = is_encrypted_pkcs8_pem(data);
    let _ = decrypt_encrypted_pkcs8_der(data, b"fuzz-passphrase");
});
