#![no_main]

use gateaegis_tls::{
    expected_tls_record_len, parse_client_hello_ja4, parse_client_hello_preread,
    scan_client_hello_preread,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 32 * 1024 {
        return;
    }

    let _ = expected_tls_record_len(data);
    if let Some(fp) = parse_client_hello_ja4(data) {
        assert!(fp.ja4.starts_with('t'));
        assert_eq!(fp.ja4.matches('_').count(), 2);
    }
    if let Some(pre) = parse_client_hello_preread(data) {
        assert!(pre.alpn_protocols.len() <= 16);
    }
    let _ = scan_client_hello_preread(data);
});
