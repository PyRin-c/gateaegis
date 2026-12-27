#![no_main]

use gateaegis_core::gateway::{
    encode_scgi_netstring, encode_uwsgi_packet, parse_http_gateway_head,
    parse_memcached_value_line, parse_scgi_response_head, validate_memcached_key,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }

    if let Ok(parsed) = parse_http_gateway_head(data) {
        assert!((200..=599).contains(&parsed.status.as_u16()));
        assert!(!(parsed.is_chunked && parsed.content_length.is_some()));
    }

    if let Ok(parsed) = parse_scgi_response_head(data) {
        assert!((200..=599).contains(&parsed.status.as_u16()));
    }

    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(valid_key) = validate_memcached_key(text) {
            assert!(!valid_key.is_empty() && valid_key.len() <= 250);
            assert!(valid_key.bytes().all(|b| (0x21..=0x7e).contains(&b)));
        }

        let _ = parse_memcached_value_line(text);

        let split = text.len() / 2;
        let split = if text.is_char_boundary(split) {
            split
        } else {
            0
        };
        let (k, v) = text.split_at(split);
        let vars = vec![
            ("CONTENT_LENGTH".to_string(), "0".to_string()),
            ("SCGI".to_string(), "1".to_string()),
            (k.to_string(), v.to_string()),
        ];
        if let Ok(pkt) = encode_uwsgi_packet(0, 0, &vars) {
            assert!(pkt.len() >= 4);
            let datasize = usize::from(u16::from_le_bytes([pkt[1], pkt[2]]));
            assert_eq!(datasize + 4, pkt.len());
        }
        if let Ok(ns) = encode_scgi_netstring(&vars) {
            assert!(ns.ends_with(b","));
        }
    }
});
