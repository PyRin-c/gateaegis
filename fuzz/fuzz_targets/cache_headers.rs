#![no_main]

use gateaegis_core::cache::{
    RangeParseResult, etag_matches_list, normalize_accept_encoding, parse_single_byte_range,
    strong_etag_eq,
};
use http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 8 * 1024 {
        return;
    }

    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_bytes(data) {
        headers.insert(http::header::ACCEPT_ENCODING, hv);
    }
    let norm = normalize_accept_encoding(&headers);
    assert!(matches!(norm, "zstd" | "br" | "gzip" | "identity"));

    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    for total_len in [0usize, 1, 64, 4096, usize::MAX] {
        if let RangeParseResult::Satisfiable(start, end) = parse_single_byte_range(text, total_len)
        {
            assert!(total_len > 0);
            assert!(start <= end);
            assert!(end < total_len);
        }
    }

    let split = text.len() / 2;
    let split = text.floor_char_boundary(split);
    let (a, b) = text.split_at(split);
    let _ = strong_etag_eq(a, b);
    let _ = etag_matches_list(a, b);
});
