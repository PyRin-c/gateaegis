#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use gateaegis_core::http_sec::{
    IpNet, extract_and_validate_host, rewrite_uri_path, sanitize_incoming_headers,
    validate_and_normalize_path, validate_content_length,
};
use gateaegis_core::telemetry::TraceContext;
use http::{HeaderMap, HeaderName, HeaderValue, Request};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }

    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(norm) = validate_and_normalize_path(text) {
            assert!(norm.starts_with('/'));
            assert!(!norm.contains("//"));
            assert!(!norm.contains('\\'));
            assert!(!norm.contains('\0'));
            for seg in norm.split('/').skip(1) {
                let base = seg.split(';').next().unwrap_or(seg);
                assert_ne!(seg, ".");
                assert_ne!(seg, "..");
                assert_ne!(base, ".");
                assert_ne!(base, "..");
            }
            if let Ok(uri) = text.parse::<http::Uri>() {
                let _ = rewrite_uri_path(&uri, &norm);
            }
        }

        let _ = IpNet::parse(text);
    }

    let mut headers = HeaderMap::new();
    let mut lines = data.split(|&b| b == b'\n');
    let first_line = lines.next().unwrap_or_default();

    for line in lines.take(32) {
        if let Some(pos) = line.iter().position(|&b| b == b':') {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(&line[..pos]),
                HeaderValue::from_bytes(&line[pos + 1..]),
            ) {
                headers.append(name, val);
            }
        }
    }

    let _ = validate_content_length(&headers, 64 * 1024);
    let _ = TraceContext::from_incoming_headers(&headers, 500);

    let mut sanitized = headers.clone();
    let trusted = [IpNet::parse("10.0.0.0/8").unwrap()];
    let is_trusted = sanitize_incoming_headers(
        &mut sanitized,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        &trusted,
    );
    assert!(!is_trusted);
    for key in sanitized.keys() {
        let lower = key.as_str();
        assert!(!lower.starts_with("sec-gateaegis-"));
        assert!(!lower.starts_with("sec_gateaegis_"));
    }

    if let Ok(mut req) = Request::builder().uri("/").body(()) {
        *req.headers_mut() = headers;
        if let Ok(hv) = HeaderValue::from_bytes(first_line) {
            req.headers_mut().insert(http::header::HOST, hv);
        }
        if let Ok(host) = extract_and_validate_host(&req) {
            assert!(!host.contains('?'));
            assert!(!host.contains('#'));
            assert!(!host.contains('@'));
            assert!(!host.contains(".."));
        }
    }
});
