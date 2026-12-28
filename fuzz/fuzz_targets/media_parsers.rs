#![no_main]

use gateaegis_core::auth::{SignedCookieConfig, verify_signed_cookie};
use gateaegis_core::cache::{RouteCacheRules, normalize_cache_query};
use gateaegis_core::media::{
    derive_media_priority, parse_cmcd, parse_rfc9218_priority, resolve_safe_cmcd_nor,
};
use gateaegis_core::mp4::{
    estimate_mp4_working_memory_bytes, parse_mp4_seek_query_strict, trim_mp4_by_time,
};
use http::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    // 1. ISO BMFF / MP4 pseudo-streaming memory estimator and keyframe trimmer.
    if let Ok(est) = estimate_mp4_working_memory_bytes(data)
        && est <= 4 * 1024 * 1024
    {
        let _ = trim_mp4_by_time(data, Some(0.5), Some(5.0));
        let _ = trim_mp4_by_time(data, Some(0.0), None);
    }

    // 2. Text-based media parsers (CMCD, RFC 9218 Priority, MP4 seek query, signed cookies,
    //    cache query normalization).
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = parse_mp4_seek_query_strict(Some(text));

        let mut headers = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(text) {
            headers.insert(HeaderName::from_static("cmcd-object"), hv.clone());
            headers.insert(HeaderName::from_static("cmcd-request"), hv.clone());
            headers.insert(HeaderName::from_static("cmcd-session"), hv.clone());
            headers.insert(HeaderName::from_static("cmcd-status"), hv.clone());
            headers.insert(HeaderName::from_static("priority"), hv.clone());
            headers.insert(http::header::COOKIE, hv);
        }

        let cmcd = parse_cmcd(&headers, Some(text));
        let _ = parse_rfc9218_priority(&headers);
        let _ = derive_media_priority(&headers, text, cmcd.as_ref());

        if let Some(resolved) = resolve_safe_cmcd_nor("/live/stream/seg01.m4s", text) {
            let path_only = resolved
                .split_once('?')
                .map_or(resolved.as_str(), |(p, _)| p);
            assert!(path_only.starts_with('/'));
            assert!(!path_only.contains('\\'));
            assert!(path_only.split('/').all(|seg| seg != ".."));
        }

        let sc_cfg = SignedCookieConfig {
            cookie_name: "ga_stream".to_string(),
            secret: "fuzz-test-secret-0123456789abcdef".to_string(),
            bind_ip: true,
            expired_status: 410,
        };
        let _ = verify_signed_cookie(&sc_cfg, &headers, "/vod/movie.m3u8", "127.0.0.1");

        let rules = RouteCacheRules {
            ignore_query_params: vec!["token".to_string(), "cmcd".to_string()],
            ..RouteCacheRules::default()
        };
        let _ = normalize_cache_query(Some(text), &rules);
    }
});
