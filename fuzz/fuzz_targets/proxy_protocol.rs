#![no_main]

use std::net::SocketAddr;

use gateaegis_core::proxy_protocol::{
    ProxyProtocolVersion, encode_proxy_protocol_header, parse_proxy_v1, parse_proxy_v2,
};
use libfuzzer_sys::fuzz_target;

fn canonical_addr(addr: SocketAddr) -> (std::net::IpAddr, u16) {
    (addr.ip().to_canonical(), addr.port())
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 2048 {
        return;
    }

    if let Ok(hdr) = parse_proxy_v1(data) {
        if let (Some(src), Some(dst)) = (hdr.source, hdr.destination) {
            let encoded = encode_proxy_protocol_header(ProxyProtocolVersion::V1, src, dst);
            let roundtrip = parse_proxy_v1(&encoded).expect("encoded v1 header must re-parse");
            assert_eq!(
                roundtrip.source.map(canonical_addr),
                Some(canonical_addr(src))
            );
            assert_eq!(
                roundtrip.destination.map(canonical_addr),
                Some(canonical_addr(dst))
            );
        }
    }

    if data.len() >= 2 {
        if let Ok(hdr) = parse_proxy_v2(data[0], data[1], &data[2..]) {
            if let (Some(src), Some(dst)) = (hdr.source, hdr.destination) {
                let encoded = encode_proxy_protocol_header(ProxyProtocolVersion::V2, src, dst);
                assert!(encoded.len() >= 16);
                let roundtrip = parse_proxy_v2(encoded[12], encoded[13], &encoded[16..])
                    .expect("encoded v2 header must re-parse");
                assert_eq!(
                    roundtrip.source.map(canonical_addr),
                    Some(canonical_addr(src))
                );
                assert_eq!(
                    roundtrip.destination.map(canonical_addr),
                    Some(canonical_addr(dst))
                );
            }
        }
    }
});
