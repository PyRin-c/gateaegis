//! 100% Pure Safe Rust `HAProxy` **PROXY protocol v1 & v2** inbound parser and outbound encoder
//! (`#![forbid(unsafe_code)]`).
//!
//! # Security Invariants
//! - Inbound PROXY protocol headers MUST ONLY be accepted on connections whose immediate network
//!   peer belongs to `trusted_proxies` (enforced fail-closed by the listener loop before calling
//!   [`read_proxy_protocol_header`]).
//! - Strictly bounds header size (v1 <= 108 bytes; v2 <= 532 bytes including TLVs) and enforces a
//!   tight read deadline so stalled peers cannot exhaust connection permits.
//! - Rejects malformed addresses, embedded NULs, trailing garbage in v1, invalid v2 signatures,
//!   or truncated TLV lengths without panicking.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

/// `HAProxy` PROXY protocol v2 12-byte binary signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// Maximum valid `HAProxy` PROXY protocol v1 header line length (including `\r\n`).
pub const PROXY_V1_MAX_LEN: usize = 108;

/// Maximum accepted `HAProxy` PROXY protocol v2 total header length (16-byte fixed header + payload).
pub const PROXY_V2_MAX_LEN: usize = 532;

/// Outbound PROXY protocol version for upstream connections (`proxy_protocol on` / v2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocolVersion {
    /// `HAProxy` PROXY protocol v1 (ASCII `PROXY TCP4/TCP6 ...`).
    V1,
    /// `HAProxy` PROXY protocol v2 (binary header).
    V2,
}

/// Parsed inbound PROXY protocol header result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyProtocolHeader {
    /// Wire protocol version (`V1` or `V2`).
    pub version: ProxyProtocolVersion,
    /// Client source socket address (`None` for `UNKNOWN` / `LOCAL` health probes).
    pub source: Option<SocketAddr>,
    /// Original destination socket address (`None` for `UNKNOWN` / `LOCAL`).
    pub destination: Option<SocketAddr>,
}

/// Error returned when parsing a PROXY protocol v1/v2 header fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyProtocolError(pub String);

impl fmt::Display for ProxyProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PROXY protocol error: {}", self.0)
    }
}

impl std::error::Error for ProxyProtocolError {}

/// Reads and validates a single `HAProxy` PROXY protocol v1 or v2 header from `io` without
/// over-reading into the subsequent TLS/HTTP payload bytes.
pub async fn read_proxy_protocol_header<R: AsyncRead + Unpin>(
    io: &mut R,
) -> Result<ProxyProtocolHeader, ProxyProtocolError> {
    read_header(io, async |_, _| Ok(0)).await
}

// Only peek after the v1 prefix. V2 still reads its exact length without
// an extra syscall. A short peek is not EOF and must not be retried in a
// busy loop when a peer fragments its header.
pub(crate) async fn read_tcp_proxy_header(
    io: &mut tokio::net::TcpStream,
) -> Result<ProxyProtocolHeader, ProxyProtocolError> {
    read_header(io, async |stream, buf| {
        let n = stream.peek(buf).await?;
        Ok(buf[..n]
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .map_or(0, |pos| pos + 2))
    })
    .await
}

async fn read_header<R: AsyncRead + Unpin>(
    io: &mut R,
    v1_ready: impl AsyncFnOnce(&mut R, &mut [u8]) -> std::io::Result<usize>,
) -> Result<ProxyProtocolHeader, ProxyProtocolError> {
    // Read first 6 bytes to unambiguously distinguish `"PROXY "` (v1) vs v2 binary signature.
    let mut head6 = [0u8; 6];
    io.read_exact(&mut head6)
        .await
        .map_err(|err| ProxyProtocolError(format!("failed reading PROXY header prefix: {err}")))?;

    if &head6 == b"PROXY " {
        let mut line = [0u8; PROXY_V1_MAX_LEN];
        line[..6].copy_from_slice(&head6);
        let mut len = 6;
        let mut chunk = v1_ready(io, &mut line[6..])
            .await
            .map_err(|err| ProxyProtocolError(format!("failed peeking PROXY v1 header: {err}")))?
            .clamp(1, PROXY_V1_MAX_LEN - 6);
        while len < line.len() {
            let end = len + chunk;
            io.read_exact(&mut line[len..end])
                .await
                .map_err(|err| ProxyProtocolError(format!("truncated PROXY v1 header: {err}")))?;
            len = end;
            if &line[len - 2..len] == b"\r\n" {
                return parse_proxy_v1(&line[..len]);
            }
            chunk = 1;
        }
        return Err(ProxyProtocolError(
            "PROXY v1 header exceeded 108-byte limit without CRLF".into(),
        ));
    }

    if head6 == PROXY_V2_SIGNATURE[..6] {
        // PROXY protocol v2: read remaining 10 bytes of the 16-byte fixed header.
        let mut fixed = [0u8; 16];
        fixed[..6].copy_from_slice(&head6);
        io.read_exact(&mut fixed[6..])
            .await
            .map_err(|err| ProxyProtocolError(format!("truncated PROXY v2 fixed header: {err}")))?;
        if fixed[..12] != PROXY_V2_SIGNATURE {
            return Err(ProxyProtocolError("invalid PROXY v2 signature".into()));
        }
        let ver_cmd = fixed[12];
        if (ver_cmd >> 4) != 0x02 {
            return Err(ProxyProtocolError(format!(
                "unsupported PROXY v2 version nibble {:#x}",
                ver_cmd >> 4
            )));
        }
        let payload_len = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
        if 16 + payload_len > PROXY_V2_MAX_LEN {
            return Err(ProxyProtocolError(format!(
                "PROXY v2 payload length {payload_len} exceeds maximum allowed"
            )));
        }
        // IPv4 and IPv6 without TLVs fit here. Larger extensions stay
        // bounded without bloating the future on every connection.
        let mut inline = [0u8; 36];
        let mut large;
        let payload = if payload_len <= inline.len() {
            &mut inline[..payload_len]
        } else {
            large = vec![0u8; payload_len];
            large.as_mut_slice()
        };
        if payload_len > 0 {
            io.read_exact(payload)
                .await
                .map_err(|err| ProxyProtocolError(format!("truncated PROXY v2 payload: {err}")))?;
        }
        return parse_proxy_v2(ver_cmd, fixed[13], payload);
    }

    Err(ProxyProtocolError(
        "connection did not begin with a valid PROXY protocol v1 or v2 header".into(),
    ))
}

/// Parses a complete PROXY protocol v1 header line (including trailing `\r\n`).
pub fn parse_proxy_v1(raw: &[u8]) -> Result<ProxyProtocolHeader, ProxyProtocolError> {
    if raw.len() > PROXY_V1_MAX_LEN || !raw.ends_with(b"\r\n") {
        return Err(ProxyProtocolError("invalid PROXY v1 framing".into()));
    }
    let body = &raw[..raw.len() - 2];
    if body.contains(&b'\r') || body.contains(&b'\n') || body.contains(&0) {
        return Err(ProxyProtocolError(
            "PROXY v1 header contains forbidden control bytes".into(),
        ));
    }
    let text = core::str::from_utf8(body)
        .map_err(|_| ProxyProtocolError("PROXY v1 header is not valid ASCII/UTF-8".into()))?;
    let mut parts = text.split(' ');
    if parts.next() != Some("PROXY") {
        return Err(ProxyProtocolError("missing PROXY v1 prefix".into()));
    }
    let proto = parts
        .next()
        .ok_or_else(|| ProxyProtocolError("missing PROXY v1 protocol family".into()))?;
    if proto == "UNKNOWN" {
        return Ok(ProxyProtocolHeader {
            version: ProxyProtocolVersion::V1,
            source: None,
            destination: None,
        });
    }
    let src_ip_s = parts
        .next()
        .ok_or_else(|| ProxyProtocolError("missing PROXY v1 src IP".into()))?;
    let dst_ip_s = parts
        .next()
        .ok_or_else(|| ProxyProtocolError("missing PROXY v1 dst IP".into()))?;
    let src_port_s = parts
        .next()
        .ok_or_else(|| ProxyProtocolError("missing PROXY v1 src port".into()))?;
    let dst_port_s = parts
        .next()
        .ok_or_else(|| ProxyProtocolError("missing PROXY v1 dst port".into()))?;
    if parts.next().is_some() {
        return Err(ProxyProtocolError(
            "unexpected trailing fields in PROXY v1 header".into(),
        ));
    }
    let src_port: u16 = src_port_s
        .parse()
        .map_err(|_| ProxyProtocolError("invalid PROXY v1 src port".into()))?;
    let dst_port: u16 = dst_port_s
        .parse()
        .map_err(|_| ProxyProtocolError("invalid PROXY v1 dst port".into()))?;

    let (src_ip, dst_ip) = match proto {
        "TCP4" => {
            let s: Ipv4Addr = src_ip_s
                .parse()
                .map_err(|_| ProxyProtocolError("invalid TCP4 src IP".into()))?;
            let d: Ipv4Addr = dst_ip_s
                .parse()
                .map_err(|_| ProxyProtocolError("invalid TCP4 dst IP".into()))?;
            (IpAddr::V4(s), IpAddr::V4(d))
        }
        "TCP6" => {
            let s: Ipv6Addr = src_ip_s
                .parse()
                .map_err(|_| ProxyProtocolError("invalid TCP6 src IP".into()))?;
            let d: Ipv6Addr = dst_ip_s
                .parse()
                .map_err(|_| ProxyProtocolError("invalid TCP6 dst IP".into()))?;
            (IpAddr::V6(s), IpAddr::V6(d))
        }
        other => {
            return Err(ProxyProtocolError(format!(
                "unsupported PROXY v1 protocol '{other}'"
            )));
        }
    };

    Ok(ProxyProtocolHeader {
        version: ProxyProtocolVersion::V1,
        source: Some(SocketAddr::new(src_ip, src_port)),
        destination: Some(SocketAddr::new(dst_ip, dst_port)),
    })
}

/// Parses a PROXY protocol v2 command, family/transport byte, and payload.
pub fn parse_proxy_v2(
    ver_cmd: u8,
    fam_proto: u8,
    payload: &[u8],
) -> Result<ProxyProtocolHeader, ProxyProtocolError> {
    let cmd = ver_cmd & 0x0f;
    match cmd {
        0x00 => {
            // LOCAL command (health probe / direct proxy connection).
            Ok(ProxyProtocolHeader {
                version: ProxyProtocolVersion::V2,
                source: None,
                destination: None,
            })
        }
        0x01 => {
            // PROXY command
            let family = fam_proto >> 4;
            let transport = fam_proto & 0x0f;
            match (family, transport) {
                (0x00, 0x00) => Ok(ProxyProtocolHeader {
                    version: ProxyProtocolVersion::V2,
                    source: None,
                    destination: None,
                }),
                (0x01, 0x01 | 0x02) => {
                    // AF_INET (12 bytes address block + optional TLVs)
                    if payload.len() < 12 {
                        return Err(ProxyProtocolError(
                            "PROXY v2 IPv4 payload shorter than 12 bytes".into(),
                        ));
                    }
                    let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                    let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
                    let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                    let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
                    validate_v2_tlvs(&payload[12..])?;
                    Ok(ProxyProtocolHeader {
                        version: ProxyProtocolVersion::V2,
                        source: Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                        destination: Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
                    })
                }
                (0x02, 0x01 | 0x02) => {
                    // AF_INET6 (36 bytes address block + optional TLVs)
                    if payload.len() < 36 {
                        return Err(ProxyProtocolError(
                            "PROXY v2 IPv6 payload shorter than 36 bytes".into(),
                        ));
                    }
                    let mut src_oct = [0u8; 16];
                    let mut dst_oct = [0u8; 16];
                    src_oct.copy_from_slice(&payload[0..16]);
                    dst_oct.copy_from_slice(&payload[16..32]);
                    let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                    let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
                    validate_v2_tlvs(&payload[36..])?;
                    Ok(ProxyProtocolHeader {
                        version: ProxyProtocolVersion::V2,
                        source: Some(SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::from(src_oct)),
                            src_port,
                        )),
                        destination: Some(SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::from(dst_oct)),
                            dst_port,
                        )),
                    })
                }
                (0x03, 0x01 | 0x02) => {
                    // AF_UNIX (216 bytes)
                    if payload.len() < 216 {
                        return Err(ProxyProtocolError(
                            "PROXY v2 UNIX payload shorter than 216 bytes".into(),
                        ));
                    }
                    validate_v2_tlvs(&payload[216..])?;
                    Ok(ProxyProtocolHeader {
                        version: ProxyProtocolVersion::V2,
                        source: None,
                        destination: None,
                    })
                }
                _ => Err(ProxyProtocolError(format!(
                    "unsupported PROXY v2 family/transport {fam_proto:#x}"
                ))),
            }
        }
        other => Err(ProxyProtocolError(format!(
            "unsupported PROXY v2 command {other:#x}"
        ))),
    }
}

fn validate_v2_tlvs(mut slice: &[u8]) -> Result<(), ProxyProtocolError> {
    while !slice.is_empty() {
        if slice.len() < 3 {
            return Err(ProxyProtocolError("truncated PROXY v2 TLV header".into()));
        }
        let len = usize::from(u16::from_be_bytes([slice[1], slice[2]]));
        if slice.len() < 3 + len {
            return Err(ProxyProtocolError("truncated PROXY v2 TLV value".into()));
        }
        slice = &slice[3 + len..];
    }
    Ok(())
}

/// Encodes an outbound `HAProxy` PROXY protocol v1 or v2 header for an upstream TCP connection.
pub fn encode_proxy_protocol_header(
    version: ProxyProtocolVersion,
    src: SocketAddr,
    dst: SocketAddr,
) -> Vec<u8> {
    let src_ip = src.ip().to_canonical();
    let dst_ip = dst.ip().to_canonical();
    match version {
        ProxyProtocolVersion::V1 => match (src_ip, dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                format!("PROXY TCP4 {s} {d} {} {}\r\n", src.port(), dst.port()).into_bytes()
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                format!("PROXY TCP6 {s} {d} {} {}\r\n", src.port(), dst.port()).into_bytes()
            }
            (IpAddr::V4(s), IpAddr::V6(d)) => {
                let s6 = s.to_ipv6_mapped();
                format!("PROXY TCP6 {s6} {d} {} {}\r\n", src.port(), dst.port()).into_bytes()
            }
            (IpAddr::V6(s), IpAddr::V4(d)) => {
                let d6 = d.to_ipv6_mapped();
                format!("PROXY TCP6 {s} {d6} {} {}\r\n", src.port(), dst.port()).into_bytes()
            }
        },
        ProxyProtocolVersion::V2 => match (src_ip, dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut out = Vec::with_capacity(28);
                out.extend_from_slice(&PROXY_V2_SIGNATURE);
                out.push(0x21); // version 2, PROXY
                out.push(0x11); // AF_INET, STREAM
                out.extend_from_slice(&12u16.to_be_bytes());
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
                out.extend_from_slice(&src.port().to_be_bytes());
                out.extend_from_slice(&dst.port().to_be_bytes());
                out
            }
            (s, d) => {
                let s6 = match s {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                let d6 = match d {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                let mut out = Vec::with_capacity(52);
                out.extend_from_slice(&PROXY_V2_SIGNATURE);
                out.push(0x21); // version 2, PROXY
                out.push(0x21); // AF_INET6, STREAM
                out.extend_from_slice(&36u16.to_be_bytes());
                out.extend_from_slice(&s6.octets());
                out.extend_from_slice(&d6.octets());
                out.extend_from_slice(&src.port().to_be_bytes());
                out.extend_from_slice(&dst.port().to_be_bytes());
                out
            }
        },
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn proxy_protocol_v1_and_v2_roundtrip_leaves_payload_intact() {
        let src: SocketAddr = "203.0.113.42:54321".parse().expect("src");
        let dst: SocketAddr = "198.51.100.10:443".parse().expect("dst");

        for ver in [ProxyProtocolVersion::V1, ProxyProtocolVersion::V2] {
            let mut wire = encode_proxy_protocol_header(ver, src, dst);
            wire.extend_from_slice(b"GET / HTTP/1.1\r\n");
            let mut cursor = std::io::Cursor::new(wire);
            let parsed = read_proxy_protocol_header(&mut cursor)
                .await
                .expect("parse");
            assert_eq!(parsed.version, ver);
            assert_eq!(parsed.source, Some(src));
            assert_eq!(parsed.destination, Some(dst));
            let mut rest = Vec::new();
            cursor.read_to_end(&mut rest).await.expect("rest");
            assert_eq!(rest, b"GET / HTTP/1.1\r\n");
        }

        // IPv6 v2 roundtrip
        let src6: SocketAddr = "[2001:db8::1]:44444".parse().expect("src6");
        let dst6: SocketAddr = "[2001:db8::2]:443".parse().expect("dst6");
        let wire6 = encode_proxy_protocol_header(ProxyProtocolVersion::V2, src6, dst6);
        let mut cursor6 = std::io::Cursor::new(wire6);
        let parsed6 = read_proxy_protocol_header(&mut cursor6)
            .await
            .expect("parse v6");
        assert_eq!(parsed6.source, Some(src6));
        assert_eq!(parsed6.destination, Some(dst6));
    }

    #[tokio::test]
    async fn tcp_v1_reads_only_one_line_at_each_split_and_max_length() {
        use tokio::{
            io::AsyncWriteExt,
            net::{TcpListener, TcpStream},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut sender = TcpStream::connect(listener.local_addr().expect("address"))
            .await
            .expect("connect");
        sender.set_nodelay(true).expect("nodelay");
        let (mut reader, _) = listener.accept().await.expect("accept");
        let mut line = b"PROXY UNKNOWN ".to_vec();
        line.resize(PROXY_V1_MAX_LEN - 2, b'x');
        line.extend_from_slice(b"\r\n");
        let tail = b"\x16\x03\x01\0\x03ABC";
        for split in 0..=line.len() {
            let mut frame = line[split..].to_vec();
            frame.extend_from_slice(tail);
            let ((), ()) = tokio::join!(
                async {
                    sender.write_all(&line[..split]).await.expect("prefix");
                    tokio::task::yield_now().await;
                    sender.write_all(&frame).await.expect("frame");
                },
                async {
                    let hdr = read_tcp_proxy_header(&mut reader).await.expect("valid");
                    assert_eq!(hdr.source, None);
                    let mut got = [0u8; 8];
                    reader.read_exact(&mut got).await.expect("tail");
                    assert_eq!(&got, tail);
                }
            );
        }
        line.insert(16, b'x');
        sender.write_all(&line).await.expect("long");
        assert!(read_tcp_proxy_header(&mut reader).await.is_err());
    }

    #[tokio::test]
    async fn v2_inline_and_large_tlvs_preserve_the_next_frame() {
        for len in [12usize, 36, 37, PROXY_V2_MAX_LEN - 16] {
            let mut wire = PROXY_V2_SIGNATURE.to_vec();
            wire.extend_from_slice(&[0x21, 0x11]);
            wire.extend_from_slice(&u16::try_from(len).expect("length").to_be_bytes());
            wire.resize(28, 0);
            if len > 12 {
                wire.push(0x04);
                wire.extend_from_slice(&u16::try_from(len - 15).expect("tlv").to_be_bytes());
                wire.resize(16 + len, 0);
            }
            wire.extend_from_slice(b"GET");
            let mut input = wire.as_slice();
            let header = read_proxy_protocol_header(&mut input).await.expect("v2");
            assert!(header.source.is_some());
            assert_eq!(input, b"GET");
        }
        assert!(parse_proxy_v2(0x21, 0x11, &[0; 13]).is_err());
        let mut invalid = PROXY_V2_SIGNATURE.to_vec();
        invalid.extend_from_slice(&[0x21, 0x11, 0x02, 0x05]);
        assert!(
            read_proxy_protocol_header(&mut invalid.as_slice())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_malformed_proxy_headers() {
        let mut bad = std::io::Cursor::new(b"GET / HTTP/1.1\r\n\r\n".to_vec());
        assert!(read_proxy_protocol_header(&mut bad).await.is_err());

        let mut bad_v1 = std::io::Cursor::new(b"PROXY TCP4 999.1.1.1 1.1.1.1 80 80\r\n".to_vec());
        assert!(read_proxy_protocol_header(&mut bad_v1).await.is_err());
    }

    #[test]
    fn ipv4_mapped_ipv6_canonical_roundtrip_v1_and_v2() {
        let raw_v1 = b"PROXY TCP6 ::ffff:198.51.100.1 ::ffff:203.0.113.2 12345 443\r\n";
        let parsed = parse_proxy_v1(raw_v1).expect("parse v1 mapped");
        let src = parsed.source.expect("src");
        let dst = parsed.destination.expect("dst");

        for ver in [ProxyProtocolVersion::V1, ProxyProtocolVersion::V2] {
            let encoded = encode_proxy_protocol_header(ver, src, dst);
            let roundtrip = match ver {
                ProxyProtocolVersion::V1 => parse_proxy_v1(&encoded).expect("reparse v1"),
                ProxyProtocolVersion::V2 => {
                    parse_proxy_v2(encoded[12], encoded[13], &encoded[16..]).expect("reparse v2")
                }
            };
            assert_eq!(
                roundtrip.source.map(|s| (s.ip().to_canonical(), s.port())),
                Some((src.ip().to_canonical(), src.port()))
            );
            assert_eq!(
                roundtrip
                    .destination
                    .map(|d| (d.ip().to_canonical(), d.port())),
                Some((dst.ip().to_canonical(), dst.port()))
            );
        }
    }
}
