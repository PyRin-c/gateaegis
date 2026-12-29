//! HTTP security normalization, `Host`/`:authority`/SNI coalescing validation (`400`/`413`/`421`),
//! zero-dependency canonical IPv4/IPv6 CIDR matching, and PQC header sanitization/propagation.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use gateaegis_tls::{GateAegisCertResolver, KeyAlgorithmClass, NegotiatedTlsInfo};
use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, Version};

/// Internal header carrying the negotiated TLS protocol version (`"TLSv1.3"` / `"TLSv1.2"`).
pub const HDR_TLS_VERSION: HeaderName = HeaderName::from_static("sec-gateaegis-tls-version");
/// Internal header carrying the negotiated TLS key exchange group (e.g. `"X25519MLKEM768"`).
pub const HDR_TLS_KX: HeaderName = HeaderName::from_static("sec-gateaegis-tls-kx");
/// Internal header carrying `"true"` or `"false"` indicating whether PQ/hybrid KX was negotiated.
pub const HDR_PQC_KX: HeaderName = HeaderName::from_static("sec-gateaegis-pqc-kx");
/// Internal header carrying the server certificate algorithm class (`"mldsa"`, `"ecdsa"`, `"ed25519"`, `"rsa"`).
pub const HDR_TLS_AUTH: HeaderName = HeaderName::from_static("sec-gateaegis-tls-auth");
/// Internal header carrying the computed JA4 TLS `ClientHello` fingerprint (when `enable_ja4 = true`).
pub const HDR_TLS_JA4: HeaderName = HeaderName::from_static("sec-gateaegis-tls-ja4");
/// Internal header carrying the verified mTLS peer X.509-SVID SPIFFE ID (`spiffe://...`).
pub const HDR_PEER_SPIFFE_ID: HeaderName = HeaderName::from_static("sec-gateaegis-peer-spiffe-id");

/// Validated IPv4 or IPv6 CIDR network prefix (zero external dependencies; canonicalizes
/// IPv4-mapped IPv6 addresses such as `::ffff:10.0.0.1` for dual-stack listeners).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpNet {
    /// IPv4 network prefix (`addr / prefix_len`, `0..=32`).
    V4 {
        /// Network base address (masked).
        network: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`addr / prefix_len`, `0..=128`).
    V6 {
        /// Network base address (masked).
        network: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpNet {
    /// Parses a CIDR string (`"10.0.0.0/8"`, `"::1/128"`) or single IP (`"127.0.0.1"`).
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .parse()
                .map_err(|_| format!("invalid IP address in CIDR '{input}'"))?;
            let prefix_len: u8 = prefix_part
                .parse()
                .map_err(|_| format!("invalid prefix length in CIDR '{input}'"))?;
            // Canonicalize IPv4-mapped IPv6 CIDRs only when prefix >= 96; reject ambiguous ones.
            match ip {
                IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                    if !(96..=128).contains(&prefix_len) {
                        return Err(format!(
                            "invalid IPv4-mapped IPv6 CIDR prefix length in '{input}'"
                        ));
                    }
                    let v4 = v6
                        .to_ipv4_mapped()
                        .ok_or_else(|| format!("invalid IPv4-mapped IPv6 '{input}'"))?;
                    Self::from_ip_and_prefix(IpAddr::V4(v4), prefix_len - 96)
                }
                other => Self::from_ip_and_prefix(other, prefix_len),
            }
        } else {
            let ip: IpAddr = trimmed
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid IP or CIDR '{input}'"))?
                .to_canonical();
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Self::from_ip_and_prefix(ip, max_prefix)
        }
    }

    fn from_ip_and_prefix(ip: IpAddr, prefix_len: u8) -> Result<Self, String> {
        match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(format!("IPv4 CIDR prefix length {prefix_len} exceeds 32"));
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - u32::from(prefix_len))
                };
                Ok(Self::V4 {
                    network: Ipv4Addr::from(u32::from(v4) & mask),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(format!("IPv6 CIDR prefix length {prefix_len} exceeds 128"));
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - u32::from(prefix_len))
                };
                Ok(Self::V6 {
                    network: Ipv6Addr::from(u128::from(v6) & mask),
                    prefix_len,
                })
            }
        }
    }

    /// Returns `true` if `ip` (after IPv4-mapped IPv6 canonicalization) belongs to this prefix.
    pub fn contains(self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        match (self, canonical) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => {
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - u32::from(prefix_len))
                };
                (u32::from(v4) & mask) == u32::from(network)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => {
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - u32::from(prefix_len))
                };
                (u128::from(v6) & mask) == u128::from(network)
            }
            _ => false,
        }
    }
}

/// HTTP-level request validation rejection paired with its RFC-mandated status code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestRejection {
    /// HTTP status code (`400 Bad Request`, `413 Payload Too Large`, or `421 Misdirected Request`).
    pub status: StatusCode,
    /// Short, secret-free diagnostic reason.
    pub reason: &'static str,
}

impl fmt::Display for RequestRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.reason)
    }
}

/// Strictly validates `Content-Length` and `Transfer-Encoding` headers against RFC 9110 §8.6 /
/// RFC 9112 §6.1 / §6.3 and enforces `max_body_bytes`.
pub fn validate_content_length(
    headers: &HeaderMap,
    max_body_bytes: usize,
) -> Result<(), RequestRejection> {
    let mut te_iter = headers.get_all(http::header::TRANSFER_ENCODING).iter();
    let has_te = if let Some(first_te) = te_iter.next() {
        if te_iter.next().is_some() {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "duplicate Transfer-Encoding headers are forbidden",
            });
        }
        let te_raw = first_te
            .to_str()
            .map_err(|_| RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "non-ASCII Transfer-Encoding header",
            })?
            .trim();
        if !te_raw.eq_ignore_ascii_case("chunked") {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "unsupported or stacked Transfer-Encoding coding (only single 'chunked' is accepted)",
            });
        }
        true
    } else {
        false
    };

    let mut cl_iter = headers.get_all(http::header::CONTENT_LENGTH).iter();

    let Some(first_cl) = cl_iter.next() else {
        return Ok(());
    };
    if cl_iter.next().is_some() {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "duplicate Content-Length headers are forbidden",
        });
    }
    if has_te {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "simultaneous Transfer-Encoding and Content-Length headers are forbidden",
        });
    }

    let raw = first_cl
        .to_str()
        .map_err(|_| RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "non-ASCII Content-Length header",
        })?
        .trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "malformed Content-Length header (must be 1*DIGIT)",
        });
    }

    let Ok(parsed_len) = raw.parse::<usize>() else {
        return Err(RequestRejection {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            reason: "request body exceeds configured max_body_bytes",
        });
    };
    if parsed_len > max_body_bytes {
        return Err(RequestRejection {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            reason: "request body exceeds configured max_body_bytes",
        });
    }
    Ok(())
}

/// Extracts and strictly validates the normalized lowercase host (without port or trailing dot)
/// from HTTP/1.1 `Host` and/or HTTP/2 `:authority`.
///
/// # Security Invariants
/// - Allowlist host validation: accepts only canonical `[IPv6]`, `IPv4`, or RFC 1123 DNS hostnames
///   (blocks `?`, `#`, `%`, `@`, `::1` unbracketed IPv6, and open-redirect injections).
/// - Multiple `Host` headers are rejected (`400 Bad Request`).
/// - When both URI `:authority` and `Host` header are present, both host **and** explicit port
///   must match exactly (`400 Bad Request` on disagreement).
/// - Port numbers must be valid non-zero `u16` (`1..=65535`).
pub fn extract_and_validate_host<B>(req: &Request<B>) -> Result<String, RequestRejection> {
    let mut host_iter = req.headers().get_all(http::header::HOST).iter();
    let header_auth = match (host_iter.next(), host_iter.next()) {
        (None, _) => None,
        (Some(val), None) => {
            let s = val.to_str().map_err(|_| RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "non-ASCII Host header",
            })?;
            let parsed = parse_authority(s)?;
            // Duplicate Host values have already been rejected. Identical
            // wire bytes require only one validation and one owned name.
            if req.uri().authority().is_some_and(|auth| auth.as_str() == s) {
                return Ok(parsed.0);
            }
            Some(parsed)
        }
        (Some(_), Some(_)) => {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "duplicate Host headers are forbidden",
            });
        }
    };

    let uri_auth = match req.uri().authority() {
        Some(auth) => Some(parse_authority(auth.as_str())?),
        None => None,
    };

    match (uri_auth, header_auth) {
        (Some((u_host, u_port)), Some((h_host, h_port))) => {
            if u_host != h_host || u_port != h_port {
                return Err(RequestRejection {
                    status: StatusCode::BAD_REQUEST,
                    reason: "URI authority and Host header disagree",
                });
            }
            Ok(u_host)
        }
        (Some((u_host, _)), None) => Ok(u_host),
        (None, Some((h_host, _))) => Ok(h_host),
        (None, None) => {
            if req.version() == Version::HTTP_10 {
                Ok(String::new())
            } else {
                Err(RequestRejection {
                    status: StatusCode::BAD_REQUEST,
                    reason: "missing Host / :authority",
                })
            }
        }
    }
}

fn parse_port(port_str: &str) -> Result<u16, RequestRejection> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "invalid port in Host / :authority",
        });
    }
    let port = port_str.parse::<u16>().map_err(|_| RequestRejection {
        status: StatusCode::BAD_REQUEST,
        reason: "port out of range in Host / :authority",
    })?;
    if port == 0 {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "port 0 is forbidden in Host / :authority",
        });
    }
    Ok(port)
}

pub(crate) fn parse_authority(raw: &str) -> Result<(String, Option<u16>), RequestRejection> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "malformed Host / :authority",
        });
    }

    // 1. Bracketed IPv6 literal (`[2001:db8::1]` or `[::1]:8443`).
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_str, after)) = rest.split_once(']') else {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "unterminated IPv6 literal in Host",
            });
        };
        let port = if let Some(port_str) = after.strip_prefix(':') {
            Some(parse_port(port_str)?)
        } else if after.is_empty() {
            None
        } else {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "trailing characters after IPv6 Host",
            });
        };
        let addr: Ipv6Addr = ipv6_str.parse().map_err(|_| RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "invalid IPv6 address in Host",
        })?;
        // Canonical RFC 5952 representation.
        return Ok((format!("[{addr}]"), port));
    }

    // Reject unbracketed IPv6 or multiple colons.
    let (host_raw, port) = if let Some((h, port_str)) = trimmed.split_once(':') {
        if port_str.contains(':') {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "unbracketed IPv6 or multiple colons in Host",
            });
        }
        (h, Some(parse_port(port_str)?))
    } else {
        (trimmed, None)
    };

    // 2. IPv4 literal (`127.0.0.1`).
    if let Ok(v4) = host_raw.parse::<Ipv4Addr>() {
        return Ok((v4.to_string(), port));
    }

    // 3. Strict DNS hostname allowlist (RFC 1123; single optional trailing dot).
    let no_trailing = host_raw.strip_suffix('.').unwrap_or(host_raw);
    if no_trailing.is_empty()
        || no_trailing.len() > 253
        || no_trailing.starts_with('.')
        || no_trailing.ends_with('.')
        || no_trailing.contains("..")
    {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "invalid hostname syntax in Host / :authority",
        });
    }

    for label in no_trailing.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "illegal character or label length in Host / :authority",
            });
        }
    }

    Ok((no_trailing.to_ascii_lowercase(), port))
}

/// Verifies that an HTTP request arriving over a TLS connection does not violate TLS SNI /
/// certificate boundaries via HTTP/2 connection coalescing (RFC 9113 §9.1.1).
///
/// Cross-SNI requests must match a dedicated certificate. Without SNI and
/// with strict mode disabled, an unregistered host may use the default,
/// but a registered host must match one of its own certificate IDs.
pub fn check_sni_host_coalescing(
    tls: &NegotiatedTlsInfo,
    request_host: &str,
    resolver: &GateAegisCertResolver,
    strict_sni: bool,
) -> Result<(), RequestRejection> {
    if request_host.is_empty() {
        return Err(RequestRejection {
            status: StatusCode::MISDIRECTED_REQUEST,
            reason: "empty Host is forbidden over TLS",
        });
    }

    if let Some(sni) = &tls.server_name {
        if sni.eq_ignore_ascii_case(request_host) {
            return Ok(());
        }
        // Host differs from connection SNI: only permit coalescing when `request_host` strictly
        // matches the exact same certificate (supports dual-cert per host without `default_cert`
        // fallback).
        match &tls.certificate_id {
            Some(conn_cert_id)
                if resolver.host_matches_certificate_id(request_host, conn_cert_id) =>
            {
                Ok(())
            }
            _ => Err(RequestRejection {
                status: StatusCode::MISDIRECTED_REQUEST,
                reason: "request Host does not match TLS SNI / certificate security boundary",
            }),
        }
    } else if strict_sni {
        Err(RequestRejection {
            status: StatusCode::MISDIRECTED_REQUEST,
            reason: "missing TLS SNI under strict_sni",
        })
    } else {
        // SNI-less connection under `strict_sni = false`: forbid targeting a host that owns a
        // distinct dedicated certificate.
        if resolver.host_has_distinct_certificate(request_host, tls.certificate_id.as_deref()) {
            return Err(RequestRejection {
                status: StatusCode::MISDIRECTED_REQUEST,
                reason: "SNI-less TLS connection cannot target a host bound to a distinct certificate",
            });
        }
        Ok(())
    }
}

/// Strictly validates and canonicalizes a URL path per RFC 3986 §6.2.2.2:
/// - Rejects control bytes, non-ASCII raw bytes, `//`, `\`, `%00`, `%2f`, `%5c`, truncated or
///   invalid `%XX` escapes.
/// - Decodes percent-encoded RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
///   and uppercases remaining valid `%XX` escapes so routing/ACL checks and upstream forwarding
///   never disagree on paths such as `/%61dmin` or `/shell.%70hp`.
/// - Rejects `.` / `..` segments and semicolon-parameter dot segments (`..;`) after decoding.
pub fn validate_and_normalize_path(raw_path: &str) -> Result<String, RequestRejection> {
    if raw_path.is_empty() || !raw_path.starts_with('/') {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "request path must start with '/'",
        });
    }
    if raw_path.contains("//")
        || raw_path.contains('\\')
        || raw_path.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "request path contains forbidden characters or duplicate slashes",
        });
    }

    let bytes = raw_path.as_bytes();
    let normalized = if bytes.contains(&b'%') {
        let mut out = String::with_capacity(raw_path.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err(RequestRejection {
                        status: StatusCode::BAD_REQUEST,
                        reason: "truncated percent-encoding in path",
                    });
                }
                let Some(decoded) = decode_hex_byte(bytes[i + 1], bytes[i + 2]) else {
                    return Err(RequestRejection {
                        status: StatusCode::BAD_REQUEST,
                        reason: "invalid hex escape in path",
                    });
                };
                if decoded < 0x20 || decoded == 0x7f || decoded == b'/' || decoded == b'\\' {
                    return Err(RequestRejection {
                        status: StatusCode::BAD_REQUEST,
                        reason: "forbidden percent-encoded byte in path",
                    });
                }
                if is_rfc3986_unreserved(decoded) {
                    out.push(char::from(decoded));
                } else {
                    out.push('%');
                    out.push(to_upper_hex(decoded >> 4));
                    out.push(to_upper_hex(decoded & 0x0f));
                }
                i += 3;
            } else {
                out.push(char::from(bytes[i]));
                i += 1;
            }
        }
        out
    } else {
        raw_path.to_owned()
    };

    // Reject `.` / `..` segments as well as semicolon-parameter variants (`..;`, `.;`).
    for segment in normalized.split('/').skip(1) {
        let base = segment.split(';').next().unwrap_or(segment);
        if segment == "." || segment == ".." || base == "." || base == ".." {
            return Err(RequestRejection {
                status: StatusCode::BAD_REQUEST,
                reason: "dot-segment path traversal is forbidden",
            });
        }
    }

    Ok(normalized)
}

/// Replaces the path portion of `uri` with `canonical_path` while preserving any query string,
/// scheme, and authority so downstream handlers reading `req.uri().path()` observe the exact same
/// canonical path used for routing and ACLs.
pub fn rewrite_uri_path(uri: &Uri, canonical_path: &str) -> Result<Uri, RequestRejection> {
    let mut parts = uri.clone().into_parts();
    let mut path_and_query =
        String::with_capacity(canonical_path.len() + uri.query().map_or(0, |q| q.len() + 1));
    path_and_query.push_str(canonical_path);
    if let Some(q) = uri.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let pq = http::uri::PathAndQuery::from_maybe_shared(bytes::Bytes::from(path_and_query))
        .map_err(|_| RequestRejection {
            status: StatusCode::BAD_REQUEST,
            reason: "failed to construct canonical request URI",
        })?;
    parts.path_and_query = Some(pq);
    Uri::from_parts(parts).map_err(|_| RequestRejection {
        status: StatusCode::BAD_REQUEST,
        reason: "failed to rebuild canonical request URI",
    })
}

const fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn to_upper_hex(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((decode_hex_nibble(hi)? << 4) | decode_hex_nibble(lo)?)
}

/// Keep the original bytes and ordering, but redact credentials in `HeaderValue::Debug`.
/// Iterating over values also covers repeated Cookie and Set-Cookie fields.
pub(crate) fn mark_sensitive_headers(headers: &mut HeaderMap) {
    for (name, value) in headers {
        if matches!(
            name.as_str(),
            "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
        ) {
            value.set_sensitive(true);
        }
    }
}

/// Strips untrusted `Forwarded` / `X-Forwarded-*` headers (including underscore variants when
/// `peer_ip` is outside `trusted_proxies`), **unconditionally** strips external `Sec-GateAegis-*`
/// / `Sec_GateAegis_*` headers, and strips client-nominated `Connection` hop-by-hop headers
/// BEFORE GateAegis injects verified telemetry or runs `early_request_filter` (preventing
/// RFC 9110 §7.6.1 header-deletion gadgets). Marks credentials and cookies as sensitive.
pub fn sanitize_incoming_headers(
    headers: &mut HeaderMap,
    peer_ip: IpAddr,
    trusted_proxies: &[IpNet],
) -> bool {
    sanitize_route_headers(headers, peer_ip, trusted_proxies, false)
}

pub(crate) fn sanitize_route_headers(
    headers: &mut HeaderMap,
    peer_ip: IpAddr,
    trusted_proxies: &[IpNet],
    nginx: bool,
) -> bool {
    // 1. Apply client-nominated `Connection` header deletions over raw bytes (so obs-text bytes
    //    never fail open), while protecting framing/WebSocket/internal headers.
    if headers.contains_key(http::header::CONNECTION) {
        let mut nominated: Vec<HeaderName> = Vec::new();
        for val in headers.get_all(http::header::CONNECTION) {
            for raw_token in val.as_bytes().split(|&b| b == b',') {
                let trimmed = trim_ascii_ows(raw_token);
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(hdr_name) = HeaderName::from_bytes(trimmed) {
                    let lower = hdr_name.as_str();
                    if !is_protected_from_connection_deletion(lower) {
                        nominated.push(hdr_name);
                    }
                }
            }
        }
        for key in nominated {
            headers.remove(&key);
        }
    }

    // Check both separator-folded families in one pass over distinct names.
    // Collect before removing to preserve the order of duplicate values.
    let is_trusted_proxy = trusted_proxies.iter().any(|net| net.contains(peer_ip));
    let mut stripped = Vec::new();
    for name in headers.keys() {
        if is_sec_gateaegis_header(name.as_str())
            || (!is_trusted_proxy
                && (is_forwarding_header_folded(name.as_str())
                    || nginx && is_x_forwarded_family(name.as_str())))
        {
            stripped.push(name.clone());
        }
    }
    for name in stripped {
        headers.remove(name);
    }
    mark_sensitive_headers(headers);
    is_trusted_proxy
}

fn is_x_forwarded_family(name: &str) -> bool {
    name.as_bytes().get(..12).is_some_and(|prefix| {
        prefix
            .iter()
            .zip(b"x-forwarded-")
            .all(|(&byte, &expected)| byte == expected || expected == b'-' && byte == b'_')
    })
}

/// Returns `true` if `lower` begins with `sec-gateaegis-` under any `-`/`_` separator permutation.
pub(crate) fn is_sec_gateaegis_header(lower: &str) -> bool {
    let b = lower.as_bytes();
    b.len() >= 14
        && &b[..3] == b"sec"
        && matches!(b[3], b'-' | b'_')
        && &b[4..13] == b"gateaegis"
        && matches!(b[13], b'-' | b'_')
}

/// Returns `true` if `lower` matches `forwarded`, `x-forwarded-{for,proto,host,port}`, or
/// `x-real-ip` under any `-`/`_` separator permutation (zero allocations).
pub(crate) fn is_forwarding_header_folded(lower: &str) -> bool {
    if !lower.starts_with('x') {
        return lower == "forwarded";
    }
    let eq_folded = |target: &[u8]| -> bool {
        let b = lower.as_bytes();
        if b.len() != target.len() {
            return false;
        }
        b.iter().zip(target.iter()).all(|(&x, &y)| {
            if y == b'-' {
                x == b'-' || x == b'_'
            } else {
                x == y
            }
        })
    };
    eq_folded(b"x-forwarded-for")
        || eq_folded(b"x-forwarded-proto")
        || eq_folded(b"x-forwarded-host")
        || eq_folded(b"x-forwarded-port")
        || eq_folded(b"x-real-ip")
}

fn trim_ascii_ows(mut slice: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = slice.split_first() {
        if first == b' ' || first == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = slice.split_last() {
        if last == b' ' || last == b'\t' {
            slice = rest;
        } else {
            break;
        }
    }
    slice
}

fn is_protected_from_connection_deletion(lower: &str) -> bool {
    matches!(
        lower,
        "host" | "content-length" | "content-type" | "transfer-encoding" | "connection" | "upgrade"
    ) || is_forwarding_header_folded(lower)
        || is_sec_gateaegis_header(lower)
        || lower.starts_with("sec-websocket-")
}

/// Injects verified TLS/PQC negotiation telemetry headers into `headers` (for trusted internal
/// backends when `propagate_pqc_headers = true`).
pub fn inject_pqc_telemetry_headers(headers: &mut HeaderMap, tls: Option<&NegotiatedTlsInfo>) {
    let Some(tls) = tls else {
        headers.insert(HDR_TLS_VERSION, HeaderValue::from_static("none"));
        headers.insert(HDR_PQC_KX, HeaderValue::from_static("false"));
        return;
    };

    let version_str = match tls.protocol_version {
        Some(gateaegis_tls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(gateaegis_tls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "unknown",
    };
    headers.insert(HDR_TLS_VERSION, HeaderValue::from_static(version_str));

    if let Some(kx) = tls.key_exchange_group
        && let Ok(val) = HeaderValue::from_str(&format!("{kx:?}"))
    {
        headers.insert(HDR_TLS_KX, val);
    }

    let pqc_val = if tls.is_post_quantum_kx {
        "true"
    } else {
        "false"
    };
    headers.insert(HDR_PQC_KX, HeaderValue::from_static(pqc_val));

    if let Some(alg) = tls.server_cert_algorithm {
        let auth_label = match alg {
            KeyAlgorithmClass::MlDsa44 => "mldsa44",
            KeyAlgorithmClass::MlDsa65 => "mldsa65",
            KeyAlgorithmClass::MlDsa87 => "mldsa87",
            KeyAlgorithmClass::Ed25519 => "ed25519",
            KeyAlgorithmClass::Ecdsa => "ecdsa",
            KeyAlgorithmClass::Rsa => "rsa",
            KeyAlgorithmClass::Other => "other",
        };
        headers.insert(HDR_TLS_AUTH, HeaderValue::from_static(auth_label));
    }
    if let Some(ja4) = &tls.ja4
        && let Ok(val) = HeaderValue::from_str(ja4)
    {
        headers.insert(HDR_TLS_JA4, val);
    }
    if let Some(spiffe) = &tls.peer_spiffe_id
        && let Ok(val) = HeaderValue::from_str(spiffe)
    {
        headers.insert(HDR_PEER_SPIFFE_ID, val);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ip_net_matches_ipv4_ipv6_and_ipv4_mapped_dual_stack() {
        let v4 = IpNet::parse("10.0.0.0/8").expect("v4");
        assert!(v4.contains("10.42.1.9".parse().expect("ip")));
        assert!(v4.contains("::ffff:10.42.1.9".parse().expect("mapped ip")));
        assert!(!v4.contains("192.168.1.1".parse().expect("ip")));

        let v6 = IpNet::parse("fd00::/8").expect("v6");
        assert!(v6.contains("fd12:3456::1".parse().expect("ip")));
        assert!(!v6.contains("2001:db8::1".parse().expect("ip")));

        assert!(IpNet::parse("10.0.0.1/33").is_err());
        assert!(IpNet::parse("not-an-ip").is_err());
    }

    #[test]
    fn validates_host_port_allowlist_and_blocks_open_redirect_hosts() {
        let ok = Request::builder()
            .uri("https://Example.COM:443/test")
            .header("host", "example.com:443")
            .body(())
            .expect("req");
        assert_eq!(extract_and_validate_host(&ok).expect("host"), "example.com");

        // Port mismatch between :authority and Host must fail with 400 (M-1).
        let port_mismatch = Request::builder()
            .uri("https://example.com:8080/test")
            .header("host", "example.com:9090")
            .body(())
            .expect("req");
        assert_eq!(
            extract_and_validate_host(&port_mismatch)
                .expect_err("port mismatch")
                .status,
            StatusCode::BAD_REQUEST
        );

        // Open-redirect '?'/'#' in wildcard host, unbracketed IPv6, double dot, port 0 -> 400.
        for bad_host in [
            "2130706433?.example.com",
            "evil#.example.com",
            "::1",
            "example.com..",
            "example.com:0",
            "example.com:99999",
        ] {
            let req = Request::builder()
                .uri("/test")
                .header("host", bad_host)
                .body(())
                .expect("req");
            assert_eq!(
                extract_and_validate_host(&req)
                    .expect_err("bad host")
                    .status,
                StatusCode::BAD_REQUEST,
                "bad host '{bad_host}' must be rejected"
            );
        }
    }

    #[test]
    fn validates_content_length_strictly() {
        let mut ok = HeaderMap::new();
        ok.insert("content-length", HeaderValue::from_static("100"));
        assert!(validate_content_length(&ok, 1024).is_ok());

        let mut plus_sign = HeaderMap::new();
        plus_sign.insert("content-length", HeaderValue::from_static("+10"));
        assert_eq!(
            validate_content_length(&plus_sign, 1024)
                .expect_err("plus")
                .status,
            StatusCode::BAD_REQUEST
        );

        let mut overflow = HeaderMap::new();
        overflow.insert(
            "content-length",
            HeaderValue::from_static("99999999999999999999999999999"),
        );
        assert_eq!(
            validate_content_length(&overflow, 1024)
                .expect_err("overflow")
                .status,
            StatusCode::PAYLOAD_TOO_LARGE
        );

        let mut cl_te = HeaderMap::new();
        cl_te.insert("content-length", HeaderValue::from_static("10"));
        cl_te.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        assert_eq!(
            validate_content_length(&cl_te, 1024)
                .expect_err("cl+te")
                .status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn canonicalizes_unreserved_percent_encoding_and_rejects_traversal_variants() {
        // RFC 3986 unreserved decoding closes /%61dmin and .%70hp bypasses (H-3).
        assert_eq!(
            validate_and_normalize_path("/%61dmin/%62locked.%70hp").expect("canon"),
            "/admin/blocked.php"
        );
        // Non-unreserved escapes are uppercased.
        assert_eq!(
            validate_and_normalize_path("/items/a%3ab").expect("hex upper"),
            "/items/a%3Ab"
        );

        for bad in [
            "relative",
            "/api//v1",
            "/api/%2e%2e/secret",
            "/api/..;/secret",
            "/api/..%2fsecret",
            "/api/%2fadmin",
            "/api/%5cadmin",
            "/api/%00null",
            "/api/.",
            "/api/..",
        ] {
            assert_eq!(
                validate_and_normalize_path(bad)
                    .expect_err("bad path")
                    .status,
                StatusCode::BAD_REQUEST,
                "path '{bad}' must be rejected with 400"
            );
        }
    }

    #[test]
    fn sanitized_headers_mask_all_credential_values_without_changing_them() {
        let mut headers = HeaderMap::new();
        let names = [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
        ];
        for name in names {
            headers.append(name, HeaderValue::from_static("fixture-one"));
            headers.append(name, HeaderValue::from_static("fixture-two"));
        }
        headers.insert("x-trace", HeaderValue::from_static("visible"));
        let mut custom = HeaderValue::from_static("fixture-custom");
        custom.set_sensitive(true);
        headers.insert("x-custom", custom);

        sanitize_incoming_headers(&mut headers, Ipv4Addr::LOCALHOST.into(), &[]);
        for name in names {
            let mut values = headers.get_all(name).iter();
            for expected in ["fixture-one", "fixture-two"] {
                let value = values.next().expect("preserved header");
                assert!(value.is_sensitive());
                assert_eq!(value, expected);
            }
            assert!(values.next().is_none());
        }
        let debug = format!("{headers:?}");
        assert!(debug.contains("visible"));
        assert!(!debug.contains("fixture-"));
    }

    #[test]
    fn strips_untrusted_forwarded_and_always_strips_spoofed_pqc_headers() {
        let trusted = vec![IpNet::parse("10.0.0.0/8").expect("cidr")];

        let mut ext_headers = HeaderMap::new();
        ext_headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        ext_headers.insert(HDR_PQC_KX, HeaderValue::from_static("true"));
        assert!(!sanitize_incoming_headers(
            &mut ext_headers,
            "203.0.113.5".parse().expect("ip"),
            &trusted
        ));
        assert!(!ext_headers.contains_key("x-forwarded-for"));
        assert!(!ext_headers.contains_key(&HDR_PQC_KX));

        let mut int_headers = HeaderMap::new();
        int_headers.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        int_headers.insert(HDR_PQC_KX, HeaderValue::from_static("spoofed"));
        assert!(sanitize_incoming_headers(
            &mut int_headers,
            "::ffff:10.1.2.3".parse().expect("mapped ip"),
            &trusted
        ));
        assert!(int_headers.contains_key("x-forwarded-for"));
        assert!(!int_headers.contains_key(&HDR_PQC_KX));
    }

    #[test]
    fn equal_authority_is_still_validated_and_rewrites_preserve_empty_queries() {
        for raw in ["Example.COM.:443", "[::1]:8443", "test.invalid:0"] {
            let req = Request::builder()
                .uri(format!("https://{raw}/%41?"))
                .header("host", raw)
                .body(())
                .expect("request");
            let host = extract_and_validate_host(&req);
            if raw.ends_with(":0") {
                assert!(host.is_err());
            } else {
                assert_eq!(
                    host.expect("host"),
                    if raw.starts_with('[') {
                        "[::1]"
                    } else {
                        "example.com"
                    }
                );
                let uri = rewrite_uri_path(req.uri(), "/A").expect("canonical");
                assert_eq!(uri.query(), Some(""));
                assert_eq!(uri.authority(), req.uri().authority());
                assert_eq!(uri.path(), "/A");
            }
        }
    }
}
