//! 100% Pure Safe Rust TLS `ClientHello` parser and **JA4 + PQC Fingerprint** calculator
//! (`#![forbid(unsafe_code)]`).
//!
//! Computes the standard `FoxIO` JA4 fingerprint (`t{ver}{d|i}{ciphers:02}{exts:02}{alpn}_{ciphers_hash}_{exts_sigalgs_hash}`)
//! with RFC 8701 GREASE filtering, PLUS post-quantum `ClientHello` offer telemetry:
//! - `client_offered_pqc_kx`: whether the client advertised RFC 10024 PQ/T hybrid or pure ML-KEM
//!   named groups (`X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768` `0x11eb`, `SecP384r1MLKEM1024`
//!   `0x11ed`, `MLKEM768` `0x0201`, `MLKEM1024` `0x0202`, or `X25519Kyber768Draft00` `0x6399`).
//! - `client_offered_mldsa`: whether the client advertised FIPS 204 ML-DSA signature schemes
//!   (`0x0904`, `0x0905`, `0x0906`).

use core::fmt::Write as _;

use sha2::{Digest, Sha256};

/// Maximum TLS `ClientHello` prefix bytes buffered during non-destructive JA4 inspection.
pub const MAX_JA4_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Parsed secret-free JA4 + PQC telemetry extracted from a raw TLS `ClientHello` record.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClientHelloFingerprint {
    /// Standard `FoxIO` JA4 fingerprint string (e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`).
    pub ja4: String,
    /// True if the client offered any PQ/hybrid key exchange group in `supported_groups` or `key_share`.
    pub client_offered_pqc_kx: bool,
    /// True if the client offered FIPS 204 ML-DSA (`0x0904`/`0x0905`/`0x0906`) in `signature_algorithms`.
    pub client_offered_mldsa: bool,
    /// Client-advertised SNI hostname, if present.
    pub sni: Option<String>,
}

/// Parses a raw TLS record buffer beginning with a `ClientHello` handshake record and computes
/// its [`ClientHelloFingerprint`]. Returns `None` if the buffer is incomplete or not a valid TLS
/// `ClientHello`.
#[allow(clippy::too_many_lines)]
pub fn parse_client_hello_ja4(record_buf: &[u8]) -> Option<ClientHelloFingerprint> {
    // TLS record header: [0x16 Handshake][legacy_ver 2B][record_len 2B]
    if record_buf.len() < 5 || record_buf[0] != 0x16 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([record_buf[3], record_buf[4]]));
    if record_buf.len() < 5 + rec_len {
        return None;
    }
    let hs = &record_buf[5..5 + rec_len];
    // Handshake header: [0x01 ClientHello][length 3B]
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    let body = hs.get(4..4 + hs_len)?;

    let mut pos = 0usize;
    // client_version (2B) + random (32B)
    let legacy_ver = read_u16(body, &mut pos)?;
    pos = pos.checked_add(32)?;
    if pos > body.len() {
        return None;
    }
    // session_id
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    // cipher_suites
    let cs_len = usize::from(read_u16(body, &mut pos)?);
    if (cs_len & 1) != 0 || pos + cs_len > body.len() {
        return None;
    }
    let mut ciphers: Vec<u16> = Vec::with_capacity(cs_len / 2);
    let cs_end = pos + cs_len;
    while pos < cs_end {
        let cs = read_u16(body, &mut pos)?;
        if !is_grease(cs) {
            ciphers.push(cs);
        }
    }
    // compression_methods
    let comp_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    if pos > body.len() {
        return None;
    }

    let mut highest_ver = legacy_ver;
    let mut sni: Option<String> = None;
    let mut first_alpn: Option<&[u8]> = None;
    let mut extensions_for_count: usize = 0;
    let mut extensions_for_hash: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut client_offered_pqc_kx = false;
    let mut client_offered_mldsa = false;

    if pos + 2 <= body.len() {
        let total_exts_len = usize::from(read_u16(body, &mut pos)?);
        let exts_end = pos.checked_add(total_exts_len)?;
        if exts_end > body.len() {
            return None;
        }
        while pos + 4 <= exts_end {
            let ext_type = read_u16(body, &mut pos)?;
            let item_len = usize::from(read_u16(body, &mut pos)?);
            let ext_data = body.get(pos..pos.checked_add(item_len)?)?;
            pos += item_len;

            if is_grease(ext_type) {
                continue;
            }
            extensions_for_count += 1;
            // FoxIO JA4 spec: omit SNI (0x0000) and ALPN (0x0010) from hashed extension list.
            if ext_type != 0x0000 && ext_type != 0x0010 {
                extensions_for_hash.push(ext_type);
            }

            match ext_type {
                0x0000 => {
                    // server_name
                    if let Some(name) = parse_sni_extension(ext_data) {
                        sni = Some(name);
                    }
                }
                0x000a => {
                    // supported_groups
                    if ext_data.len() >= 2 {
                        let gl = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                        if 2 + gl <= ext_data.len() {
                            for &[hi, lo] in ext_data[2..2 + gl].as_chunks::<2>().0 {
                                let g = u16::from_be_bytes([hi, lo]);
                                if is_pqc_named_group(g) {
                                    client_offered_pqc_kx = true;
                                }
                            }
                        }
                    }
                }
                0x000d => {
                    // signature_algorithms
                    if ext_data.len() >= 2 {
                        let sl = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                        if 2 + sl <= ext_data.len() {
                            for &[hi, lo] in ext_data[2..2 + sl].as_chunks::<2>().0 {
                                let sa = u16::from_be_bytes([hi, lo]);
                                if !is_grease(sa) {
                                    sig_algs.push(sa);
                                    if matches!(sa, 0x0904..=0x0906) {
                                        client_offered_mldsa = true;
                                    }
                                }
                            }
                        }
                    }
                }
                0x0010 => {
                    // ALPN
                    if first_alpn.is_none() && ext_data.len() >= 3 {
                        let alpn_list_len =
                            usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                        if 2 + alpn_list_len <= ext_data.len() && alpn_list_len >= 2 {
                            let proto_len = usize::from(ext_data[2]);
                            if let Some(proto) = ext_data.get(3..3 + proto_len)
                                && !proto.is_empty()
                            {
                                first_alpn = Some(proto);
                            }
                        }
                    }
                }
                0x002b => {
                    // supported_versions
                    if let Some(&list_len) = ext_data.first() {
                        let ll = usize::from(list_len);
                        if ll < ext_data.len() {
                            for &[hi, lo] in ext_data[1..=ll].as_chunks::<2>().0 {
                                let v = u16::from_be_bytes([hi, lo]);
                                if !is_grease(v) && v > highest_ver {
                                    highest_ver = v;
                                }
                            }
                        }
                    }
                }
                0x0033 => {
                    // key_share
                    if ext_data.len() >= 2 {
                        let ks_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                        let mut kpos = 2usize;
                        let kend = (2 + ks_len).min(ext_data.len());
                        while kpos + 4 <= kend {
                            let g = u16::from_be_bytes([ext_data[kpos], ext_data[kpos + 1]]);
                            let klen = usize::from(u16::from_be_bytes([
                                ext_data[kpos + 2],
                                ext_data[kpos + 3],
                            ]));
                            if is_pqc_named_group(g) {
                                client_offered_pqc_kx = true;
                            }
                            kpos = kpos.saturating_add(4 + klen);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let ver_str = match highest_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let sni_flag = if sni.is_some() { 'd' } else { 'i' };
    let cs_count = ciphers.len().min(99);
    let ext_count = extensions_for_count.min(99);
    let mut ja4 = String::with_capacity(36);
    write!(ja4, "t{ver_str}{sni_flag}{cs_count:02}{ext_count:02}").ok()?;
    for byte in format_ja4_alpn(first_alpn) {
        ja4.push(char::from(byte));
    }

    // Sort only the cipher and extension lists. Signature scheme order is significant.
    ciphers.sort_unstable();
    extensions_for_hash.sort_unstable();
    append_digest(&mut ja4, &ciphers, &[]);
    append_digest(&mut ja4, &extensions_for_hash, &sig_algs);
    Some(ClientHelloFingerprint {
        ja4,
        client_offered_pqc_kx,
        client_offered_mldsa,
        sni,
    })
}

/// Parsed secret-free SNI and ALPN metadata extracted from a TLS `ClientHello` for L4 passthrough
/// routing (`ssl_preread`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClientHelloPreread {
    /// Lowercase SNI hostname advertised by the client, if present.
    pub sni: Option<String>,
    /// Ordered ALPN protocol tokens advertised by the client (bounded to 16 entries).
    pub alpn_protocols: Vec<String>,
}

/// Incremental scan result for non-destructive L4 `ssl_preread` buffering (supports both
/// single-record and multi-record fragmented TLS `ClientHello` messages).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrereadScanStatus {
    /// More bytes are needed to finish the TLS `ClientHello` handshake message.
    NeedMore,
    /// Traffic does not start with a TLS Handshake (`0x16`) record.
    NotTls,
    /// Complete TLS `ClientHello` parsed cleanly.
    Ready(ClientHelloPreread),
    /// Malformed or oversized TLS `ClientHello` record sequence.
    Invalid,
}

/// Incrementally inspects `record_buf` containing one or more raw TLS records (up to
/// [`MAX_JA4_CLIENT_HELLO_BYTES`]) and reassembles fragmented TLS `ClientHello` handshake records
/// without mutating the original wire bytes.
pub fn scan_client_hello_preread(record_buf: &[u8]) -> PrereadScanStatus {
    if record_buf.is_empty() {
        return PrereadScanStatus::NeedMore;
    }
    if record_buf[0] != 0x16 {
        return PrereadScanStatus::NotTls;
    }
    if record_buf.len() < 5 {
        return PrereadScanStatus::NeedMore;
    }

    // Fast path: check first TLS record header.
    let first_len = usize::from(u16::from_be_bytes([record_buf[3], record_buf[4]]));
    if first_len == 0 || first_len > MAX_JA4_CLIENT_HELLO_BYTES {
        return PrereadScanStatus::Invalid;
    }
    let first_end = 5 + first_len;
    if record_buf.len() < first_end {
        return PrereadScanStatus::NeedMore;
    }
    let first_payload = &record_buf[5..first_end];
    if first_payload.len() >= 4 {
        if first_payload[0] != 0x01 {
            return PrereadScanStatus::Invalid;
        }
        let hs_len = (usize::from(first_payload[1]) << 16)
            | (usize::from(first_payload[2]) << 8)
            | usize::from(first_payload[3]);
        if hs_len > MAX_JA4_CLIENT_HELLO_BYTES {
            return PrereadScanStatus::Invalid;
        }
        let total_hs_bytes = 4 + hs_len;
        if first_payload.len() >= total_hs_bytes {
            return match parse_client_hello_handshake_body(&first_payload[4..total_hs_bytes]) {
                Some(parsed) => PrereadScanStatus::Ready(parsed),
                None => PrereadScanStatus::Invalid,
            };
        }
    }

    // Multi-record fragmented ClientHello reassembly across consecutive `0x16` handshake records.
    let mut reassembled = Vec::with_capacity(first_payload.len().min(4096));
    let mut offset = 0usize;
    let mut expected_hs_total: Option<usize> = None;

    while offset < record_buf.len() {
        if record_buf.len() - offset < 5 {
            return PrereadScanStatus::NeedMore;
        }
        if record_buf[offset] != 0x16 {
            return PrereadScanStatus::Invalid;
        }
        let rec_len = usize::from(u16::from_be_bytes([
            record_buf[offset + 3],
            record_buf[offset + 4],
        ]));
        if rec_len == 0 || rec_len > MAX_JA4_CLIENT_HELLO_BYTES {
            return PrereadScanStatus::Invalid;
        }
        let Some(rec_end) = offset.checked_add(5 + rec_len) else {
            return PrereadScanStatus::Invalid;
        };
        if rec_end > record_buf.len() {
            return PrereadScanStatus::NeedMore;
        }
        let frag = &record_buf[offset + 5..rec_end];
        if reassembled.len().saturating_add(frag.len()) > MAX_JA4_CLIENT_HELLO_BYTES {
            return PrereadScanStatus::Invalid;
        }
        reassembled.extend_from_slice(frag);
        offset = rec_end;

        if expected_hs_total.is_none() && reassembled.len() >= 4 {
            if reassembled[0] != 0x01 {
                return PrereadScanStatus::Invalid;
            }
            let hs_len = (usize::from(reassembled[1]) << 16)
                | (usize::from(reassembled[2]) << 8)
                | usize::from(reassembled[3]);
            if hs_len > MAX_JA4_CLIENT_HELLO_BYTES {
                return PrereadScanStatus::Invalid;
            }
            expected_hs_total = Some(4 + hs_len);
        }
        if let Some(need) = expected_hs_total
            && reassembled.len() >= need
        {
            return match parse_client_hello_handshake_body(&reassembled[4..need]) {
                Some(parsed) => PrereadScanStatus::Ready(parsed),
                None => PrereadScanStatus::Invalid,
            };
        }
    }

    PrereadScanStatus::NeedMore
}

/// Parses a raw TLS record buffer beginning with one or more `ClientHello` handshake records and
/// extracts its SNI and full ALPN protocol list for non-destructive L4 passthrough routing
/// (`ssl_preread`). Returns `None` if the buffer is incomplete or not a valid TLS `ClientHello`.
pub fn parse_client_hello_preread(record_buf: &[u8]) -> Option<ClientHelloPreread> {
    match scan_client_hello_preread(record_buf) {
        PrereadScanStatus::Ready(parsed) => Some(parsed),
        _ => None,
    }
}

fn parse_client_hello_handshake_body(body: &[u8]) -> Option<ClientHelloPreread> {
    let mut pos = 0usize;
    // client_version (2B) + random (32B)
    pos = pos.checked_add(34)?;
    if pos > body.len() {
        return None;
    }
    // session_id
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    // cipher_suites
    let cs_len = usize::from(read_u16(body, &mut pos)?);
    if (cs_len & 1) != 0 || pos.checked_add(cs_len)? > body.len() {
        return None;
    }
    pos += cs_len;
    // compression_methods
    let comp_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    if pos > body.len() {
        return None;
    }

    let mut out = ClientHelloPreread::default();
    if pos + 2 <= body.len() {
        let total_exts_len = usize::from(read_u16(body, &mut pos)?);
        let exts_end = pos.checked_add(total_exts_len)?;
        if exts_end > body.len() {
            return None;
        }
        while pos + 4 <= exts_end {
            let ext_type = read_u16(body, &mut pos)?;
            let item_len = usize::from(read_u16(body, &mut pos)?);
            let ext_data = body.get(pos..pos.checked_add(item_len)?)?;
            pos += item_len;

            match ext_type {
                0x0000 => {
                    if let Some(name) = parse_sni_extension(ext_data) {
                        out.sni = Some(name);
                    }
                }
                0x0010 => {
                    parse_alpn_extension(ext_data, &mut out.alpn_protocols);
                }
                _ => {}
            }
        }
    }
    Some(out)
}

/// Returns the expected total byte length of the first TLS record if `buf` has at least 5 bytes
/// and starts with TLS Handshake (`0x16`).
pub fn expected_tls_record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let total = 5usize.checked_add(rec_len)?;
    (total <= MAX_JA4_CLIENT_HELLO_BYTES).then_some(total)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    let slice = buf.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

const fn is_grease(val: u16) -> bool {
    let hi = (val >> 8) as u8;
    let lo = (val & 0xff) as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

const fn is_pqc_named_group(group: u16) -> bool {
    matches!(
        group,
        0x11eb // SecP256r1MLKEM768
            | 0x11ec // X25519MLKEM768
            | 0x11ed // SecP384r1MLKEM1024
            | 0x0200 // MLKEM512
            | 0x0201 // MLKEM768
            | 0x0202 // MLKEM1024
            | 0x6399 // X25519Kyber768Draft00
    )
}

fn parse_alpn_extension(ext_data: &[u8], out: &mut Vec<String>) {
    const MAX_ALPN_PROTOCOLS: usize = 16;
    if ext_data.len() < 3 {
        return;
    }
    let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
    if 2 + list_len > ext_data.len() {
        return;
    }
    let mut pos = 2usize;
    let end = 2 + list_len;
    while pos < end && out.len() < MAX_ALPN_PROTOCOLS {
        let proto_len = usize::from(ext_data[pos]);
        pos += 1;
        if proto_len == 0 {
            return;
        }
        let Some(proto_end) = pos.checked_add(proto_len) else {
            return;
        };
        if proto_end > end {
            return;
        }
        if let Ok(proto) = core::str::from_utf8(&ext_data[pos..proto_end]) {
            out.push(proto.to_string());
        }
        pos = proto_end;
    }
}

fn parse_sni_extension(ext_data: &[u8]) -> Option<String> {
    if ext_data.len() < 5 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
    if 2 + list_len > ext_data.len() {
        return None;
    }
    let mut pos = 2usize;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = ext_data[pos];
        let name_len = usize::from(u16::from_be_bytes([ext_data[pos + 1], ext_data[pos + 2]]));
        pos += 3;
        let name_bytes = ext_data.get(pos..pos.checked_add(name_len)?)?;
        pos += name_len;
        if name_type == 0x00
            && let Ok(s) = core::str::from_utf8(name_bytes)
        {
            return Some(s.to_ascii_lowercase());
        }
    }
    None
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn format_ja4_alpn(alpn: Option<&[u8]>) -> [u8; 2] {
    let Some(bytes) = alpn.filter(|p| !p.is_empty()) else {
        return *b"00";
    };
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        [first, last]
    } else {
        [HEX[usize::from(first >> 4)], HEX[usize::from(last & 15)]]
    }
}

fn append_digest(out: &mut String, values: &[u16], signatures: &[u16]) {
    out.push('_');
    if values.is_empty() && signatures.is_empty() {
        out.push_str("000000000000");
        return;
    }
    let mut hash = Sha256::new();
    hash_hex_list(&mut hash, values);
    if !signatures.is_empty() {
        hash.update(b"_");
        hash_hex_list(&mut hash, signatures);
    }
    for &b in &hash.finalize()[..6] {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 15)]));
    }
}

// Encode up to 32 words at a time. Skip the leading comma only in the first batch.
fn hash_hex_list(hash: &mut Sha256, words: &[u16]) {
    let mut buf = [0u8; 32 * 5];
    for (index, chunk) in words.chunks(32).enumerate() {
        for (slot, &word) in buf.as_chunks_mut::<5>().0.iter_mut().zip(chunk) {
            let n = usize::from(word);
            slot.copy_from_slice(&[
                b',',
                HEX[n >> 12],
                HEX[(n >> 8) & 15],
                HEX[(n >> 4) & 15],
                HEX[n & 15],
            ]);
        }
        hash.update(&buf[usize::from(index == 0)..chunk.len() * 5]);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn sample_record(extra: u16) -> Vec<u8> {
        // Construct a minimal valid TLS 1.3 ClientHello with SNI, ALPN h2, X25519MLKEM768, ML-DSA-65, and GREASE.
        let mut exts = Vec::new();
        // GREASE extension 0x0a0a
        exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x00]);
        // SNI "demo.test"
        let sni_host = b"demo.test";
        let sni_entry_len = (3 + sni_host.len()) as u16;
        let sni_ext_len = 2 + sni_entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_entry_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_host);
        // ALPN "h2"
        exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
        // supported_versions: TLS 1.3 (0x0304)
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        // supported_groups: GREASE + X25519MLKEM768 (0x11ec) + X25519 (0x001d)
        exts.extend_from_slice(&[
            0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x1a, 0x1a, 0x11, 0xec, 0x00, 0x1d,
        ]);
        // signature_algorithms: ML-DSA-65 (0x0905) + Ed25519 (0x0807)
        exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x09, 0x05, 0x08, 0x07]);

        for n in (0..extra).rev() {
            exts.extend_from_slice(&(0x4000 + n).to_be_bytes());
            exts.extend_from_slice(&[0, 0]);
        }
        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0x00); // session_id len
        // cipher suites: GREASE 0x2a2a + TLS_AES_256_GCM_SHA384 (0x1302) + TLS_AES_128_GCM_SHA256 (0x1301)
        ch.extend_from_slice(&[0x00, 0x06, 0x2a, 0x2a, 0x13, 0x02, 0x13, 0x01]);
        ch.extend_from_slice(&[0x01, 0x00]); // compression
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let ch_len = ch.len();
        hs.push(((ch_len >> 16) & 0xff) as u8);
        hs.push(((ch_len >> 8) & 0xff) as u8);
        hs.push((ch_len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        rec
    }

    #[test]
    fn parses_tls13_pqc_client_hello_and_computes_ja4() {
        let rec = sample_record(0);
        let large = sample_record(128);
        assert_eq!(
            parse_client_hello_ja4(&large).expect("large").ja4,
            "t13d0299h2_62ed6f6ca7ad_32346dd16185"
        );
        let fp = parse_client_hello_ja4(&rec).expect("parse JA4");
        assert_eq!(fp.ja4, "t13d0205h2_62ed6f6ca7ad_dd2ce31761bd");
        for end in 0..rec.len() {
            assert!(parse_client_hello_ja4(&rec[..end]).is_none());
        }
        assert!(fp.client_offered_pqc_kx);
        assert!(fp.client_offered_mldsa);
        assert_eq!(fp.sni.as_deref(), Some("demo.test"));
        let preread = parse_client_hello_preread(&rec).expect("parse preread");
        assert_eq!(preread.sni.as_deref(), Some("demo.test"));
        assert_eq!(preread.alpn_protocols, vec!["h2"]);
        for end in 0..rec.len() {
            assert!(parse_client_hello_preread(&rec[..end]).is_none());
        }
    }

    #[test]
    fn alpn_and_batched_hashes_match_reference_encoding() {
        assert_eq!(format_ja4_alpn(None), *b"00");
        assert_eq!(format_ja4_alpn(Some(b"")), *b"00");
        assert_eq!(format_ja4_alpn(Some(b"x")), *b"xx");
        assert_eq!(format_ja4_alpn(Some(b"http/1.1")), *b"h1");
        assert_eq!(format_ja4_alpn(Some(&[0xfa, 0x02])), *b"f2");
        let words: Vec<u16> = (0..128).map(|v| 0xffff - 281 * v).collect();
        for n in [0, 1, 31, 32, 33, 64, 65, 128] {
            for m in [0, 1, 32, 33, 128] {
                let list = |slice: &[u16]| {
                    slice
                        .iter()
                        .map(|v| format!("{v:04x}"))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let mut text = list(&words[..n]);
                if m != 0 {
                    text.push('_');
                    text.push_str(&list(&words[..m]));
                }
                let mut result = String::new();
                append_digest(&mut result, &words[..n], &words[..m]);
                if text.is_empty() {
                    assert_eq!(result, "_000000000000");
                } else {
                    let digest = Sha256::digest(text.as_bytes());
                    let mut hex = String::new();
                    for byte in digest {
                        write!(hex, "{byte:02x}").expect("write hex");
                    }
                    assert_eq!(result, format!("_{}", &hex[..12]));
                }
            }
        }
    }
}
