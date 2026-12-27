//! 100% Pure Safe Rust RFC 8018 / PKCS#8 `EncryptedPrivateKeyInfo` (PBES2) decryption
//! supporting `ssl_password_file` without OpenSSL or native C crypto dependencies.
//!
//! Supported algorithms:
//! - KDF: `id-PBKDF2` (`1.2.840.113549.1.5.12`) with `hmacWithSHA256`, `hmacWithSHA384`, or
//!   `hmacWithSHA512` (legacy `hmacWithSHA1` is strictly rejected under Policy B).
//! - Encryption: `aes128-CBC-PAD` (`2.16.840.1.101.3.4.1.2`) and `aes256-CBC-PAD`
//!   (`2.16.840.1.101.3.4.1.42`) with constant-time PKCS#7 padding validation and `Zeroizing`
//!   key/plaintext hygiene.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128Dec, Aes256Dec, Aes256Enc};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::{Error, read_der_tlv};

const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

/// `1.2.840.113549.1.5.13` (`id-PBES2`)
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
/// `1.2.840.113549.1.5.12` (`id-PBKDF2`)
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
/// `1.2.840.113549.2.9` (`hmacWithSHA256`)
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
/// `1.2.840.113549.2.10` (`hmacWithSHA384`)
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
/// `1.2.840.113549.2.11` (`hmacWithSHA512`)
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
/// `2.16.840.1.101.3.4.1.2` (`aes128-CBC-PAD`)
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
/// `2.16.840.1.101.3.4.1.42` (`aes256-CBC-PAD`)
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

#[derive(Clone, Copy)]
enum Pbkdf2Prf {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum AesCbcCipher {
    Aes128,
    Aes256,
}

/// Returns `true` if `pem_bytes` contains a `-----BEGIN ENCRYPTED PRIVATE KEY-----` block.
pub fn is_encrypted_pkcs8_pem(pem_bytes: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(pem_bytes) else {
        return false;
    };
    text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
}

/// Decrypts a PEM-encoded PKCS#8 `EncryptedPrivateKeyInfo` (`-----BEGIN ENCRYPTED PRIVATE KEY-----`)
/// trying each candidate passphrase line from `passphrases` (matching Nginx `ssl_password_file`
/// multi-line password semantics).
pub fn decrypt_encrypted_pkcs8_pem(
    pem_bytes: &[u8],
    passphrases: &[Zeroizing<String>],
) -> Result<PrivateKeyDer<'static>, Error> {
    if passphrases.is_empty() {
        return Err(Error::InvalidPem(
            "encrypted PKCS#8 private key requires non-empty `private_key_password_file`".into(),
        ));
    }
    let der = extract_pem_block_der(
        pem_bytes,
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "-----END ENCRYPTED PRIVATE KEY-----",
    )?;
    for pass in passphrases {
        if let Ok(mut plain_der) = decrypt_encrypted_pkcs8_der(&der, pass.as_bytes()) {
            return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                core::mem::take(&mut *plain_der),
            )));
        }
    }
    Err(Error::KeyCertMismatch(
        "failed to decrypt PKCS#8 private key with any passphrase from private_key_password_file"
            .into(),
    ))
}

/// Decrypts a DER-encoded RFC 5958 `EncryptedPrivateKeyInfo` using PBES2 + PBKDF2-SHA2 + AES-CBC.
#[allow(clippy::too_many_lines)]
pub fn decrypt_encrypted_pkcs8_der(
    der: &[u8],
    password: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (top_tag, top_val, top_rest) = read_der_tlv(der)
        .ok_or_else(|| Error::InvalidPem("malformed EncryptedPrivateKeyInfo DER".into()))?;
    if top_tag != 0x30 || !top_rest.is_empty() {
        return Err(Error::InvalidPem(
            "EncryptedPrivateKeyInfo must be a DER SEQUENCE".into(),
        ));
    }

    // encryptionAlgorithm AlgorithmIdentifier
    let (alg_tag, alg_val, after_alg) = read_der_tlv(top_val)
        .ok_or_else(|| Error::InvalidPem("missing PBES2 AlgorithmIdentifier".into()))?;
    if alg_tag != 0x30 {
        return Err(Error::InvalidPem(
            "invalid PBES2 AlgorithmIdentifier".into(),
        ));
    }
    // encryptedData OCTET STRING
    let (data_tag, ciphertext, data_rest) = read_der_tlv(after_alg)
        .ok_or_else(|| Error::InvalidPem("missing encryptedData OCTET STRING".into()))?;
    if data_tag != 0x04
        || !data_rest.is_empty()
        || ciphertext.is_empty()
        || (ciphertext.len() % 16) != 0
    {
        return Err(Error::InvalidPem(
            "invalid PBES2 encryptedData payload".into(),
        ));
    }

    let (oid_tag, oid_val, pbes2_params_bytes) =
        read_der_tlv(alg_val).ok_or_else(|| Error::InvalidPem("missing PBES2 OID".into()))?;
    if oid_tag != 0x06 || oid_val != OID_PBES2 {
        return Err(Error::InvalidPem(
            "only modern PKCS#8 PBES2 (id-PBES2) encrypted private keys are supported".into(),
        ));
    }

    // PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }
    let (p_tag, p_val, p_rest) = read_der_tlv(pbes2_params_bytes)
        .ok_or_else(|| Error::InvalidPem("missing PBES2-params".into()))?;
    if p_tag != 0x30 || !p_rest.is_empty() {
        return Err(Error::InvalidPem("malformed PBES2-params".into()));
    }
    let (kdf_tag, kdf_val, after_kdf) =
        read_der_tlv(p_val).ok_or_else(|| Error::InvalidPem("missing PBES2 KDF".into()))?;
    let (enc_tag, enc_val, enc_rest) = read_der_tlv(after_kdf)
        .ok_or_else(|| Error::InvalidPem("missing PBES2 encryptionScheme".into()))?;
    if kdf_tag != 0x30 || enc_tag != 0x30 || !enc_rest.is_empty() {
        return Err(Error::InvalidPem(
            "malformed PBES2 KDF/encryptionScheme".into(),
        ));
    }

    // Parse PBKDF2 parameters
    let (kdf_oid_tag, kdf_oid, kdf_params_bytes) =
        read_der_tlv(kdf_val).ok_or_else(|| Error::InvalidPem("missing KDF OID".into()))?;
    if kdf_oid_tag != 0x06 || kdf_oid != OID_PBKDF2 {
        return Err(Error::InvalidPem("PBES2 KDF must be id-PBKDF2".into()));
    }
    let (kp_tag, kp_val, kp_rest) = read_der_tlv(kdf_params_bytes)
        .ok_or_else(|| Error::InvalidPem("missing PBKDF2-params".into()))?;
    if kp_tag != 0x30 || !kp_rest.is_empty() {
        return Err(Error::InvalidPem("malformed PBKDF2-params".into()));
    }
    let (salt_tag, salt, mut kp_cursor) =
        read_der_tlv(kp_val).ok_or_else(|| Error::InvalidPem("missing PBKDF2 salt".into()))?;
    if salt_tag != 0x04 || salt.is_empty() {
        return Err(Error::InvalidPem(
            "PBKDF2 salt must be non-empty OCTET STRING".into(),
        ));
    }
    let (iter_tag, iter_bytes, next_cursor) = read_der_tlv(kp_cursor)
        .ok_or_else(|| Error::InvalidPem("missing PBKDF2 iterationCount".into()))?;
    kp_cursor = next_cursor;
    if iter_tag != 0x02
        || iter_bytes.is_empty()
        || iter_bytes.len() > 4
        || (iter_bytes[0] & 0x80) != 0
    {
        return Err(Error::InvalidPem("invalid PBKDF2 iterationCount".into()));
    }
    let mut iterations = 0u32;
    for &b in iter_bytes {
        iterations = (iterations << 8) | u32::from(b);
    }
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(Error::InvalidPem(format!(
            "PBKDF2 iterationCount {iterations} out of allowed bounds (1..={MAX_PBKDF2_ITERATIONS})"
        )));
    }

    let mut explicit_key_len: Option<usize> = None;
    let mut prf = None;
    while !kp_cursor.is_empty() {
        let (t, v, next) = read_der_tlv(kp_cursor)
            .ok_or_else(|| Error::InvalidPem("malformed PBKDF2 trailing param".into()))?;
        kp_cursor = next;
        if t == 0x02 && explicit_key_len.is_none() && v.len() <= 2 && !v.is_empty() {
            let mut kl = 0usize;
            for &b in v {
                kl = (kl << 8) | usize::from(b);
            }
            explicit_key_len = Some(kl);
        } else if t == 0x30 {
            let (prf_oid_tag, prf_oid, _) =
                read_der_tlv(v).ok_or_else(|| Error::InvalidPem("malformed PBKDF2 PRF".into()))?;
            if prf_oid_tag != 0x06 {
                return Err(Error::InvalidPem("invalid PBKDF2 PRF OID".into()));
            }
            prf = Some(match prf_oid {
                OID_HMAC_SHA256 => Pbkdf2Prf::Sha256,
                OID_HMAC_SHA384 => Pbkdf2Prf::Sha384,
                OID_HMAC_SHA512 => Pbkdf2Prf::Sha512,
                _ => {
                    return Err(Error::InvalidPem(
                        "PBKDF2 PRF must be hmacWithSHA256, hmacWithSHA384, or hmacWithSHA512 (SHA-1 forbidden under Policy B)".into(),
                    ));
                }
            });
        }
    }
    let prf = prf.ok_or_else(|| {
        Error::InvalidPem(
            "PBKDF2 PRF must be explicitly set to hmacWithSHA256/384/512 (default SHA-1 forbidden under Policy B)".into(),
        )
    })?;

    // Parse AES-CBC encryptionScheme
    let (enc_oid_tag, enc_oid, iv_bytes_tlv) = read_der_tlv(enc_val)
        .ok_or_else(|| Error::InvalidPem("missing encryptionScheme OID".into()))?;
    if enc_oid_tag != 0x06 {
        return Err(Error::InvalidPem("invalid encryptionScheme OID".into()));
    }
    let (cipher_kind, key_len) = match enc_oid {
        OID_AES128_CBC => (AesCbcCipher::Aes128, 16usize),
        OID_AES256_CBC => (AesCbcCipher::Aes256, 32usize),
        _ => {
            return Err(Error::InvalidPem(
                "unsupported PBES2 cipher (expected aes128-CBC or aes256-CBC)".into(),
            ));
        }
    };
    if let Some(kl) = explicit_key_len
        && kl != key_len
    {
        return Err(Error::InvalidPem(
            "PBKDF2 keyLength mismatches AES cipher key size".into(),
        ));
    }
    let (iv_tag, iv_slice, iv_rest) =
        read_der_tlv(iv_bytes_tlv).ok_or_else(|| Error::InvalidPem("missing AES-CBC IV".into()))?;
    if iv_tag != 0x04 || iv_slice.len() != 16 || !iv_rest.is_empty() {
        return Err(Error::InvalidPem("AES-CBC IV must be 16 bytes".into()));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(iv_slice);

    let key = pbkdf2_derive(prf, password, salt, iterations, key_len);
    let mut plain = Zeroizing::new(aes_cbc_decrypt(cipher_kind, &key, &iv, ciphertext)?);
    let unpadded_len = pkcs7_unpad_len(&plain)?;
    plain.truncate(unpadded_len);

    // Sanity check that decrypted bytes form a valid DER SEQUENCE (PrivateKeyInfo).
    let (inner_tag, _, inner_trailing) = read_der_tlv(&plain).ok_or_else(|| {
        Error::KeyCertMismatch("decrypted PKCS#8 key is not valid DER (wrong passphrase)".into())
    })?;
    if inner_tag != 0x30 || !inner_trailing.is_empty() {
        return Err(Error::KeyCertMismatch(
            "decrypted PKCS#8 key failed DER structure check (wrong passphrase)".into(),
        ));
    }

    Ok(plain)
}

/// Encrypts a raw PKCS#8 `PrivateKeyInfo` DER blob into a PEM-encoded RFC 8018 PBES2
/// (`PBKDF2-HMAC-SHA256` + `AES-256-CBC`) `-----BEGIN ENCRYPTED PRIVATE KEY-----` document.
pub fn encrypt_pkcs8_der_to_pem_pbes2(
    pkcs8_der: &[u8],
    password: &[u8],
    salt: &[u8; 16],
    iv: &[u8; 16],
    iterations: u32,
) -> Result<String, Error> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(Error::InvalidPolicy("invalid PBKDF2 iterations".into()));
    }
    let key = pbkdf2_derive(Pbkdf2Prf::Sha256, password, salt, iterations, 32);
    let pad = 16 - (pkcs8_der.len() % 16);
    let new_len = pkcs8_der.len() + pad;
    // Avoid reallocating a buffer that already contains the private key.
    let mut padded = Zeroizing::new(Vec::with_capacity(new_len));
    padded.extend_from_slice(pkcs8_der);
    padded.resize(new_len, u8::try_from(pad).unwrap_or(16));
    let ciphertext = aes_256_cbc_encrypt(&key, iv, &padded)?;
    drop(padded);
    drop(key);

    let prf_seq = der_seq(&[&der_tlv(0x06, OID_HMAC_SHA256), &der_tlv(0x05, &[])]);
    let iter_der = der_u32(iterations);
    let pbkdf2_params = der_seq(&[&der_tlv(0x04, salt), &iter_der, &prf_seq]);
    let kdf_alg = der_seq(&[&der_tlv(0x06, OID_PBKDF2), &pbkdf2_params]);
    let enc_alg = der_seq(&[&der_tlv(0x06, OID_AES256_CBC), &der_tlv(0x04, iv)]);
    let pbes2_params = der_seq(&[&kdf_alg, &enc_alg]);
    let pbes2_alg = der_seq(&[&der_tlv(0x06, OID_PBES2), &pbes2_params]);
    let epki = der_seq(&[&pbes2_alg, &der_tlv(0x04, &ciphertext)]);

    let b64 = base64_encode_standard(&epki);
    let mut pem = String::with_capacity(b64.len() + b64.len().div_ceil(64) + 76);
    pem.push_str("-----BEGIN ENCRYPTED PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END ENCRYPTED PRIVATE KEY-----\n");
    Ok(pem)
}

/// Reads candidate passphrases (one per non-empty line) from `ssl_password_file`.
pub fn load_password_file(path: &std::path::Path) -> Result<Vec<Zeroizing<String>>, Error> {
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|source| Error::Io {
        context: format!("reading private_key_password_file '{}'", path.display()),
        source,
    })?);
    let mut passwords = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if !trimmed.is_empty() {
            passwords.push(Zeroizing::new(trimmed.to_string()));
        }
    }
    if passwords.is_empty() {
        return Err(Error::InvalidPem(format!(
            "private_key_password_file '{}' contains no passphrases",
            path.display()
        )));
    }
    Ok(passwords)
}

fn aes_cbc_decrypt(
    kind: AesCbcCipher,
    key: &[u8],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    match kind {
        AesCbcCipher::Aes128 => {
            let dec = Aes128Dec::new_from_slice(key)
                .map_err(|_| Error::InvalidPem("invalid AES-128 key length".into()))?;
            for chunk in ciphertext.as_chunks::<16>().0 {
                let mut block = aes::Block::default();
                block.copy_from_slice(chunk);
                dec.decrypt_block(&mut block);
                for (b, p) in block.iter_mut().zip(prev.iter()) {
                    *b ^= *p;
                }
                out.extend_from_slice(&block);
                prev.copy_from_slice(chunk);
            }
        }
        AesCbcCipher::Aes256 => {
            let dec = Aes256Dec::new_from_slice(key)
                .map_err(|_| Error::InvalidPem("invalid AES-256 key length".into()))?;
            for chunk in ciphertext.as_chunks::<16>().0 {
                let mut block = aes::Block::default();
                block.copy_from_slice(chunk);
                dec.decrypt_block(&mut block);
                for (b, p) in block.iter_mut().zip(prev.iter()) {
                    *b ^= *p;
                }
                out.extend_from_slice(&block);
                prev.copy_from_slice(chunk);
            }
        }
    }
    Ok(out)
}

fn aes_256_cbc_encrypt(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let enc = Aes256Enc::new_from_slice(key)
        .map_err(|_| Error::InvalidPolicy("invalid AES-256 key length".into()))?;
    let mut out = Vec::with_capacity(plaintext.len());
    let mut prev = *iv;
    for chunk in plaintext.as_chunks::<16>().0 {
        let mut block = aes::Block::default();
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        enc.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        prev.copy_from_slice(&block);
    }
    Ok(out)
}

#[allow(clippy::manual_is_multiple_of)]
fn pkcs7_unpad_len(buf: &[u8]) -> Result<usize, Error> {
    if buf.is_empty() || (buf.len() % 16) != 0 {
        return Err(Error::KeyCertMismatch("invalid PKCS#7 block length".into()));
    }
    let pad = usize::from(buf[buf.len() - 1]);
    let pad_byte = buf[buf.len() - 1];
    // Constant-time validation over the last 16 bytes.
    let valid_range = u8::from((1..=16).contains(&pad));
    let start = buf.len() - 16;
    let mut bad_mask = 0u8;
    for i in 0..16 {
        let in_pad = u8::from((16 - i) <= pad);
        bad_mask |= in_pad & (buf[start + i] ^ pad_byte);
    }
    if valid_range == 0 || bad_mask != 0 {
        return Err(Error::KeyCertMismatch(
            "invalid PKCS#7 padding (wrong passphrase)".into(),
        ));
    }
    Ok(buf.len() - pad)
}

fn pbkdf2_derive(
    prf: Pbkdf2Prf,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    dk_len: usize,
) -> Zeroizing<Vec<u8>> {
    let hlen = match prf {
        Pbkdf2Prf::Sha256 => 32,
        Pbkdf2Prf::Sha384 => 48,
        Pbkdf2Prf::Sha512 => 64,
    };
    let blocks = dk_len.div_ceil(hlen);
    let mut dk = Zeroizing::new(Vec::with_capacity(blocks * hlen));
    for block_idx in 1..=blocks {
        let mut salt_block = Vec::with_capacity(salt.len() + 4);
        salt_block.extend_from_slice(salt);
        let idx_u32 = u32::try_from(block_idx).unwrap_or(u32::MAX);
        salt_block.extend_from_slice(&idx_u32.to_be_bytes());
        // Reuse two digest buffers for the lifetime of this block. The output
        // slice is always fully overwritten, and both buffers zeroize on drop.
        let mut u = Zeroizing::new(vec![0_u8; hlen]);
        let mut next = Zeroizing::new(vec![0_u8; hlen]);
        hmac_prf(prf, password, &salt_block, &mut u);
        let mut t = u.clone();
        for _ in 1..iterations {
            hmac_prf(prf, password, &u, &mut next);
            core::mem::swap(&mut u, &mut next);
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(dk_len);
    dk
}

fn hmac_prf(prf: Pbkdf2Prf, key: &[u8], msg: &[u8], out: &mut [u8]) {
    match prf {
        Pbkdf2Prf::Sha256 => hmac_generic::<Sha256, 64>(key, msg, out),
        Pbkdf2Prf::Sha384 => hmac_generic::<Sha384, 128>(key, msg, out),
        Pbkdf2Prf::Sha512 => hmac_generic::<Sha512, 128>(key, msg, out),
    }
}

fn hmac_generic<D: Digest, const BLOCK: usize>(key: &[u8], msg: &[u8], out: &mut [u8]) {
    let mut k_block = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let d = D::digest(key);
        k_block[..d.len()].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = D::new();
    inner.update(*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = D::new();
    outer.update(*opad);
    outer.update(inner_hash);
    out.copy_from_slice(&outer.finalize());
}

fn extract_pem_block_der(pem: &[u8], begin: &str, end: &str) -> Result<Vec<u8>, Error> {
    let text = core::str::from_utf8(pem)
        .map_err(|_| Error::InvalidPem("encrypted private key PEM is not valid UTF-8".into()))?;
    let start = text
        .find(begin)
        .ok_or_else(|| Error::InvalidPem(format!("missing PEM header '{begin}'")))?
        + begin.len();
    let rest = &text[start..];
    let end_idx = rest
        .find(end)
        .ok_or_else(|| Error::InvalidPem(format!("missing PEM footer '{end}'")))?;
    let b64_clean: String = rest[..end_idx]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    base64_decode_standard(&b64_clean)
        .map_err(|()| Error::InvalidPem("invalid base64 in encrypted private key PEM".into()))
}

fn base64_decode_standard(input: &str) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || (bytes.len() & 3) != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err(());
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, ()> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(()),
    }
}

fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(
            TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[usize::from(b2 & 0x3f)]));
        } else {
            out.push('=');
        }
    }
    out
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_u32(val: u32) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(3);
    let mut bytes = Vec::with_capacity(5);
    if (be[first_nz] & 0x80) != 0 {
        bytes.push(0x00);
    }
    bytes.extend_from_slice(&be[first_nz..]);
    der_tlv(0x02, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_bytes_match_standard_library_fixtures() {
        // Independent reference outputs from Python hashlib.pbkdf2_hmac.
        for (prf, rounds, expected) in [
            (
                Pbkdf2Prf::Sha256,
                1,
                [
                    147, 142, 117, 79, 112, 253, 68, 140, 165, 151, 32, 13, 70, 94, 240, 199, 68,
                    102, 217, 234, 240, 126, 9, 16, 177, 69, 147, 46, 249, 132, 24, 120,
                ],
            ),
            (
                Pbkdf2Prf::Sha256,
                2,
                [
                    110, 209, 112, 15, 131, 204, 196, 29, 180, 194, 29, 118, 14, 135, 176, 158, 76,
                    223, 27, 209, 9, 36, 130, 216, 86, 46, 36, 71, 120, 35, 7, 235,
                ],
            ),
            (
                Pbkdf2Prf::Sha256,
                11,
                [
                    149, 255, 39, 140, 73, 204, 85, 172, 125, 250, 214, 130, 36, 23, 158, 0, 181,
                    221, 21, 108, 29, 250, 201, 140, 143, 73, 220, 86, 40, 60, 245, 214,
                ],
            ),
            (
                Pbkdf2Prf::Sha384,
                1,
                [
                    218, 201, 253, 197, 58, 46, 245, 88, 230, 199, 82, 62, 126, 196, 43, 249, 87,
                    31, 222, 245, 243, 184, 76, 10, 67, 213, 146, 136, 17, 96, 114, 117,
                ],
            ),
            (
                Pbkdf2Prf::Sha384,
                2,
                [
                    171, 62, 243, 160, 192, 138, 75, 159, 198, 204, 242, 32, 67, 6, 172, 9, 7, 120,
                    169, 50, 9, 150, 148, 173, 181, 16, 213, 189, 235, 111, 83, 8,
                ],
            ),
            (
                Pbkdf2Prf::Sha384,
                11,
                [
                    249, 107, 178, 183, 15, 241, 73, 120, 71, 198, 236, 164, 240, 71, 188, 185,
                    166, 104, 231, 30, 162, 218, 52, 135, 167, 59, 181, 131, 77, 142, 22, 195,
                ],
            ),
            (
                Pbkdf2Prf::Sha512,
                1,
                [
                    249, 253, 83, 224, 63, 242, 234, 190, 229, 4, 43, 80, 131, 238, 251, 242, 173,
                    42, 106, 174, 168, 177, 127, 48, 68, 119, 144, 41, 2, 215, 26, 45,
                ],
            ),
            (
                Pbkdf2Prf::Sha512,
                2,
                [
                    91, 51, 112, 157, 237, 240, 23, 209, 102, 250, 102, 67, 216, 99, 160, 228, 244,
                    235, 132, 212, 208, 91, 35, 115, 7, 251, 166, 47, 90, 57, 61, 12,
                ],
            ),
            (
                Pbkdf2Prf::Sha512,
                11,
                [
                    200, 24, 222, 15, 3, 80, 131, 217, 125, 188, 225, 181, 6, 4, 74, 27, 238, 208,
                    166, 175, 20, 58, 99, 65, 242, 200, 218, 207, 152, 108, 195, 127,
                ],
            ),
        ] {
            let derived = pbkdf2_derive(prf, b"fixture", b"local-test", rounds, expected.len());
            assert_eq!(derived.as_slice(), expected);
            let short = pbkdf2_derive(prf, b"fixture", b"local-test", rounds, 16);
            assert_eq!(short.as_slice(), &expected[..16]);
        }
    }
}
