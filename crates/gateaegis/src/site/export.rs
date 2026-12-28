//! RFC 7292 password-protected device identity export using `RustCrypto`.

use super::Result;
use gateaegis_core::acme::local::Identity;
use gateaegis_tls::fill_os_random;
use hmac::{Hmac, KeyInit, Mac};
use pkcs8::{
    EncryptedPrivateKeyInfoOwned,
    der::{
        Decode, Encode,
        asn1::{Any, ObjectIdentifier, OctetString},
    },
    pkcs5::{EncryptionScheme, pbes2::Parameters},
    spki::AlgorithmIdentifierOwned,
};
use pkcs12::{
    CertBag, DigestInfo, MacData, PKCS_12_CERT_BAG_OID, PKCS_12_PKCS8_KEY_BAG_OID,
    PKCS_12_X509_CERT_OID, Pfx, SafeBag,
    cms::{
        content_info::{CmsVersion, ContentInfo},
        encrypted_data::EncryptedData,
        enveloped_data::EncryptedContentInfo,
    },
    kdf::{Pkcs12KeyType, derive_key_utf8},
};
use sha2::Sha256;
use x509_cert::attr::{Attribute, Attributes};
use zeroize::Zeroizing;

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
const LOCAL_KEY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.21");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ROUNDS: i32 = 100_000;

fn data(bytes: Vec<u8>) -> Result<ContentInfo> {
    Ok(ContentInfo {
        content_type: DATA,
        content: Any::encode_from(&OctetString::new(bytes)?)?,
    })
}

fn encrypt(password: &str, bytes: &[u8]) -> Result<(EncryptionScheme, OctetString)> {
    let mut salt = [0; 16];
    let mut iv = [0; 16];
    fill_os_random(&mut salt)?;
    fill_os_random(&mut iv)?;
    let params = Parameters::generate_pbkdf2_sha256_aes256cbc(ROUNDS.try_into()?, &salt, iv)?;
    let ciphertext = params.encrypt(password.as_bytes(), bytes)?;
    Ok((params.into(), OctetString::new(ciphertext)?))
}

fn integrity(password: &str, bytes: &[u8]) -> Result<MacData> {
    let mut salt = [0; 32];
    fill_os_random(&mut salt)?;
    let key = Zeroizing::new(derive_key_utf8::<Sha256>(
        password,
        &salt,
        Pkcs12KeyType::Mac,
        ROUNDS,
        32,
    )?);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)?;
    mac.update(bytes);
    Ok(MacData {
        mac: DigestInfo {
            algorithm: AlgorithmIdentifierOwned {
                oid: SHA256,
                parameters: Some(Any::null()),
            },
            digest: OctetString::new(mac.finalize().into_bytes().to_vec())?,
        },
        mac_salt: OctetString::new(salt)?,
        iterations: ROUNDS,
    })
}

pub(super) fn pkcs12(leaf: &Identity, password: &str) -> Result<Vec<u8>> {
    // Link exactly one client leaf to its key. Neither CA belongs in the device identity.
    let mut attrs = Attributes::new();
    attrs.insert(Attribute {
        oid: LOCAL_KEY_ID,
        values: vec![Any::encode_from(&OctetString::new(leaf.serial)?)?].try_into()?,
    })?;
    let cert = CertBag {
        cert_id: PKCS_12_X509_CERT_OID,
        cert_value: OctetString::new(leaf.certificate.clone())?,
    };
    let cert_bag = SafeBag {
        bag_id: PKCS_12_CERT_BAG_OID,
        bag_value: cert.to_der()?,
        bag_attributes: Some(attrs.clone()),
    };
    let (scheme, encrypted) = encrypt(password, &vec![cert_bag].to_der()?)?;
    let certs = EncryptedData {
        version: CmsVersion::V0,
        unprotected_attrs: None,
        enc_content_info: EncryptedContentInfo {
            content_type: DATA,
            content_enc_alg: AlgorithmIdentifierOwned::from_der(&scheme.to_der()?)?,
            encrypted_content: Some(encrypted),
        },
    };
    let (encryption_algorithm, encrypted_data) = encrypt(password, &leaf.key)?;
    let key = EncryptedPrivateKeyInfoOwned {
        encryption_algorithm,
        encrypted_data,
    };
    let key_bag = SafeBag {
        bag_id: PKCS_12_PKCS8_KEY_BAG_OID,
        bag_value: key.to_der()?,
        bag_attributes: Some(attrs),
    };
    let encoded = vec![
        ContentInfo {
            content_type: ENCRYPTED_DATA,
            content: Any::encode_from(&certs)?,
        },
        data(vec![key_bag].to_der()?)?,
    ]
    .to_der()?;
    let mac = integrity(password, &encoded)?;
    Ok(Pfx {
        version: pkcs12::pfx::Version::V3,
        auth_safe: data(encoded)?,
        mac_data: Some(mac),
    }
    .to_der()?)
}
