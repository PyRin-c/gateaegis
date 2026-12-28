//! Offline issuance for explicitly configured services and devices.

use super::{AcmeKeyType, EphemeralLeafKey, encode_pem, fill_os_random};
use crate::Error;
use p256::{
    ecdsa::{Signature, VerifyingKey, signature::Verifier},
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, PublicKeyData,
    RevokedCertParams, SerialNumber,
};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};
use x509_parser::{certification_request::X509CertificationRequest, prelude::FromDer};
use zeroize::Zeroizing;

fn invalid(reason: impl std::fmt::Display) -> Error {
    Error::ConfigValidation(format!("local certificate: {reason}"))
}

/// Each trust domain has a separate signing key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Root installed on devices for validating sites.
    Server,
    /// Root trusted by one site's mutual TLS listener.
    Device,
}

/// New DER certificate and unencrypted PKCS#8 key. Keep the key private.
pub struct Identity {
    /// Public X.509 DER.
    pub certificate: Vec<u8>,
    /// Private PKCS#8 DER.
    pub key: Zeroizing<Vec<u8>>,
    /// Unique certificate serial number.
    pub serial: [u8; 16],
}

impl Identity {
    fn new(cert: &rcgen::Certificate, key: &EphemeralLeafKey, serial: [u8; 16]) -> Self {
        Self {
            certificate: cert.der().to_vec(),
            key: Zeroizing::new(key.private_key_der().secret_der().to_vec()),
            serial,
        }
    }

    /// A single replaceable PEM file for both listener paths.
    pub fn bundle(&self) -> Zeroizing<String> {
        self.chain(None)
    }

    /// Include the issuing intermediate when exporting a server key and chain.
    pub fn chain(&self, issuer: Option<&[u8]>) -> Zeroizing<String> {
        let mut pem = Zeroizing::new(encode_pem("CERTIFICATE", &self.certificate));
        if let Some(issuer) = issuer {
            pem.push_str(&encode_pem("CERTIFICATE", issuer));
        }
        pem.push_str(&Zeroizing::new(encode_pem("PRIVATE KEY", &self.key)));
        pem
    }
}

fn params(
    name: &str,
    days: i64,
    names: Vec<String>,
) -> Result<(CertificateParams, [u8; 16]), Error> {
    let mut serial = [0; 16];
    fill_os_random(&mut serial)?;
    serial[0] = (serial[0] & 0x7f) | 1;
    let mut params = CertificateParams::new(names).map_err(invalid)?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(days);
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    Ok((params, serial))
}

fn ca_params(
    purpose: Purpose,
    key: &EphemeralLeafKey,
) -> Result<(CertificateParams, [u8; 16]), Error> {
    let digest = Sha256::digest(key.der_bytes());
    let label = match purpose {
        Purpose::Server => "Sites",
        Purpose::Device => "Devices",
    };
    let name = format!(
        "GateAegis {label} {:02X}{:02X}{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3]
    );
    let (mut ca, serial) = params(&name, 3650, vec![])?;
    ca.key_identifier_method = KeyIdMethod::PreSpecified(digest[..20].to_vec());
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok((ca, serial))
}

/// Local signing authority for a single trust domain.
pub struct Authority {
    issuer: Issuer<'static, EphemeralLeafKey>,
    purpose: Purpose,
    expires: OffsetDateTime,
    can_delegate: bool,
}

impl Authority {
    /// Generate a new root. Persist the two parts separately.
    pub fn create(purpose: Purpose) -> Result<Identity, Error> {
        let key = EphemeralLeafKey::generate(AcmeKeyType::EcdsaP256)?;
        let (mut ca, serial) = ca_params(purpose, &key)?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        let cert = ca.self_signed(&key).map_err(invalid)?;
        Ok(Identity::new(&cert, &key, serial))
    }

    /// Whether this authority permits an intermediate in its certificate chain.
    pub fn can_delegate(&self) -> bool {
        self.can_delegate
    }

    /// Issue a non-delegating CA. The root key can be disconnected after this call.
    pub fn intermediate(&self) -> Result<Identity, Error> {
        if !self.can_delegate {
            return Err(invalid("this CA cannot issue intermediate certificates"));
        }
        self.issue_intermediate(&EphemeralLeafKey::generate(AcmeKeyType::EcdsaP256)?)
    }

    /// Re-certify the same public key, including after the old certificate has expired.
    /// Only the original root can do this. The current key must still match the old CA.
    pub fn renew_intermediate(
        &self,
        cert: &[u8],
        key: Zeroizing<Vec<u8>>,
    ) -> Result<Identity, Error> {
        let old = Self::parse(self.purpose, cert, key, false)?;
        let (_, x509) = x509_parser::parse_x509_certificate(cert).map_err(invalid)?;
        if !self.can_delegate || old.can_delegate || self.expires <= OffsetDateTime::now_utc() {
            return Err(invalid(
                "a valid parent and non-delegating issuer are required",
            ));
        }
        let verifier =
            VerifyingKey::from_sec1_bytes(self.issuer.key().der_bytes()).map_err(invalid)?;
        let signature = Signature::from_der(&x509.signature_value.data).map_err(invalid)?;
        verifier
            .verify(x509.tbs_certificate.as_ref(), &signature)
            .map_err(|_| invalid("different offline root for this intermediate"))?;
        self.issue_intermediate(old.issuer.key())
    }

    fn issue_intermediate(&self, key: &EphemeralLeafKey) -> Result<Identity, Error> {
        let (mut ca, serial) = ca_params(self.purpose, key)?;
        ca.not_after = self
            .expires
            .min(OffsetDateTime::now_utc() + Duration::days(1825));
        ca.use_authority_key_identifier_extension = true;
        let cert = ca.signed_by(key, &self.issuer).map_err(invalid)?;
        Ok(Identity::new(&cert, key, serial))
    }

    /// Reopen a CA created by this module, checking its public key, purpose and validity.
    pub fn open(purpose: Purpose, cert: &[u8], key: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        Self::parse(purpose, cert, key, true)
    }

    fn parse(
        purpose: Purpose,
        cert: &[u8],
        key: Zeroizing<Vec<u8>>,
        check_time: bool,
    ) -> Result<Self, Error> {
        let signing = p256::ecdsa::SigningKey::from_pkcs8_der(&key).map_err(invalid)?;
        let sec1_pub = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let key = EphemeralLeafKey::P256 {
            signing,
            sec1_pub,
            pkcs8_der: key,
        };
        let (ca, _) = ca_params(purpose, &key)?;
        let (rest, parsed) = x509_parser::parse_x509_certificate(cert).map_err(invalid)?;
        let cn = parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok());
        if !rest.is_empty()
            || !parsed.is_ca()
            || (check_time && !parsed.validity().is_valid())
            || parsed.public_key().subject_public_key.data.as_ref() != key.der_bytes()
            || ca.distinguished_name.get(&DnType::CommonName)
                != cn.map(rcgen::DnValue::from).as_ref()
        {
            return Err(invalid(
                "root certificate is invalid or does not match its key and purpose",
            ));
        }
        let expires = OffsetDateTime::from_unix_timestamp(parsed.validity().not_after.timestamp())
            .map_err(invalid)?;
        Ok(Self {
            issuer: Issuer::new(ca, key),
            purpose,
            expires,
            can_delegate: parsed
                .basic_constraints()
                .map_err(invalid)?
                .is_some_and(|b| b.value.path_len_constraint == Some(1)),
        })
    }

    /// Latest possible expiry of an identity issued by this CA.
    pub fn expires(&self) -> OffsetDateTime {
        self.expires
    }

    fn limit_lifetime(&self, leaf: &mut CertificateParams) -> Result<(), Error> {
        if self.expires.unix_timestamp() <= OffsetDateTime::now_utc().unix_timestamp() {
            return Err(invalid("signing certificate has expired"));
        }
        leaf.not_after = leaf.not_after.min(self.expires);
        Ok(())
    }

    /// Validate names before persisting any site or issuing keys.
    pub fn validate_hosts(hosts: &[String]) -> Result<(), Error> {
        if hosts.is_empty() || hosts.len() > 100 {
            return Err(invalid(
                "a site root and 1..100 explicit host names are required",
            ));
        }
        for name in hosts {
            if let Ok(ip) = name.parse::<IpAddr>() {
                if ip.is_unspecified() || ip.is_multicast() {
                    return Err(invalid(
                        "a listener wildcard or multicast address cannot identify a site",
                    ));
                }
            } else if !matches!(
                rustls_pki_types::ServerName::try_from(name.as_str()),
                Ok(rustls_pki_types::ServerName::DnsName(_))
            ) || name.ends_with('.')
                || name.contains('_')
            {
                return Err(invalid(format!("invalid site name '{name}'")));
            }
        }
        Ok(())
    }

    /// Issue a server identity for one or more exact DNS names and/or bare IP addresses.
    pub fn server(&self, hosts: &[String]) -> Result<Identity, Error> {
        if self.purpose != Purpose::Server {
            return Err(invalid("server CA required"));
        }
        Self::validate_hosts(hosts)?;
        self.leaf(
            "GateAegis local site",
            hosts.to_vec(),
            ExtendedKeyUsagePurpose::ServerAuth,
            90,
        )
    }

    /// Issue a client-only identity containing no server SANs.
    pub fn device(&self, id: &str) -> Result<Identity, Error> {
        self.validate_device(id)?;
        self.leaf(id, vec![], ExtendedKeyUsagePurpose::ClientAuth, 365)
    }

    /// Check a proposed device identifier before making an enrollment available.
    pub fn validate_device(&self, id: &str) -> Result<(), Error> {
        if self.purpose != Purpose::Device
            || id.is_empty()
            || id.len() > 48
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(invalid(
                "a device root and 1..48 ASCII identifier characters are required",
            ));
        }
        Ok(())
    }

    /// Sign only the verified public key. Ignore all CSR names, attributes and usages.
    pub fn sign_device(
        &self,
        id: &str,
        request: &DeviceRequest,
    ) -> Result<(Vec<u8>, [u8; 16]), Error> {
        self.validate_device(id)?;
        let (mut leaf, serial) = params(id, 365, vec![])?;
        self.limit_lifetime(&mut leaf)?;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        leaf.use_authority_key_identifier_extension = true;
        let cert = leaf.signed_by(request, &self.issuer).map_err(invalid)?;
        Ok((cert.der().to_vec(), serial))
    }

    fn leaf(
        &self,
        name: &str,
        hosts: Vec<String>,
        usage: ExtendedKeyUsagePurpose,
        days: i64,
    ) -> Result<Identity, Error> {
        let (mut leaf, serial) = params(name, days, hosts)?;
        self.limit_lifetime(&mut leaf)?;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![usage];
        leaf.use_authority_key_identifier_extension = true;
        let key = EphemeralLeafKey::generate(AcmeKeyType::EcdsaP256)?;
        let cert = leaf.signed_by(&key, &self.issuer).map_err(invalid)?;
        Ok(Identity::new(&cert, &key, serial))
    }

    /// Sign the complete device revocation list for a listener.
    pub fn revocations(&self, revoked: &[([u8; 16], i64)]) -> Result<String, Error> {
        if self.purpose != Purpose::Device {
            return Err(invalid("device CA required"));
        }
        let now = OffsetDateTime::now_utc();
        let mut revoked_certs = Vec::with_capacity(revoked.len());
        for (serial, at) in revoked {
            revoked_certs.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(serial),
                revocation_time: OffsetDateTime::from_unix_timestamp(*at).map_err(invalid)?,
                reason_code: None,
                invalidity_date: None,
            });
        }
        let crl = CertificateRevocationListParams {
            this_update: now - Duration::minutes(5),
            next_update: self.expires,
            crl_number: SerialNumber::from(revoked.len() as u64 + 1),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::PreSpecified(
                Sha256::digest(self.issuer.key().der_bytes())[..20].to_vec(),
            ),
        }
        .signed_by(&self.issuer)
        .map_err(invalid)?;
        Ok(encode_pem("X509 CRL", crl.der()))
    }

    /// PEM encoding of a public trust anchor.
    pub fn trust_pem(cert: &[u8]) -> String {
        encode_pem("CERTIFICATE", cert)
    }
}

/// P-256 public key with verified PKCS#10 proof of possession.
pub struct DeviceRequest(Vec<u8>);

impl DeviceRequest {
    /// Parse a bounded DER CSR, validating its algorithm and self-signature.
    pub fn verify(der: &[u8]) -> Result<Self, Error> {
        if der.len() > 4096 {
            return Err(invalid("device request is too large"));
        }
        let (rest, csr) = X509CertificationRequest::from_der(der).map_err(invalid)?;
        let info = &csr.certification_request_info;
        if !rest.is_empty()
            || info.version.0 != 0
            || csr.signature_value.unused_bits != 0
            || csr.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.2"
            || csr.signature_algorithm.parameters.is_some()
        {
            return Err(invalid("expected a P-256 SHA-256 request"));
        }
        let key = VerifyingKey::from_public_key_der(info.subject_pki.raw).map_err(invalid)?;
        let sig = Signature::from_der(csr.signature_value.data.as_ref()).map_err(invalid)?;
        key.verify(info.raw, &sig).map_err(invalid)?;
        Ok(Self(key.to_sec1_point(false).as_bytes().to_vec()))
    }
}

impl PublicKeyData for DeviceRequest {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// Client-side key. Only its signed request leaves the receiving device.
pub struct DeviceKey(EphemeralLeafKey);

impl DeviceKey {
    /// Create an in-memory key and a proof of possession for enrollment.
    pub fn generate() -> Result<(Self, Vec<u8>), Error> {
        let key = EphemeralLeafKey::generate(AcmeKeyType::EcdsaP256)?;
        let csr = key.create_csr_der(&[])?;
        Ok((Self(key), csr))
    }

    /// Bind a response from the authenticated issuer to the locally held key.
    pub fn finish(self, certificate: Vec<u8>) -> Result<Identity, Error> {
        let (rest, cert) = x509_parser::parse_x509_certificate(&certificate).map_err(invalid)?;
        let eku = cert.extended_key_usage().map_err(invalid)?;
        if !rest.is_empty()
            || !cert.validity().is_valid()
            || cert.is_ca()
            || !eku.is_some_and(|e| e.value.client_auth && !e.value.server_auth && !e.value.any)
            || cert.public_key().subject_public_key.data.as_ref() != self.0.der_bytes()
        {
            return Err(invalid("unexpected device certificate"));
        }
        let serial = cert.raw_serial().try_into().map_err(invalid)?;
        Ok(Identity {
            certificate,
            serial,
            key: Zeroizing::new(self.0.private_key_der().secret_der().to_vec()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_expiry_is_limited_by_issuer_and_recertification_requires_the_parent()
    -> Result<(), Error> {
        for purpose in [Purpose::Server, Purpose::Device] {
            let root = Authority::create(purpose)?;
            let parent = Authority::open(purpose, &root.certificate, root.key)?;
            let intermediate = parent.intermediate()?;
            let other = Authority::create(purpose)?;
            let wrong = Authority::open(purpose, &other.certificate, other.key)?;
            assert!(
                wrong
                    .renew_intermediate(&intermediate.certificate, intermediate.key.clone())
                    .is_err()
            );
            let renewed =
                parent.renew_intermediate(&intermediate.certificate, intermediate.key.clone())?;
            assert_ne!(intermediate.certificate, renewed.certificate);
            assert_eq!(*intermediate.key, *renewed.key);
            let mut authority =
                Authority::open(purpose, &intermediate.certificate, intermediate.key)?;
            authority.expires = OffsetDateTime::now_utc() + Duration::days(60);
            let names = [String::from("home.test")];
            let leaves = match purpose {
                Purpose::Server => vec![authority.server(&names)?.certificate],
                Purpose::Device => {
                    let (_, request) = DeviceKey::generate()?;
                    vec![
                        authority.device("test")?.certificate,
                        authority
                            .sign_device("on-device", &DeviceRequest::verify(&request)?)?
                            .0,
                    ]
                }
            };
            for der in leaves {
                let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(invalid)?;
                assert_eq!(
                    cert.validity().not_after.timestamp(),
                    authority.expires.unix_timestamp()
                );
            }
            authority.expires = OffsetDateTime::now_utc() - Duration::seconds(1);
            match purpose {
                Purpose::Server => assert!(authority.server(&names).is_err()),
                Purpose::Device => assert!(authority.device("test").is_err()),
            }
        }
        Ok(())
    }

    #[test]
    fn device_proof_is_required_and_names_are_set_by_the_issuer() -> Result<(), Error> {
        let root = Authority::create(Purpose::Device)?;
        let offline = Authority::open(Purpose::Device, &root.certificate, root.key)?;
        let issuer = offline.intermediate()?;
        let signer = Authority::open(Purpose::Device, &issuer.certificate, issuer.key)?;
        assert!(!signer.can_delegate());
        assert!(signer.intermediate().is_err());
        let (key, mut proof) = DeviceKey::generate()?;
        let request = DeviceRequest::verify(&proof)?;
        proof[10] ^= 1;
        assert!(DeviceRequest::verify(&proof).is_err());
        assert!(DeviceRequest::verify(&[0; 4097]).is_err());
        assert!(signer.sign_device("bad/name", &request).is_err());
        let (der, serial) = signer.sign_device("registered", &request)?;
        let (other, _) = DeviceKey::generate()?;
        assert!(other.finish(der.clone()).is_err());
        assert_eq!(key.finish(der)?.serial, serial);

        let key = EphemeralLeafKey::generate(AcmeKeyType::EcdsaP256)?;
        let csr = key.create_csr_der(&["unrelated.test".to_string()])?;
        let request = DeviceRequest::verify(&csr)?;
        let (der, _) = signer.sign_device("approved", &request)?;
        let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(invalid)?;
        assert!(cert.subject_alternative_name().map_err(invalid)?.is_none());
        assert_eq!(
            cert.subject()
                .iter_common_name()
                .next()
                .and_then(|n| n.as_str().ok()),
            Some("approved")
        );
        assert!(
            cert.extended_key_usage()
                .map_err(invalid)?
                .is_some_and(|eku| eku.value.client_auth && !eku.value.server_auth)
        );
        Ok(())
    }
}
