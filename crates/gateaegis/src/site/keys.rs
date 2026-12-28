//! Password-protected PKCS#8 CA storage and delegated signing.
use super::{
    Authority, Purpose, Result, atomic_write_file, fingerprint, fs, load_site, private_dir,
    write_new,
};
use gateaegis_core::acme::local::Identity;
use gateaegis_tls::fill_os_random;
use pkcs8::{
    EncryptedPrivateKeyInfoOwned,
    der::{Decode, Encode, asn1::OctetString},
    pkcs5::pbes2::Parameters,
};
use std::{
    cell::OnceCell,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Password {
    path: Option<PathBuf>,
    value: OnceCell<Zeroizing<String>>,
}

impl Password {
    pub(super) fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            ..Self::default()
        }
    }

    pub(super) fn source(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub(super) fn get(&self) -> Result<&str> {
        if let Some(value) = self.value.get() {
            return Ok(value);
        }
        let mut value = Zeroizing::new(if let Some(path) = &self.path {
            fs::read_to_string(path)?
        } else {
            rpassword::prompt_password("Local CA passphrase (12+ characters): ")?
        });
        let len = value.trim_end_matches(['\r', '\n']).len();
        value.truncate(len);
        if !(12..=1024).contains(&value.chars().count())
            || value.chars().any(char::is_control)
            || value.trim().is_empty()
        {
            return Err("use a CA passphrase of 12..1024 characters".into());
        }
        Ok(self.value.get_or_init(|| value))
    }

    // A corrected password file should work on the next scheduled retry.
    // Only an interactively entered password has to survive between checks.
    pub(super) fn file_retry(&self) -> Option<Self> {
        self.path.as_ref().map(|file| Self::new(Some(file.clone())))
    }

    pub(super) fn matches(&self, other: &str) -> bool {
        self.value
            .get()
            .is_some_and(|value| value.as_str() == other)
    }

    pub(super) fn confirm_new(&self) -> Result<()> {
        let password = self.get()?;
        if self.path.is_none()
            && *Zeroizing::new(rpassword::prompt_password("Confirm CA passphrase: ")?) != password
        {
            return Err("CA passphrases differ".into());
        }
        Ok(())
    }

    fn encrypt(&self, key: &[u8]) -> Result<Vec<u8>> {
        let mut salt = [0; 16];
        let mut iv = [0; 16];
        fill_os_random(&mut salt)?;
        fill_os_random(&mut iv)?;
        let params = Parameters::generate_pbkdf2_sha256_aes256cbc(600_000, &salt, iv)?;
        let ciphertext = params.encrypt(self.get()?.as_bytes(), key)?;
        Ok(EncryptedPrivateKeyInfoOwned {
            encryption_algorithm: params.into(),
            encrypted_data: OctetString::new(ciphertext)?,
        }
        .to_der()?)
    }

    fn open(&self, key: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
        let Ok(encrypted) = EncryptedPrivateKeyInfoOwned::from_der(&key) else {
            // Legacy PKCS#8. Authority::open still verifies the key and certificate.
            return Ok(key);
        };
        let key = encrypted
            .decrypt(self.get()?.as_bytes())
            .map_err(|_| "could not unlock CA key, check the CA passphrase")?;
        Ok(Zeroizing::new(key.as_bytes().to_vec()))
    }
}

fn store(dir: &Path, stem: &str, id: &Identity, pass: &Password) -> Result<()> {
    let encrypted = pass.encrypt(&id.key)?;
    private_dir(dir)?;
    write_new(&dir.join(format!("{stem}.key")), &encrypted)?;
    write_new(&dir.join(format!("{stem}.cer")), &id.certificate)
}

pub(super) fn initialize(
    dir: &Path,
    purpose: Purpose,
    pass: &Password,
) -> Result<(Authority, Vec<u8>)> {
    let root = Authority::create(purpose)?;
    store(dir, "root", &root, pass)?;
    Ok((
        Authority::open(purpose, &root.certificate, root.key)?,
        root.certificate,
    ))
}

pub(super) fn authority(
    dir: &Path,
    purpose: Purpose,
    pass: &Password,
) -> Result<(Authority, Vec<u8>)> {
    let stem = if dir.join("issuer.cer").try_exists()? {
        "issuer"
    } else {
        "root"
    };
    let cert = fs::read(dir.join(format!("{stem}.cer")))?;
    let key = pass.open(Zeroizing::new(fs::read(dir.join(format!("{stem}.key")))?))?;
    Ok((Authority::open(purpose, &cert, key)?, cert))
}

pub(super) fn delegate(
    dir: &Path,
    purpose: Purpose,
    root: Authority,
    pass: &Password,
) -> Result<(Authority, Vec<u8>)> {
    let id = root.intermediate()?;
    drop(root);
    store(dir, "issuer", &id, pass)?;
    Ok((
        Authority::open(purpose, &id.certificate, id.key)?,
        id.certificate,
    ))
}

pub(super) struct ServerIssuer {
    signer: Authority,
    intermediate: Option<Vec<u8>>,
}

impl ServerIssuer {
    pub(super) fn load(dir: &Path, ca: Option<&Path>, pass: &Password) -> Result<Self> {
        let site = load_site(dir)?;
        let online = dir.join("ca");
        if let Some(expected) = site.issuer {
            if let Some(ca) = ca
                && fingerprint(&fs::read(ca.join("root.cer"))?) != site.fingerprint
            {
                return Err("different shared root".into());
            }
            let (signer, cert) = authority(&online, Purpose::Server, pass)?;
            if fingerprint(&cert) != expected
                && site.next_issuer.as_ref() != Some(&fingerprint(&cert))
            {
                return Err("different server intermediate".into());
            }
            Ok(Self {
                signer,
                intermediate: Some(cert),
            })
        } else {
            let (signer, cert) = authority(ca.unwrap_or(&online), Purpose::Server, pass)?;
            if fingerprint(&cert) != site.fingerprint {
                return Err("different server CA".into());
            }
            Ok(Self {
                signer,
                intermediate: None,
            })
        }
    }
    pub(super) fn expires(&self) -> time::OffsetDateTime {
        self.signer.expires()
    }

    pub(super) fn check_pin(&self, site: &super::Site) -> Result<()> {
        if let Some(cert) = &self.intermediate {
            let pin = fingerprint(cert);
            if site.issuer.as_ref() != Some(&pin) && site.next_issuer.as_ref() != Some(&pin) {
                return Err("issuer changed during renewal. Retry".into());
            }
        }
        Ok(())
    }

    pub(super) fn issue(&self, hosts: &[String]) -> Result<Zeroizing<String>> {
        Ok(self
            .signer
            .server(hosts)?
            .chain(self.intermediate.as_deref()))
    }
}

fn recertify(
    dir: &Path,
    parent: &Path,
    purpose: Purpose,
    offline: &Password,
    pass: &Password,
) -> Result<(Authority, Vec<u8>)> {
    let (root, _) = authority(parent, purpose, offline)?;
    let old = fs::read(dir.join("issuer.cer"))?;
    let key = pass.open(Zeroizing::new(fs::read(dir.join("issuer.key"))?))?;
    let id = root.renew_intermediate(&old, key)?;
    Ok((
        Authority::open(purpose, &id.certificate, id.key)?,
        id.certificate,
    ))
}

pub(super) fn renew_issuers(
    dir: &Path,
    offline_dir: Option<PathBuf>,
    ca: Option<&Path>,
    root_password_file: Option<PathBuf>,
    pass: &Password,
) -> Result<()> {
    let site = load_site(dir)?;
    if site.issuer.is_none() {
        return Err("legacy sites have no intermediate to renew".into());
    }
    let offline = offline_dir.unwrap_or_else(|| {
        let mut path = dir.as_os_str().to_owned();
        path.push(".offline");
        PathBuf::from(path)
    });
    let separate = root_password_file.map(|f| Password::new(Some(f)));
    let offline_pass = separate.as_ref().unwrap_or(pass);
    let server_root = ca.map_or_else(|| offline.join("sites"), Path::to_path_buf);
    if fingerprint(&fs::read(server_root.join("root.cer"))?) != site.fingerprint {
        return Err("different server root".into());
    }
    let (signer, cert) = recertify(
        &dir.join("ca"),
        &server_root,
        Purpose::Server,
        offline_pass,
        pass,
    )?;
    let device = site
        .mtls
        .then(|| {
            recertify(
                &dir.join("devices"),
                &offline.join("devices"),
                Purpose::Device,
                offline_pass,
                pass,
            )
        })
        .transpose()?;
    let issuer = ServerIssuer {
        signer,
        intermediate: Some(cert.clone()),
    };
    let _guard = super::registry::exclusive(&dir.join("renew.lock"))?;
    let mut current = load_site(dir)?;
    let path = dir.join("ca/issuer.cer");
    let pin = fingerprint(&fs::read(&path)?);
    if site.generation != current.generation
        || (current.issuer.as_ref() != Some(&pin) && current.next_issuer.as_ref() != Some(&pin))
    {
        return Err("site or issuer changed".into());
    }
    let update = if let Some((signer, cert)) = device {
        let registry = super::Registry::open(dir)?;
        let trusted = gateaegis_tls::load_trust_roots_from_pem_file(&dir.join("devices.pem"))?;
        let [anchor] = trusted.as_slice() else {
            return Err("expected one device issuer".into());
        };
        if webpki::anchor_from_trusted_cert(anchor)?
            != webpki::anchor_from_trusted_cert(&rustls_pki_types::CertificateDer::from(
                cert.as_slice(),
            ))?
        {
            return Err("device issuer would change existing trust".into());
        }
        Some((registry, signer, cert))
    } else {
        None
    };
    let meta = dir.join("site.json");
    // Pin both versions while publishing. A restart between writes can use either.
    current.issuer = Some(pin);
    current.next_issuer = Some(fingerprint(&cert));
    atomic_write_file(&meta, &serde_json::to_vec(&current)?, true)?;
    atomic_write_file(&path, &cert, true)?;
    current.issuer = current.next_issuer.take();
    atomic_write_file(&meta, &serde_json::to_vec(&current)?, true)?;
    super::renew_locked(dir, &issuer, false)?;
    if let Some((registry, signer, cert)) = update {
        // The issuer and each prior revocation can be recovered together after an interrupted write.
        registry.publish(&signer, Some(cert))?;
    }
    println!(
        "Renewed intermediate certificates with the existing keys. Return the roots to offline storage. Reload or restart unmanaged listeners."
    );
    Ok(())
}

// Preserve existing anchors and serials. Old roots with pathLen=0 cannot delegate.
pub(super) fn protect(dir: &Path, ca: Option<&Path>, pass: &Password) -> Result<()> {
    let site = load_site(dir)?;
    pass.confirm_new()?;
    let online = dir.join("ca");
    let server = if site.issuer.is_some() {
        &online
    } else {
        ca.unwrap_or(&online)
    };
    let _ = ServerIssuer::load(dir, ca, pass)?;
    let devices = dir.join("devices");
    let mut dirs = vec![server];
    if site.mtls {
        super::device_authority(dir, pass)?;
        dirs.push(&devices);
    }
    for directory in dirs {
        let path = directory.join("root.key");
        if !directory.join("issuer.cer").try_exists()? {
            let key = Zeroizing::new(fs::read(&path)?);
            if EncryptedPrivateKeyInfoOwned::from_der(&key).is_err() {
                atomic_write_file(&path, &pass.encrypt(&key)?, true)?;
                println!("Encrypted {}", path.display());
            }
        }
    }
    Ok(())
}
