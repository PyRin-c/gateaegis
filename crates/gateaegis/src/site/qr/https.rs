//! A single HTTPS identity is selected and validated before any QR becomes visible.
use super::{IpAddr, Options, Result, Site, client_host, host_header, normalized_name};
use crate::site::{bare, fingerprint, outside_public};
use gateaegis_core::{
    acme::{
        AcmeChallengeStore, AcmeChallengeType, AcmeClient, AcmeProviderConfig, acme_cert_paths,
        local::Authority, persisted_acme_cert_is_fresh,
    },
    config::CertificateSource,
};
use gateaegis_tls::{TlsPolicySpec, load_certificate_from_files_with_options};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, clap::Args)]
pub(super) struct Settings {
    /// Bring a PEM certificate chain already trusted by the receiving browser.
    /// By default only public roots are accepted. For a private CA add --tls-trust-bundle.
    #[arg(long, requires = "tls_key", conflicts_with = "acme")]
    tls_cert: Option<PathBuf>,
    /// Private key for --tls-cert. Never included in QR data.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Private file for a password-protected PEM key.
    #[arg(long, requires = "tls_key")]
    tls_key_password_file: Option<PathBuf>,
    /// Verify the delivery chain only against this PEM bundle. The device must already trust the CA.
    #[arg(long, conflicts_with = "receiver_url")]
    tls_trust_bundle: Option<PathBuf>,
    /// Obtain or renew a certificate for --host with a standalone DNS-01 provider TOML.
    #[arg(long, requires = "host")]
    acme: Option<PathBuf>,
    /// Require HTTPS even for first use. Disable the offline receiver.
    #[arg(long)]
    pub(super) https_only: bool,
}

fn secure_url(url: &str) -> bool {
    url.parse::<http::Uri>().is_ok_and(|uri| {
        uri.scheme_str() == Some("https")
            && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
    })
}

fn storage(site: &gateaegis_core::Config, path: &Path) -> Result<PathBuf> {
    use std::path::Component;
    if path.components().any(|part| part == Component::ParentDir) {
        return Err("choose an ACME storage_dir without parent traversal".into());
    }
    let full = std::path::absolute(path)?;
    let mut parent = full.as_path();
    while !parent.try_exists()? {
        parent = parent.parent().ok_or("missing ACME storage parent")?;
    }
    let parent_dir = parent.canonicalize()?;
    outside_public(site, &parent_dir)?;
    let mut target = parent_dir;
    for component in full.strip_prefix(parent)?.components() {
        target.push(component);
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder.create(&target)?;
        target = target.canonicalize()?;
        outside_public(site, &target)?;
    }
    if !target.is_dir() {
        return Err("ACME storage_dir is not a directory".into());
    }
    Ok(target)
}

struct Verification<'a> {
    name: &'a str,
    policy: &'a TlsPolicySpec,
    ttl: u64,
    roots: Vec<CertificateDer<'static>>,
    public: bool,
}

impl Verification<'_> {
    fn check(&self, chain: &[CertificateDer<'_>]) -> Result<()> {
        let (first, rest) = chain.split_first().ok_or("missing TLS certificate")?;
        let leaf = webpki::EndEntityCert::try_from(first)?;
        leaf.verify_is_valid_for_subject_name(&ServerName::try_from(self.name)?)?;
        let end = time::OffsetDateTime::now_utc().unix_timestamp() + i64::try_from(self.ttl)?;
        for cert in chain {
            let (extra, parsed) = x509_parser::parse_x509_certificate(cert.as_ref())
                .map_err(|_| "invalid TLS chain")?;
            if !extra.is_empty()
                || !parsed.validity().is_valid()
                || parsed.validity().not_after.timestamp() <= end
            {
                return Err("TLS chain is not valid for the entire sharing period".into());
            }
        }
        let mut anchors = Vec::new();
        for root in &self.roots {
            let (extra, parsed) = x509_parser::parse_x509_certificate(root.as_ref())
                .map_err(|_| "invalid trust bundle")?;
            if extra.is_empty()
                && parsed.is_ca()
                && parsed.validity().is_valid()
                && parsed.validity().not_after.timestamp() > end
            {
                anchors.push(webpki::anchor_from_trusted_cert(root)?);
            }
        }
        if self.public {
            anchors.extend_from_slice(webpki_roots::TLS_SERVER_ROOTS);
        }
        let path = leaf.verify_for_usage(
            self.policy.certificate_verifiers()?.all, &anchors, rest,
            UnixTime::now(), webpki::KeyUsage::server_auth(), None, None
        ).map_err(|e| format!("unverified HTTPS chain ({e}). Supply all intermediates and, for a private CA, --tls-trust-bundle"))?;
        let mut supplied = rest.iter();
        for intermediate in path.intermediate_certificates() {
            if supplied.next() != Some(&intermediate.der()) {
                return Err("HTTPS intermediates must be in issuer order".into());
            }
        }
        if let Some(root) = supplied.next()
            && (supplied.next().is_some()
                || &webpki::anchor_from_trusted_cert(root)? != path.anchor())
        {
            return Err("unrelated certificate in HTTPS chain".into());
        }
        Ok(())
    }

    fn files(&self, paths: &(PathBuf, PathBuf), password: Option<&Path>) -> Result<()> {
        let loaded = load_certificate_from_files_with_options(
            "delivery",
            &paths.0,
            &paths.1,
            password,
            None,
            self.policy,
        )?;
        self.check(&loaded.certified_key.cert)
    }
}

async fn obtain(
    mut cfg: AcmeProviderConfig,
    verify: &Verification<'_>,
    dir: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let name = verify.name;
    if cfg.challenge != AcmeChallengeType::Dns01
        || cfg.trust_bundle.is_none()
        || !secure_url(&cfg.directory_url)
        || !cfg.dns01_webhook_url.as_deref().is_some_and(secure_url)
        || cfg.contact_email.trim().is_empty()
        || cfg.storage_dir.as_os_str().is_empty()
        || cfg.renew_before_days == 0
        || cfg.dns01_propagation_wait_ms > 600_000
        || !name.contains('.')
        || name.parse::<IpAddr>().is_ok()
    {
        return Err("use a DNS --host, challenge = \"dns01\", HTTPS directory and webhook, contact_email, storage_dir and trust_bundle".into());
    }
    let site = gateaegis_core::Config::load_file(&dir.join("gateaegis.toml"))?;
    cfg.storage_dir = storage(&site, &cfg.storage_dir)?;
    let id = format!("qr-{}", &fingerprint(name.as_bytes())[..32]);
    let domains = [name.to_owned()];
    let paths = acme_cert_paths(&cfg.storage_dir, &id);
    if !persisted_acme_cert_is_fresh(&cfg.storage_dir, &id, &domains, cfg.renew_before_days)
        || verify.files(&paths, None).is_err()
    {
        let result = async {
            let mut client = AcmeClient::new("qr", cfg, Arc::new(AcmeChallengeStore::new()), None)?;
            client
                .issue_checked(&id, &domains, verify.policy, |chain| {
                    verify
                        .check(chain)
                        .map_err(|e| gateaegis_core::Error::ConfigValidation(e.to_string()))
                })
                .await
        }
        .await;
        if let Err(error) = result {
            if verify.files(&paths, None).is_err() {
                return Err(error.into());
            }
            eprintln!(
                "ACME renewal failed. Using the verified cached HTTPS certificate for this session."
            );
        }
    }
    Ok(paths)
}

pub(super) struct Endpoint {
    pub host: String,
    pub external: bool,
    pub source: CertificateSource,
}

pub(super) async fn resolve(
    opts: &Options,
    site: &Site,
    bind: IpAddr,
    policy: &TlsPolicySpec,
) -> Result<Endpoint> {
    let options = &opts.https;
    let external = options.acme.is_some() || options.tls_cert.is_some();
    let host = if external {
        let name = normalized_name(&opts.host.clone().unwrap_or_else(|| bind.to_string()))?;
        Authority::validate_hosts(std::slice::from_ref(&name))?;
        if name.parse::<IpAddr>().is_ok_and(|ip| ip != bind) {
            return Err("use the exact LAN IP or a DNS name for this listener".into());
        }
        host_header(&name)
    } else {
        client_host(site, bind, opts.host.as_deref())?
    };
    let name = bare(&host);
    if options.tls_trust_bundle.is_some() && !external {
        return Err("--tls-trust-bundle requires --tls-cert or --acme".into());
    }
    let provider = options
        .acme
        .as_deref()
        .map(|path| -> Result<AcmeProviderConfig> {
            Ok(toml::from_str(&fs::read_to_string(path)?)?)
        })
        .transpose()?;
    let roots = if let Some(bundle) = &options.tls_trust_bundle {
        gateaegis_tls::load_trust_roots_from_pem_file(bundle)?
    } else if let Some(provider) = &provider {
        gateaegis_tls::load_trust_roots_from_pem_file(
            provider
                .trust_bundle
                .as_deref()
                .ok_or("missing ACME trust_bundle")?,
        )?
    } else if external {
        // The site root being distributed cannot establish trust for first use.
        Vec::new()
    } else {
        vec![CertificateDer::from(fs::read(opts.dir.join("root.cer"))?)]
    };
    let verify = Verification {
        name: &name,
        policy,
        ttl: opts.ttl,
        roots,
        public: external && options.tls_trust_bundle.is_none(),
    };
    let paths = if let Some(provider) = provider {
        obtain(provider, &verify, &opts.dir).await?
    } else if let (Some(cert), Some(key)) = (&options.tls_cert, &options.tls_key) {
        (cert.clone(), key.clone())
    } else {
        let path = opts.dir.join("server.pem");
        (path.clone(), path)
    };
    verify.files(&paths, options.tls_key_password_file.as_deref())?;
    let (certificate, private_key) = paths;
    let source = CertificateSource::Files {
        certificate,
        private_key,
        private_key_password_file: options.tls_key_password_file.clone(),
        ocsp_staple_file: None,
    };
    Ok(Endpoint {
        host,
        external,
        source,
    })
}

// Verify the listener itself before advertising an invitation. The host is authenticated
// against the site root, while TCP always goes to this process's actual bound address.
pub(super) async fn verify_local(
    server: &super::ServerHandle,
    host: &str,
    root: &[u8],
) -> Result<()> {
    use tokio::{net::TcpStream, time::timeout};
    use tokio_rustls::TlsConnector;
    let addr = server
        .bound_listeners()
        .iter()
        .find(|l| l.id == super::DEVICE)
        .ok_or("missing HTTPS delivery listener")?
        .local_addr;
    let (tls, _) = gateaegis_tls::build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[CertificateDer::from(root.to_vec())],
        None,
        vec![b"http/1.1".to_vec()],
    )?;
    let name = ServerName::try_from(bare(host))?;
    let connector = TlsConnector::from(Arc::new(tls));
    timeout(std::time::Duration::from_secs(5), async {
        let socket = TcpStream::connect(addr).await?;
        connector.connect(name, socket).await
    })
    .await??;
    Ok(())
}
