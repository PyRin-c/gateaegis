//! Keep the last usable TLS generation when a file is temporarily unavailable.
use super::{Password, Registry, Result, ServerIssuer, Site, fingerprint, fs, load_site, renew};
use gateaegis_core::{ServerBuilder, ServerHandle};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub(super) fn valid_until(pem: &[u8]) -> Result<i64> {
    let mut expires = None;
    for cert in CertificateDer::pem_slice_iter(pem) {
        let der = cert?;
        let (rest, parsed) =
            x509_parser::parse_x509_certificate(der.as_ref()).map_err(|_| "invalid certificate")?;
        let end = parsed.validity().not_after.timestamp();
        if !rest.is_empty()
            || !parsed.validity().is_valid()
            || end <= OffsetDateTime::now_utc().unix_timestamp()
        {
            return Err("server certificate chain is not currently valid".into());
        }
        expires = Some(expires.map_or(end, |old: i64| old.min(end)));
    }
    expires.ok_or_else(|| "missing server certificate".into())
}

#[derive(PartialEq, Eq)]
struct Revision {
    certificate: String,
    devices: Option<(String, String)>,
    expires: i64,
}

fn revision(dir: &Path, mtls: bool) -> Result<Revision> {
    let pem = Zeroizing::new(fs::read(dir.join("server.pem"))?);
    let devices = if mtls {
        if dir.join("devices/registry.pending").try_exists()? {
            drop(Registry::open(dir)?);
        }
        Some((
            fingerprint(&fs::read(dir.join("devices.crl"))?),
            fingerprint(&fs::read(dir.join("devices.pem"))?),
        ))
    } else {
        None
    };
    Ok(Revision {
        certificate: fingerprint(&pem),
        devices,
        expires: valid_until(&pem)?,
    })
}

fn monitor_error_code(error: &(dyn std::error::Error + 'static)) -> &'static str {
    if let Some(error) = error.downcast_ref::<gateaegis_core::Error>() {
        error.log_code()
    } else if error.is::<std::io::Error>() {
        "io"
    } else {
        "site_runtime"
    }
}

fn next_renewal(dir: &Path, ca: Option<&Path>, pass: &Password) -> Instant {
    let fresh = pass.file_retry();
    let result = ServerIssuer::load(dir, ca, fresh.as_ref().unwrap_or(pass))
        .and_then(|issuer| renew(dir, &issuer, true));
    let delay = if let Err(err) = result {
        eprintln!(
            "Certificate renewal failed ({}). Retrying in 60 seconds while the current certificate remains valid.",
            monitor_error_code(err.as_ref())
        );
        60
    } else {
        3600
    };
    Instant::now() + Duration::from_secs(delay)
}

struct Monitor {
    site: Site,
    active: Revision,
    retry_config: bool,
}

impl Monitor {
    async fn refresh(&mut self, dir: &Path, server: &ServerHandle) -> Result<()> {
        let current = revision(dir, self.site.mtls)?;
        if self.active == current && !self.retry_config {
            return Ok(());
        }
        if let Err(error) = server
            .reload_from_file(&dir.join("gateaegis.toml"), true)
            .await
        {
            match error {
                gateaegis_core::Error::ReloadAuditCompletionFailed {
                    published: true, ..
                } => {
                    // The disk configuration and updated assets were already published.
                    self.active = current;
                    self.retry_config = false;
                    return Err(error.into());
                }
                gateaegis_core::Error::AegisAuditUnavailable { .. }
                | gateaegis_core::Error::ReloadAuditCompletionFailed { .. } => {
                    return Err(error.into());
                }
                _ => {}
            }
            if self.active.devices != current.devices {
                // Do not defer revocation just because an unrelated route edit is incomplete.
                server.reload_active_files().await?;
                self.active = current;
                self.retry_config = true;
                eprintln!("Applied device updates with the running configuration.");
            }
            return Err(error.into());
        }
        self.active = current;
        self.retry_config = false;
        println!("Activated updated certificate or revocation list");
        Ok(())
    }

    async fn watch(
        &mut self,
        dir: &Path,
        ca: Option<&Path>,
        pass: &Password,
        server: &ServerHandle,
        mut next: Instant,
    ) -> Result<()> {
        let mut last_error = None;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if matches!(dir.join("retired.toml").try_exists(), Ok(true)) {
                return Ok(());
            }
            let result = match load_site(dir) {
                Ok(site)
                    if site.generation != self.site.generation || site.owner != self.site.owner =>
                {
                    return Err("site assignment changed".into());
                }
                Ok(_) => {
                    if Instant::now() >= next {
                        next = next_renewal(dir, ca, pass);
                    }
                    self.refresh(dir, server).await
                }
                Err(err) => Err(err),
            };
            if let Err(error) = result {
                let code = monitor_error_code(error.as_ref());
                if last_error != Some(code) {
                    last_error = Some(code);
                    eprintln!(
                        "Site refresh failed ({code}). Keeping the active configuration and retrying."
                    );
                }
            } else {
                last_error = None;
            }
            if self.active.expires <= OffsetDateTime::now_utc().unix_timestamp() {
                return Err(
                    "active TLS certificate expired. Restore the issuer and run site renew".into(),
                );
            }
        }
    }
}

pub(super) async fn serve(dir: &Path, ca: Option<&Path>, pass: &Password) -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
    let site = load_site(dir)?;
    let path = dir.join("gateaegis.toml");
    let next = next_renewal(dir, ca, pass);
    let active = revision(dir, site.mtls)?;
    let builder = ServerBuilder::from_config_file(&path)?;
    builder.config().preflight_check()?;
    let handle = builder.build()?.start().await?;
    for listener in handle.bound_listeners() {
        println!(
            "HTTPS {} / {} / {}",
            listener.local_addr, site.owner, site.generation
        );
    }
    let mut monitor = Monitor {
        site,
        active,
        retry_config: false,
    };
    let result = tokio::select! {
        ()=crate::serve_until_shutdown(&handle,&path)=>Ok(()),
        outcome=monitor.watch(dir,ca,pass,&handle,next)=>outcome,
    };
    handle.shutdown_gracefully().await?;
    result
}
