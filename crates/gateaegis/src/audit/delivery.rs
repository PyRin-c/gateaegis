use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::audit_log::AuditLogConfig;
use gateaegis_core::audit_log::delivery::{
    Code, Delivery, Sink, Status, StorageSettings, read_input, separate_credentials,
};
use gateaegis_tls::{TlsPolicySpec, build_tcp_client_config};
use http::{HeaderValue, Request, Uri, header};
use http_body_util::Full;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::AuditResult;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    storage: StorageSettings,
    siem: Endpoint,
    notification: Endpoint,
    poll_seconds: u64,
    max_retry_seconds: u64,
    request_timeout_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    url: String,
    bearer_token_file: PathBuf,
    trust_bundle: PathBuf,
}

struct PreparedEndpoint {
    uri: Uri,
    server_name: ServerName<'static>,
    connector: TlsConnector,
    authorization: HeaderValue,
}

impl Settings {
    fn load(path: &Path) -> AuditResult<Self> {
        let invalid = || io::Error::other("invalid audit delivery settings");
        let data = Zeroizing::new(read_input(path, 32 * 1024).map_err(|_| invalid())?);
        let settings: Self = toml::from_str(std::str::from_utf8(&data).map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        if !(1..=3600).contains(&settings.poll_seconds)
            || !(settings.poll_seconds..=3600).contains(&settings.max_retry_seconds)
            || !(1..=60).contains(&settings.request_timeout_seconds)
            || settings.siem.uri()? == settings.notification.uri()?
        {
            return Err(invalid().into());
        }
        Ok(settings)
    }

    fn inputs<'a>(&'a self, config: &'a Path, settings: &'a Path) -> [&'a Path; 6] {
        [
            config,
            settings,
            &self.siem.bearer_token_file,
            &self.siem.trust_bundle,
            &self.notification.bearer_token_file,
            &self.notification.trust_bundle,
        ]
    }

    fn binding(&self) -> String {
        format!("{}\n{}", self.siem.url, self.notification.url)
    }
}

impl Endpoint {
    fn uri(&self) -> io::Result<Uri> {
        let invalid = || io::Error::other("audit delivery requires a fixed HTTPS URL");
        if self.url.len() > 2048 || self.url.contains(['@', '#', '?']) {
            return Err(invalid());
        }
        let uri = self.url.parse::<Uri>().map_err(|_| invalid())?;
        if uri.scheme_str() != Some("https") || uri.host().is_none() || !uri.path().starts_with('/')
        {
            return Err(invalid());
        }
        Ok(uri)
    }

    fn prepare(&self) -> Result<PreparedEndpoint, Code> {
        let uri = self.uri().map_err(|_| Code::HttpUnavailable)?;
        let host = uri
            .host()
            .ok_or(Code::HttpUnavailable)?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| Code::HttpUnavailable)?;
        Ok(PreparedEndpoint {
            uri,
            server_name,
            connector: self.connector()?,
            authorization: self.bearer()?,
        })
    }

    fn bearer(&self) -> Result<HeaderValue, Code> {
        let bytes = Zeroizing::new(
            read_input(&self.bearer_token_file, 4096).map_err(|_| Code::HttpUnavailable)?,
        );
        let token = std::str::from_utf8(&bytes).map_err(|_| Code::HttpUnavailable)?;
        let token = token.trim_end_matches(['\r', '\n']);
        if token.is_empty()
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte))
        {
            return Err(Code::HttpUnavailable);
        }
        let value = Zeroizing::new(format!("Bearer {token}"));
        let mut header = HeaderValue::from_str(&value).map_err(|_| Code::HttpUnavailable)?;
        header.set_sensitive(true);
        Ok(header)
    }

    fn connector(&self) -> Result<TlsConnector, Code> {
        let pem = Zeroizing::new(
            read_input(&self.trust_bundle, 256 * 1024).map_err(|_| Code::HttpUnavailable)?,
        );
        let roots = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Code::HttpUnavailable)?;
        if roots.is_empty() || roots.len() > 64 {
            return Err(Code::HttpUnavailable);
        }
        let (tls, _) = build_tcp_client_config(
            &TlsPolicySpec::default(),
            &roots,
            None,
            vec![b"http/1.1".to_vec()],
        )
        .map_err(|_| Code::HttpUnavailable)?;
        Ok(TlsConnector::from(Arc::new(tls)))
    }
}

impl PreparedEndpoint {
    async fn post(&self, deadline: Duration, id: &str, data: &[u8]) -> Result<(), Code> {
        if data.len() > 8192 {
            return Err(Code::HttpUnavailable);
        }
        let uri = &self.uri;
        let authority = uri.authority().ok_or(Code::HttpUnavailable)?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let request = Request::post(uri.path())
            .header(header::HOST, authority.as_str())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, self.authorization.clone())
            .header(header::CONNECTION, "close")
            .header("idempotency-key", id)
            .body(Full::new(Bytes::copy_from_slice(data)))
            .map_err(|_| Code::HttpUnavailable)?;
        timeout(deadline, async {
            let tcp = TcpStream::connect((host, uri.port_u16().unwrap_or(443)))
                .await
                .map_err(|_| Code::HttpUnavailable)?;
            let tls = self
                .connector
                .connect(self.server_name.clone(), tcp)
                .await
                .map_err(|_| Code::HttpUnavailable)?;
            exchange(tls, request).await
        })
        .await
        .map_err(|_| Code::HttpTimeout)?
    }
}

async fn exchange(
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    request: Request<Full<Bytes>>,
) -> Result<(), Code> {
    let (mut client, connection) = http1::Builder::new()
        .max_buf_size(16 * 1024)
        .handshake(TokioIo::new(tls))
        .await
        .map_err(|_| Code::HttpUnavailable)?;
    // Receivers acknowledge durable acceptance in their final response headers.
    // Dropping the connection here avoids reading or retaining any response body.
    let response = client.send_request(request);
    tokio::pin!(response);
    let response = tokio::select! {
        biased;
        result = &mut response => result,
        _ = connection => response.await,
    };
    let status = response.map_err(|_| Code::HttpUnavailable)?.status();
    if status.is_success() {
        Ok(())
    } else {
        Err(Code::HttpRejected)
    }
}

pub(super) fn status(
    config: &AuditLogConfig,
    config_path: &Path,
    settings_path: &Path,
) -> AuditResult<String> {
    let settings = Settings::load(settings_path)?;
    let report = Delivery::status(
        config,
        &settings.storage,
        &settings.inputs(config_path, settings_path),
        &settings.binding(),
    )
    .map_err(|_| {
        io::Error::other("audit delivery status unavailable or settings disagree with the queue")
    })?;
    Ok(serde_json::to_string_pretty(&report)?)
}

pub(super) async fn run(
    config: AuditLogConfig,
    config_path: &Path,
    settings_path: &Path,
    once: bool,
) -> AuditResult<String> {
    let settings = Settings::load(settings_path)?;
    separate_credentials(
        &config,
        [
            &settings.siem.bearer_token_file,
            &settings.notification.bearer_token_file,
        ],
        &[
            config_path,
            settings_path,
            &settings.siem.trust_bundle,
            &settings.notification.trust_bundle,
        ],
    )
    .map_err(|_| {
        io::Error::other(
            "audit delivery credentials must be separate from journal and configuration files",
        )
    })?;
    let inputs = settings.inputs(config_path, settings_path);
    let mut delivery = Delivery::open(
        config,
        settings.storage.clone(),
        &inputs,
        &settings.binding(),
    )
    .map_err(|_| {
        io::Error::other(
            "audit delivery queue unavailable, already in use, or settings disagree with the queue",
        )
    })?;
    let interval = Duration::from_secs(settings.poll_seconds);
    let ceiling = Duration::from_secs(settings.max_retry_seconds);
    let deadline = Duration::from_secs(settings.request_timeout_seconds);
    let runtime = Handle::current();
    let mut poll = || {
        tokio::task::block_in_place(|| {
            // Prepare each endpoint at most once, on its first use in this poll.
            let mut siem = None;
            let mut notification = None;
            delivery
                .poll(|sink, id, data| {
                    let (endpoint, cached) = match sink {
                        Sink::Siem => (&settings.siem, &mut siem),
                        Sink::Notification => (&settings.notification, &mut notification),
                    };
                    let prepared = cached
                        .get_or_insert_with(|| endpoint.prepare())
                        .as_ref()
                        .map_err(|code| *code)?;
                    runtime.block_on(prepared.post(deadline, id, data))
                })
                .cloned()
                .map_err(|_| io::Error::other("audit delivery status could not be persisted"))
        })
    };
    if once {
        let report = poll()?;
        let output = serde_json::to_string(&report)?;
        if report.degraded() {
            println!("{output}");
            return Err(io::Error::other("audit delivery is degraded").into());
        }
        return Ok(output);
    }

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut wait = Duration::ZERO;
    let mut retry = interval;
    loop {
        // Register for shutdown before the first poll. A signal during a poll
        // is handled after that poll has saved all completed receipts.
        tokio::select! {
            biased;
            result = &mut shutdown => {
                result.map_err(|_| io::Error::other("audit delivery shutdown signal unavailable"))?;
                return Ok(String::new());
            }
            () = tokio::time::sleep(wait) => {}
        }
        let report = poll()?;
        if report.degraded() {
            eprintln!("{}", serde_json::to_string(&report)?);
        }
        wait = next_wait(&mut retry, interval, ceiling, &report);
    }
}

fn next_wait(
    retry: &mut Duration,
    interval: Duration,
    ceiling: Duration,
    report: &Status,
) -> Duration {
    if report.has_fault() {
        let wait = *retry;
        *retry = (*retry * 2).min(ceiling);
        wait
    } else {
        *retry = interval;
        interval
    }
}

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => Ok(()),
            result = tokio::signal::ctrl_c() => result,
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_backoff_resets_with_deferred_notifications() {
        let interval = Duration::from_secs(5);
        let ceiling = Duration::from_secs(40);
        let mut retry = interval;
        let mut report = Status {
            pending_notifications: 2,
            notification_error: Some(Code::HttpUnavailable),
            ..Status::default()
        };
        for seconds in [5, 10, 20, 40, 40] {
            assert_eq!(
                next_wait(&mut retry, interval, ceiling, &report).as_secs(),
                seconds
            );
        }
        report.notification_error = None;
        report.pending_notifications = 1;
        assert!(report.degraded());
        assert_eq!(next_wait(&mut retry, interval, ceiling, &report), interval);
        assert_eq!(retry, interval);
        report.pending_notifications = 0;
        assert!(!report.degraded());
    }
}
