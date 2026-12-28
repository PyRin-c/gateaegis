//! Temporary, isolated certificate delivery listeners.
use super::{
    Device, Registry, Result, Site, device_authority, host_header, load_site, normalized_name, p12,
};
use bytes::Bytes;
use clap::Args;
use gateaegis_core::{
    Config, ConnectionInfo, GateBody, ProxyHandler, RequestBody, RequestMeta, ServerBuilder,
    ServerHandle,
    acme::{
        base64url_encode,
        local::{Authority, DeviceRequest},
    },
    config::{CertificateConfig, ListenerConfig, ListenerProtocol},
    handler::BoxFuture,
};
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use std::{
    fs,
    io::{IsTerminal, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

mod page;
pub(super) use page::receiver;
mod enroll;
mod https;
use enroll::Enrollment;

const VIEW: &str = "qr-display";

const DEVICE: &str = "device-identity";

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // Independent CLI switches.
pub struct Options {
    /// Directory created by 'site create'.
    #[arg(long)]
    dir: PathBuf,
    /// Also prepare a new, single-use encrypted identity for this unique device name.
    #[arg(long)]
    name: Option<String>,
    /// With a new approval, replace a registered device and revoke its old serial.
    #[arg(long, requires = "name")]
    replace: bool,
    /// Private local IP to listen on. Defaults to the site's listener address.
    #[arg(long)]
    bind: Option<IpAddr>,
    /// Local network interface index for an IPv6 link-local listener.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    scope_id: Option<u32>,
    /// DNS name or IP covered by the delivery certificate.
    #[arg(long)]
    host: Option<String>,
    /// Use a trusted HTTPS copy of 'site receiver' for a one-scan public root.
    /// The QR carries the public certificate. No client invitation is sent to that page.
    #[arg(long, value_parser = receiver_url, conflicts_with_all = ["on_device","client_only","acme","tls_cert","https_only"])]
    receiver_url: Option<String>,
    /// Only share a browser identity with an already trusted device.
    #[arg(long, requires = "name", conflicts_with = "on_device")]
    client_only: bool,
    /// Require a signed request from 'site receive'. The private key stays on the device.
    #[arg(long, requires = "name", conflicts_with = "password_file")]
    on_device: bool,
    /// Optional fixed HTTPS port for both download paths.
    #[arg(long, visible_alias = "port", default_value_t = 0)]
    tls_port: u16,
    #[command(flatten)]
    https: https::Settings,
    /// Lifetime in seconds (1 to 900).
    #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=900))]
    ttl: u64,
    /// Private password file for the identity. Otherwise prompt without echo.
    #[arg(long, requires = "name")]
    password_file: Option<PathBuf>,
    /// Print the download URLs as well. Treat the output as private.
    #[arg(long)]
    print_url: bool,
}

// This URL is printed on the operator's terminal and embedded in the viewer HTML.
fn receiver_url(value: &str) -> std::result::Result<String, String> {
    let invalid = "provide a direct HTTPS receiver URL without credentials, query or fragment";
    if value.len() > 512
        || !value.starts_with("https://")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/[]".contains(&b))
    {
        return Err(invalid.into());
    }
    let uri = value.parse::<http::Uri>().map_err(|_| invalid)?;
    let host = uri.host().ok_or(invalid)?;
    let name = normalized_name(host).map_err(|_| invalid)?;
    Authority::validate_hosts(&[name]).map_err(|_| invalid)?;
    let suffix = uri
        .authority()
        .ok_or(invalid)?
        .as_str()
        .strip_prefix(host)
        .ok_or(invalid)?;
    if (!suffix.is_empty() && uri.port_u16().is_none_or(|p| p == 0))
        || uri.path().split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err(invalid.into());
    }
    Ok(value.to_owned())
}

pub(super) fn local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
    }
}

fn token() -> Result<String> {
    let mut token = [0u8; 24];
    gateaegis_tls::fill_os_random(&mut token)?;
    Ok(base64url_encode(&token))
}

struct Channel {
    id: &'static str,
    host: String,
    path: String,
}

impl Channel {
    fn new(id: &'static str, host: String) -> Result<Self> {
        Ok(Self {
            id,
            host,
            path: format!("/{}/", token()?),
        })
    }
    fn url(&self, server: &ServerHandle) -> Result<String> {
        let addr = server
            .bound_listeners()
            .iter()
            .find(|l| l.id == self.id)
            .ok_or("QR listener unavailable")?
            .local_addr;
        let scheme = if self.id == DEVICE { "https" } else { "http" };
        Ok(format!(
            "{scheme}://{}:{}{}",
            self.host,
            addr.port(),
            self.path
        ))
    }
    fn file<'a>(
        &self,
        conn: &ConnectionInfo,
        meta: &RequestMeta,
        req: &'a Request<()>,
    ) -> Option<&'a str> {
        if conn.listener_id != self.id
            || meta.host != self.host
            || (self.id == DEVICE) != conn.tls.is_some()
            || req.uri().query().is_some()
            || !local(conn.peer_addr.ip())
            || (self.id == VIEW && !conn.peer_addr.ip().is_loopback())
        {
            return None;
        }
        req.uri().path().strip_prefix(&self.path)
    }
}

struct Share {
    view: Channel,
    root: Option<Channel>,
    client: Option<Channel>,
    viewer: OnceLock<Bytes>,
    screenshot: OnceLock<Bytes>,
    der: Bytes,
    pem: Bytes,
    enrollment: Option<Enrollment>,
    external: bool,
    offline: bool,
    on_device: bool,
    dir: PathBuf,
    generation: String,
    expires: Instant,
    done: Arc<Notify>,
    registration_failed: OnceLock<()>,
}

impl Share {
    fn active(&self) -> bool {
        Instant::now() < self.expires
            && load_site(&self.dir).is_ok_and(|site| site.generation == self.generation)
    }

    fn display(&self, server: &ServerHandle, opts: &Options, site: &Site) -> Result<()> {
        let root = self.root.as_ref().map(|ch| ch.url(server)).transpose()?;
        // The operator's screen is the out-of-band trust channel. An ordinary HTTPS
        // link is only appropriate for a certificate already trusted by the browser.
        let root = root.map(|url| {
            if self.external && !self.on_device {
                format!("{url}#sha256={}", site.fingerprint)
            } else {
                let mode = match (self.on_device, self.external, opts.https.https_only) {
                    (true, true, _) => "GA1X",
                    (true, _, _) => "GA1D",
                    (_, _, true) => "GA1H",
                    _ => "GA1",
                };
                format!(
                    "{mode}.{}.{}.{url}",
                    site.fingerprint,
                    base64url_encode(&self.der)
                )
            }
        });
        // Only the public anchor, its digest and a display deadline go in the fragment.
        // Keep LAN addresses, enrollment paths and approval capabilities off the shared page.
        let root = if let Some(receiver) = &opts.receiver_url {
            let until = time::OffsetDateTime::now_utc().unix_timestamp()
                + i64::try_from(
                    self.expires
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .saturating_add(1),
                )?;
            Some(format!(
                "{receiver}#GA1R.{until}.{}.{}",
                site.fingerprint,
                base64url_encode(&self.der)
            ))
        } else {
            root
        };
        let client = self.client.as_ref().map(|ch| ch.url(server)).transpose()?;
        if let Some(data) = root
            .as_deref()
            .filter(|s| s.starts_with("GA1") || opts.receiver_url.is_some())
        {
            self.screenshot
                .set(page::screenshot(data)?.into())
                .map_err(|_| "QR already generated")?;
        }
        let page = page::viewer(
            root.as_deref(),
            client.as_deref(),
            &site.fingerprint,
            opts.ttl,
            opts.print_url,
        )?;
        self.viewer
            .set(page.into())
            .map_err(|_| "display already initialized")?;
        println!("Root SHA-256  {}", site.fingerprint);
        println!("Open locally  {}", self.view.url(server)?);
        if self.enrollment.is_some() {
            println!("Approve on this PC  {}approval", self.view.url(server)?);
        }
        println!("Expires in {} seconds. Ctrl+C stops sharing.", opts.ttl);
        std::io::stdout().flush()?;
        Ok(())
    }

    async fn wait(&self) -> Result<()> {
        let mut check = tokio::time::interval(Duration::from_secs(1));
        let stop = tokio::signal::ctrl_c();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                result=&mut stop=>{result?;break;},
                ()=tokio::time::sleep_until(self.expires.into())=>break,
                ()=self.done.notified()=>{
                    if self.registration_failed.get().is_some(){
                        return Err("could not register device. Check the site and start a new QR session".into());
                    }
                    println!("Device registered. If the download was interrupted, use a new QR with --replace and approve again.");
                    if self.enrollment.as_ref().is_some_and(Enrollment::replaces) { super::registry::activation(&self.dir); }
                    break;
                },
                _=check.tick()=>if !self.active(){break;},
            }
        }
        Ok(())
    }

    fn root_file(&self, file: &str) -> Response<GateBody> {
        match file {
            "" => {
                let mut response = html(page::root().into());
                if let Ok(policy) = HeaderValue::from_str(&format!(
                    "{}; frame-ancestors 'none'",
                    page::policy(false)
                )) {
                    response
                        .headers_mut()
                        .insert("content-security-policy", policy);
                }
                response
            }
            "install.cer" => {
                let mut response =
                    download("application/x-x509-ca-cert", "root.cer", self.der.clone());
                response.headers_mut().insert(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("inline; filename=\"root.cer\""),
                );
                response
            }
            "root.cer" => download("application/x-x509-ca-cert", "root.cer", self.der.clone()),
            "root.crt" => download("application/x-x509-ca-cert", "root.crt", self.pem.clone()),
            "root.pem" => download("application/x-pem-file", "root.pem", self.pem.clone()),
            _ => error(StatusCode::NOT_FOUND),
        }
    }

    async fn respond(
        &self,
        conn: &ConnectionInfo,
        meta: &RequestMeta,
        req: &Request<()>,
        body: RequestBody,
    ) -> Response<GateBody> {
        let read = matches!(*req.method(), Method::GET | Method::HEAD);
        if Instant::now() >= self.expires {
            return error(StatusCode::GONE);
        }
        if !read && *req.method() != Method::POST {
            return error(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !read && !same_origin(conn, meta, req) {
            return error(StatusCode::FORBIDDEN);
        }
        if let Some(file) = self.view.file(conn, meta, req) {
            if read
                && file.is_empty()
                && let Some(page) = self.viewer.get()
            {
                return html(page.clone());
            }
            if read
                && file == "setup.png"
                && let Some(data) = self.screenshot.get()
            {
                return download("image/png", "setup.png", data.clone());
            }
            if read && file == "receiver.html" && self.offline {
                return download(
                    "text/html; charset=utf-8",
                    "receiver.html",
                    page::receiver().into(),
                );
            }
            if let Some(enrollment) = &self.enrollment {
                return enrollment.approval(file, read);
            }
        }
        if let Some(file) = self.root.as_ref().and_then(|c| c.file(conn, meta, req)) {
            if read {
                return self.root_file(file);
            }
            if self.on_device
                && let Some(enrollment) = &self.enrollment
            {
                if file == "request.csr" {
                    if req
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .is_none_or(|v| v != "application/pkcs10")
                    {
                        return error(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                    }
                    let Ok(Ok(bytes)) =
                        tokio::time::timeout(Duration::from_secs(5), body.collect_bytes()).await
                    else {
                        return error(StatusCode::BAD_REQUEST);
                    };
                    let Ok(csr) = DeviceRequest::verify(&bytes) else {
                        return error(StatusCode::BAD_REQUEST);
                    };
                    return enrollment.request("device.cer", Some(csr));
                }
                if let Some(ticket) = file.strip_suffix("/device.cer") {
                    return self.claim(enrollment, ticket, "device.cer").await;
                }
            }
            return error(StatusCode::NOT_FOUND);
        }
        let Some(file) = self.client.as_ref().and_then(|c| c.file(conn, meta, req)) else {
            return error(StatusCode::NOT_FOUND);
        };
        if read && file.is_empty() {
            return html(page::device().into());
        }
        let Some(enrollment) = &self.enrollment else {
            return error(StatusCode::NOT_FOUND);
        };
        let (ticket, name) = file
            .split_once('/')
            .map_or((None, file), |(t, n)| (Some(t), n));
        let filename = match name {
            "device.p12" => "device.p12",
            "device.pfx" => "device.pfx",
            _ => return error(StatusCode::NOT_FOUND),
        };
        if read {
            return error(StatusCode::METHOD_NOT_ALLOWED);
        }
        if let Some(ticket) = ticket {
            return self.claim(enrollment, ticket, filename).await;
        }
        enrollment.request(filename, None)
    }

    async fn claim(
        &self,
        enrollment: &Enrollment,
        ticket: &str,
        filename: &'static str,
    ) -> Response<GateBody> {
        let pending = match enrollment.claim(ticket, filename) {
            Ok(pending) => pending,
            Err(enroll::ClaimError::Waiting(code)) => {
                let mut response = html(page::waiting(&code).into());
                *response.status_mut() = StatusCode::TOO_EARLY;
                return response;
            }
            Err(enroll::ClaimError::Status(status)) => return error(status),
        };
        let dir = self.dir.clone();
        let generation = self.generation.clone();
        let expires = self.expires;
        let result = tokio::task::spawn_blocking(move || {
            pending
                .register(&dir, &generation, expires)
                .map_err(|e| e.to_string())
        })
        .await;
        let Ok(Ok(bytes)) = result else {
            let _ = self.registration_failed.set(());
            self.done.notify_one();
            return error(StatusCode::CONFLICT);
        };
        let done = self.done.clone();
        let mime = if filename == "device.cer" {
            "application/pkix-cert"
        } else {
            "application/x-pkcs12"
        };
        download(mime, filename, bytes).map(|body| body.with_observer(move |_| done.notify_one()))
    }
}

fn html(content: Bytes) -> Response<GateBody> {
    let mut response = Response::new(GateBody::full(content));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

fn download(mime: &'static str, filename: &str, bytes: Bytes) -> Response<GateBody> {
    let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
    else {
        return error(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = Response::new(GateBody::full(bytes));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    response
        .headers_mut()
        .insert(header::CONTENT_DISPOSITION, disposition);
    response
}

fn error(status: StatusCode) -> Response<GateBody> {
    let mut response = Response::new(GateBody::empty());
    *response.status_mut() = status;
    response
}

struct Delivery(Arc<Share>);
impl ProxyHandler for Delivery {
    type Ctx = ();
    fn new_ctx(&self) {}
    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut (),
        req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let mut response = self
                .0
                .respond(conn, meta, &Request::from_parts(parts, ()), body)
                .await;
            let headers = response.headers_mut();
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            headers.insert("referrer-policy", HeaderValue::from_static("same-origin"));
            headers.insert(
                "x-content-type-options",
                HeaderValue::from_static("nosniff"),
            );
            headers.insert(
                "x-robots-tag",
                HeaderValue::from_static("noindex, nofollow"),
            );
            headers.insert(
                "cross-origin-resource-policy",
                HeaderValue::from_static("same-origin"),
            );
            headers.entry("content-security-policy").or_insert(HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"));
            response
        })
    }
}

// Interface indices are local to each machine. Never include a zone in a SAN or QR.
pub(super) fn scoped(addr: SocketAddr, scope: Option<u32>) -> Option<SocketAddr> {
    let Some(index) = scope else {
        return Some(addr);
    };
    match addr {
        SocketAddr::V6(mut v6) if v6.ip().is_unicast_link_local() => {
            v6.set_scope_id(index);
            Some(SocketAddr::V6(v6))
        }
        _ => None,
    }
}

fn local_endpoint(
    opts: &Options,
    site: &Site,
) -> Result<(SocketAddr, gateaegis_tls::TlsPolicySpec)> {
    let cfg = Config::load_file(&opts.dir.join("gateaegis.toml"))?;
    let listener = cfg
        .listeners
        .iter()
        .find(|l| l.id == "site")
        .ok_or("missing site listener")?;
    let mut ip = opts.bind.unwrap_or(listener.bind.ip());
    if ip.is_unspecified() && opts.bind.is_none() {
        let mut choices = site
            .hosts
            .iter()
            .filter_map(|h| h.parse::<IpAddr>().ok())
            .filter(|ip| local(*ip) && !ip.is_loopback());
        if let (Some(addr), None) = (choices.next(), choices.next()) {
            ip = addr;
        }
    }
    if !local(ip) {
        return Err(
            "choose a specific private LAN address with --bind, or use loopback for this computer"
                .into(),
        );
    }
    let profile = listener
        .tls_profile
        .as_ref()
        .and_then(|name| cfg.tls_profiles.get(name))
        .ok_or("missing site TLS policy")?;
    let mut addr = if ip == listener.bind.ip() {
        listener.bind
    } else {
        SocketAddr::new(ip, 0)
    };
    addr.set_port(opts.tls_port);
    let bind =
        scoped(addr, opts.scope_id).ok_or("--scope-id requires an IPv6 link-local address")?;
    Ok((bind, profile.clone()))
}

fn client_host(site: &Site, bind: IpAddr, requested: Option<&str>) -> Result<String> {
    let name = if let Some(host) = requested {
        normalized_name(host)?
    } else if site.hosts.contains(&bind.to_string()) {
        bind.to_string()
    } else {
        site.hosts
            .iter()
            .find(|h| h.parse::<IpAddr>().is_err())
            .ok_or("the local address must be covered by the site certificate")?
            .clone()
    };
    if !site.hosts.contains(&name) || name.parse::<IpAddr>().is_ok_and(|ip| ip != bind) {
        return Err("use a site DNS name or the exact LAN address in its certificate".into());
    }
    Authority::validate_hosts(std::slice::from_ref(&name))?;
    Ok(host_header(&name))
}

fn listener(id: &str, bind: SocketAddr) -> ListenerConfig {
    ListenerConfig {
        id: id.into(),
        bind,
        ..ListenerConfig::default()
    }
}

async fn configure(opts: &Options, site: &Site) -> Result<(Config, Option<String>, bool)> {
    let mut cfg = Config::default();
    cfg.limits.max_connections = 32;
    cfg.limits.max_handshakes = 8;
    cfg.limits.h2_max_concurrent_streams = 8;
    cfg.limits.max_body_bytes = 4096;
    cfg.limits.header_read_timeout_ms = 5000;
    cfg.limits.idle_timeout_ms = 10000;
    cfg.server.graceful_shutdown_timeout_ms = 3000;
    cfg.listeners
        .push(listener(VIEW, SocketAddr::from(([127, 0, 0, 1], 0))));
    if opts.receiver_url.is_some() && opts.name.is_none() {
        return Ok((cfg, None, false));
    }
    let (bind, policy) = local_endpoint(opts, site)?;
    if bind.ip().is_loopback() {
        eprintln!("Loopback only. For another device use a private LAN IP with --bind.");
    }
    let endpoint = https::resolve(opts, site, bind.ip(), &policy).await?;
    let mut tls = listener(DEVICE, bind);
    tls.protocol = ListenerProtocol::Https;
    tls.tls_profile = Some("delivery".into());
    tls.strict_sni = super::bare(&endpoint.host).parse::<IpAddr>().is_err();
    cfg.tls_profiles.insert("delivery".into(), policy);
    cfg.certificates.push(CertificateConfig {
        id: "delivery".into(),
        server_names: vec![endpoint.host.clone()],
        source: endpoint.source,
    });
    cfg.listeners.push(tls);
    Ok((cfg, Some(endpoint.host), endpoint.external))
}

fn same_origin(conn: &ConnectionInfo, meta: &RequestMeta, req: &Request<()>) -> bool {
    let tls = conn.tls.is_some();
    let scheme = if tls { "https" } else { "http" };
    let port = conn.local_addr.port();
    let origin = if port == if tls { 443 } else { 80 } {
        format!("{scheme}://{}", meta.host)
    } else {
        format!("{scheme}://{}:{port}", meta.host)
    };
    req.headers()
        .get(header::ORIGIN)
        .map_or(tls, |v| v.as_bytes() == origin.as_bytes())
        && req
            .headers()
            .get("sec-fetch-site")
            .is_none_or(|v| v == "same-origin")
}

pub(super) async fn run(opts: Options, pass: super::Password) -> Result<()> {
    if !opts.print_url && !std::io::stdout().is_terminal() {
        return Err("use an interactive terminal or --print-url with private output".into());
    }
    let site = load_site(&opts.dir)?;
    let (cfg, host, external) = configure(&opts, &site).await?;
    cfg.validate()?;
    let enrollment = opts
        .name
        .as_deref()
        .map(|name| Enrollment::prepare(&opts, name, &pass))
        .transpose()?;
    drop(pass);
    let der = fs::read(opts.dir.join("root.cer"))?;
    if super::fingerprint(&der) != site.fingerprint {
        return Err("site root changed".into());
    }
    let share = Arc::new(Share {
        view: Channel::new(VIEW, "127.0.0.1".into())?,
        root: if opts.client_only || opts.receiver_url.is_some() {
            None
        } else {
            host.clone().map(|h| Channel::new(DEVICE, h)).transpose()?
        },
        client: if opts.name.is_some() && !opts.on_device {
            host.clone().map(|h| Channel::new(DEVICE, h)).transpose()?
        } else {
            None
        },
        viewer: OnceLock::new(),
        screenshot: OnceLock::new(),
        pem: Authority::trust_pem(&der).into(),
        der: der.into(),
        enrollment,
        external,
        offline: opts.receiver_url.is_none()
            && !external
            && !opts.on_device
            && !opts.https.https_only
            && !opts.client_only,
        on_device: opts.on_device,
        dir: opts.dir.clone(),
        generation: site.generation.clone(),
        expires: Instant::now() + Duration::from_secs(opts.ttl),
        done: Arc::default(),
        registration_failed: OnceLock::new(),
    });
    let server = ServerBuilder::new(cfg)
        .with_handler(Delivery(share.clone()))
        .build()?
        .start()
        .await?;
    let result = async {
        if !external && let Some(host) = host {
            https::verify_local(&server, &host, &share.der).await?;
        }
        share.display(&server, &opts, &site)?;
        share.wait().await
    }
    .await;
    server.shutdown_gracefully().await?;
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn both_link_local_families_are_eligible() {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let addr = SocketAddr::new(ip.into(), 443);
        assert!(
            matches!(super::scoped(addr, Some(5)), Some(SocketAddr::V6(a)) if a.scope_id() == 5 && *a.ip() == ip)
        );
        assert!(super::scoped(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443), Some(5)).is_none());
        assert!(super::local(Ipv4Addr::new(169, 254, 1, 1).into()));
        assert!(super::local(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into()
        ));
        assert!(!super::local(Ipv6Addr::UNSPECIFIED.into()));
        assert!(!super::local(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()
        ));
    }
}
