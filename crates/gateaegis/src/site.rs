//! Local, operator-only site provisioning.

use clap::{Args, Subcommand};
use gateaegis_core::{
    acme::{
        atomic_write_file, cert_pem_needs_renewal,
        local::{Authority, Purpose},
    },
    config::{CertificateSource, Config, RouteAction},
};
mod export;
mod inspect_api;
mod keys;
use keys::{Password, ServerIssuer, authority, delegate, initialize};
mod qr;
mod receive;
mod registry;
use registry::{Device, DevicePassword, Registry, edit_device};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Args)]
pub struct Command {
    /// Read the CA passphrase from a private file. Otherwise prompt when needed.
    #[arg(long, global = true)]
    ca_password_file: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
pub enum Action {
    /// Display short-lived QR codes for a public CA and optionally a new device identity.
    Qr(Box<qr::Options>),
    /// Verify a trusted setup QR over HTTPS and optionally enroll a local key.
    Receive(receive::Options),
    /// Write a reusable QR receiver. Serve it over trusted HTTPS with 'qr --receiver-url' or open offline.
    Receiver {
        #[arg(long)]
        out: PathBuf,
    },
    /// Encrypt legacy CA keys in place, keeping existing trust and registrations.
    Protect {
        #[arg(long)]
        dir: PathBuf,
        /// Shared legacy signing CA, if used.
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Serve a site, renew its certificate and apply device revocations automatically.
    Serve {
        #[arg(long)]
        dir: PathBuf,
        /// Shared root path for legacy sites. New sites renew from their intermediate.
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Stop a managed site and archive its config without deleting data.
    Retire {
        #[arg(long)]
        dir: PathBuf,
        /// Match the active owner and generation from 'site status'.
        #[arg(long)]
        owner: String,
        #[arg(long)]
        generation: String,
    },
    /// Initialize an optional shared server CA in a new private directory.
    Init {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Create an independent site. Choose --upstream, --root, or both for SPA + /api/.
    Create(Create),
    /// Write an offline setup form. Use the downloaded JSON file with 'site import'.
    Wizard {
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a site from a reviewed setup form in JSON format.
    Import {
        #[arg(long)]
        input: PathBuf,
        /// Private offline root password file, never stored in the setup JSON.
        #[arg(long)]
        root_password_file: Option<PathBuf>,
    },
    /// Compare local `OpenAPI` operations with route and method access policies.
    #[command(long_about = inspect_api::DESCRIPTION)]
    InspectApi(inspect_api::Options),
    /// Re-certify the existing online issuer keys using their original offline roots.
    RenewIssuer {
        #[arg(long)]
        dir: PathBuf,
        /// Reconnected offline directory. Defaults to SITE.offline.
        #[arg(long)]
        offline_dir: Option<PathBuf>,
        /// Shared server root created by 'site init', if used.
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long)]
        root_password_file: Option<PathBuf>,
    },
    /// Replace a site's TLS key and 90-day certificate. Reload or restart to activate.
    Renew {
        #[arg(long)]
        dir: PathBuf,
        /// Shared root path for legacy sites. New sites renew from their intermediate.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Skip if more than 30 days remain.
        #[arg(long)]
        if_due: bool,
    },
    /// Issue a password-protected PKCS#12 identity for one device.
    Client {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        out: PathBuf,
        /// Revoke the current serial and issue a new identity under the same name.
        #[arg(long)]
        replace: bool,
        /// Read a password from a private file instead of prompting without echo.
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Revoke an issued identity. Reload with ticket rotation or restart immediately.
    Revoke {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Show the root fingerprint, renewal status and device registrations.
    Status {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Manage separate customer sites from an OS-protected local store.
    #[command(long_about = tenant::HELP)]
    Tenant(tenant::Command),
}

#[derive(Debug, Args, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    /// New private directory, outside every served document root.
    #[arg(long)]
    dir: PathBuf,
    /// Optional shared site CA from 'site init'. Defaults to a new per-site CA.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// New directory for encrypted root keys. Defaults to a sibling ending in .offline.
    #[arg(long)]
    offline_dir: Option<PathBuf>,
    /// Separate offline root passphrase. Defaults to the CA passphrase.
    #[arg(long)]
    #[serde(skip)]
    root_password_file: Option<PathBuf>,
    /// Listener address, e.g. 192.168.1.10:8443.
    #[arg(long)]
    bind: SocketAddr,
    /// One or more DNS names and/or IPs. Repeat or comma-separate. Defaults to bind IP.
    #[arg(long, value_delimiter = ',')]
    #[serde(default)]
    host: Vec<String>,
    /// HTTP origin socket address. With --root, proxies only /api/.
    #[arg(long)]
    upstream: Option<SocketAddr>,
    /// Static document root, SPA assets or local PHP document root.
    #[arg(long)]
    root: Option<PathBuf>,
    /// PHP-FPM socket address for --root.
    #[arg(long)]
    php: Option<SocketAddr>,
    /// Require a valid device certificate for all requests.
    #[arg(long)]
    #[serde(default)]
    mtls: bool,
    /// Administrative owner label for this site.
    #[arg(long, default_value = "local")]
    #[serde(default = "local_owner")]
    owner: String,
    /// Optional authenticated loopback admin port, for explicit reloads.
    #[arg(long)]
    admin_port: Option<u16>,
}

fn local_owner() -> String {
    "local".to_owned()
}

#[derive(Serialize, Deserialize)]
struct Site {
    owner: String,
    generation: String,
    fingerprint: String,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_issuer: Option<String>,
    mtls: bool,
    hosts: Vec<String>,
}

struct NewDir(PathBuf);

impl Drop for NewDir {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

impl NewDir {
    fn commit(mut self) {
        self.0.clear();
    }
}

fn new_dir(path: &Path) -> Result<NewDir> {
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder
        .create(path)
        .map_err(|e| format!("creating new directory {}: {e}", path.display()))?;
    let guard = NewDir(path.to_owned());
    write_new(&path.join(".gitignore"), b"*\n")?;
    Ok(guard)
}

fn private_dir(path: &Path) -> Result<()> {
    new_dir(path)?.commit();
    Ok(())
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("creating new file {}: {e}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn fingerprint(cert: &[u8]) -> String {
    hex::encode_upper(Sha256::digest(cert))
}

fn bare(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_owned()
}

fn normalized_name(host: &str) -> Result<String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(ip.to_string())
    } else {
        Ok(bare(&gateaegis_tls::validate_server_name(host)?))
    }
}

fn normalize(hosts: &[String], bind: SocketAddr) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for host in hosts {
        let name = normalized_name(host)?;
        if !result.contains(&name) {
            result.push(name);
        }
    }
    if result.is_empty() {
        result.push(bind.ip().to_string());
    }
    let ips: Vec<_> = result
        .iter()
        .filter_map(|h| h.parse::<IpAddr>().ok())
        .collect();
    if !bind.ip().is_unspecified()
        && !ips.is_empty()
        && (!ips.contains(&bind.ip())
            || ips.iter().any(|ip| {
                (*ip != bind.ip() && ip.is_ipv4() == bind.is_ipv4())
                    || (bind.ip().is_loopback() && !ip.is_loopback())
            }))
    {
        return Err("a --host IP conflicts with --bind. Bind to the intended LAN IP or explicitly choose a wildcard listener for multiple addresses".into());
    }
    if bind.ip().is_loopback() && result.iter().any(|h| h.parse::<IpAddr>().is_err()) {
        eprintln!(
            "Loopback --bind only accepts connections from this computer. Use a LAN IP to reach it from another device."
        );
    }
    Ok(result)
}

fn host_header(name: &str) -> String {
    if name.contains(':') {
        format!("[{name}]")
    } else {
        name.to_owned()
    }
}

fn allowed(addr: SocketAddr) -> String {
    format!("{}/{}", addr.ip(), if addr.is_ipv4() { 32 } else { 128 })
}

fn configuration(opts: &Create, dir: &Path, names: &[String]) -> Result<String> {
    let hosts: Vec<_> = names.iter().map(|n| host_header(n)).collect();
    let pem = dir.join("server.pem");
    let mut listener = json!({
        "id":"site", "bind":opts.bind, "protocol":"https", "tls_profile":"local",
        "certificates":["site"], "strict_sni": !names.iter().any(|h| h.parse::<IpAddr>().is_ok())
    });
    if opts.mtls {
        listener["client_auth_trust_bundle"] = json!(dir.join("devices.pem"));
        listener["client_auth_crl_files"] = json!([dir.join("devices.crl")]);
    }
    let mut cfg = json!({
        "tls_profiles":{"local":{"policy":"compatible","min_version":"1.3"}},
        "listeners":[listener],
        "certificates":[{"id":"site","server_names":hosts,
            "source":{"type":"files","certificate":pem,"private_key":pem}}]
    });
    if let Some(port) = opts.admin_port {
        if port == 0 {
            return Err("choose a nonzero admin port".into());
        }
        cfg["admin"] = json!({"type":"loopback_token","bind":format!("127.0.0.1:{port}"),"token_file":dir.join("admin.token")});
    }
    if let Some(addr) = opts.upstream {
        cfg["upstreams"] = json!([{"id":"app","scheme":"http","endpoints":[{"addr":addr}],
            "allowed_cidrs":[allowed(addr)]}]);
    }
    if let Some(addr) = opts.php {
        cfg["fastcgi_upstreams"] = json!([{"id":"php","endpoint":format!("tcp:{addr}"),
            "allowed_cidrs":[allowed(addr)]}]);
    }
    let mut routes = Vec::new();
    for (i, host) in hosts.iter().enumerate() {
        if opts.upstream.is_some() {
            routes.push(
                json!({"id":format!("app_{i}"),"listener":"site","host":host,
                "path_prefix":if opts.root.is_some(){"/api/"}else{"/"},
                "action":{"type":"proxy","upstream":"app"}}),
            );
        }
        if let Some(root) = &opts.root {
            let mut route = json!({"id":format!("web_{i}"),"listener":"site","host":host,
                "path_prefix":"/","action":{"type":"static_files","root":root}});
            if opts.php.is_some() {
                route["action"] = json!({"type":"fast_cgi","upstream":"php","root":root,
                    "index":"index.php","verify_local_root":true});
            } else if opts.upstream.is_some() {
                route["try_files"] = json!(["$uri", "/index.html"]);
            }
            routes.push(route);
        }
    }
    // An IP listener must accept clients without SNI. Never send an unknown authority to the app.
    routes.push(
        json!({"id":"unknown_host","listener":"site","host":"*","path_prefix":"/",
        "action":{"type":"fixed_response","status":421,"body":"Misdirected Request"}}),
    );
    cfg["routes"] = Value::Array(routes);
    let text = toml::to_string_pretty(&cfg)?;
    Config::from_toml_str(&text)?;
    Ok(text)
}

fn site_directories(opts: &mut Create) -> Result<(PathBuf, PathBuf)> {
    let requested = std::path::absolute(&opts.dir)?;
    let parent = requested
        .parent()
        .ok_or("missing parent directory")?
        .canonicalize()?;
    let dir = parent.join(requested.file_name().ok_or("missing directory name")?);
    let offline = if let Some(folder) = &opts.offline_dir {
        let folder = std::path::absolute(folder)?;
        folder
            .parent()
            .ok_or("missing offline parent")?
            .canonicalize()?
            .join(folder.file_name().ok_or("missing offline directory name")?)
    } else {
        let mut file = dir.as_os_str().to_owned();
        file.push(".offline");
        PathBuf::from(file)
    };
    let needs_offline = opts.ca.is_none() || opts.mtls;
    if needs_offline && (offline == dir || offline.try_exists()?) {
        return Err("choose a new, separate --offline-dir for the root keys".into());
    }
    if let Some(root) = &opts.root {
        let root = root.canonicalize()?;
        if !root.is_dir()
            || dir.starts_with(&root)
            || (needs_offline && offline.starts_with(&root))
            || opts
                .ca
                .as_ref()
                .map(|p| p.canonicalize())
                .transpose()?
                .is_some_and(|p| p.starts_with(&root))
        {
            return Err("keep the site and CA outside the served directory".into());
        }
        opts.root = Some(root);
    }
    Ok((dir, offline))
}

fn create(opts: Create, pass: &Password) -> Result<()> {
    if opts.owner.is_empty() || opts.owner.len() > 64 || opts.owner.chars().any(char::is_control) {
        return Err("invalid owner".into());
    }
    if (opts.root.is_none() && opts.upstream.is_none())
        || (opts.php.is_some() && (opts.root.is_none() || opts.upstream.is_some()))
    {
        return Err("use --upstream, --root, --root with --php, or --root with --upstream".into());
    }
    if opts.dir.try_exists()? {
        return Err("choose a new site directory".into());
    }
    let names = normalize(&opts.host, opts.bind)?;
    let (site, dir, offline) = provision(opts, pass, names)?;
    if let Some(offline) = offline {
        println!(
            "Move encrypted root directory {} to offline storage. Keep the CA passphrase separately.",
            offline.display()
        );
    }
    println!(
        "Ready: {}\nPublic root: {}\nSHA-256: {}",
        dir.join("gateaegis.toml").display(),
        dir.join("root.cer").display(),
        site.fingerprint
    );
    Ok(())
}

fn provision(
    mut opts: Create,
    pass: &Password,
    names: Vec<String>,
) -> Result<(Site, PathBuf, Option<PathBuf>)> {
    Authority::validate_hosts(&names)?;
    let (dir, offline) = site_directories(&mut opts)?;
    let needs_offline = opts.ca.is_none() || opts.mtls;
    let text = configuration(&opts, &dir, &names)?;
    let separate = opts
        .root_password_file
        .map(|path| Password::new(Some(path)));
    let offline_pass = separate.as_ref().unwrap_or(pass);
    if separate.is_some() {
        pass.confirm_new()?;
    }
    let existing = if let Some(ca) = &opts.ca {
        let pair = authority(ca, Purpose::Server, offline_pass)?;
        if !pair.0.can_delegate() {
            return Err("this CA does not permit intermediates. Create a new root with 'site init' for new sites".into());
        }
        Some(pair)
    } else {
        offline_pass.confirm_new()?;
        None
    };
    let new_offline = needs_offline.then(|| new_dir(&offline)).transpose()?;
    let (root, cert) = if let Some(pair) = existing {
        pair
    } else {
        initialize(&offline.join("sites"), Purpose::Server, offline_pass)?
    };
    let new_site = new_dir(&dir)?;
    let (signer, issuer) = delegate(&dir.join("ca"), Purpose::Server, root, pass)?;
    let leaf = signer.server(&names)?;
    write_new(
        &dir.join("server.pem"),
        leaf.chain(Some(&issuer)).as_bytes(),
    )?;
    write_new(&dir.join("root.cer"), &cert)?;
    if opts.mtls {
        let devices = dir.join("devices");
        let (root, _) = initialize(&offline.join("devices"), Purpose::Device, offline_pass)?;
        let (signer, cert) = delegate(&devices, Purpose::Device, root, pass)?;
        write_new(
            &dir.join("devices.pem"),
            Authority::trust_pem(&cert).as_bytes(),
        )?;
        write_new(
            &dir.join("devices.crl"),
            signer.revocations(&[])?.as_bytes(),
        )?;
        write_new(&devices.join("registry.json"), b"{}")?;
    }
    let site = Site {
        issuer: Some(fingerprint(&issuer)),
        next_issuer: None,
        owner: opts.owner,
        generation: fingerprint(&leaf.certificate)[..16].to_owned(),
        fingerprint: fingerprint(&cert),
        mtls: opts.mtls,
        hosts: names,
    };
    write_new(&dir.join("site.json"), &serde_json::to_vec(&site)?)?;
    Config::from_toml_str(&text)?.preflight_check()?;
    let path = dir.join("gateaegis.toml");
    write_new(&path, text.as_bytes())?;
    new_site.commit();
    if let Some(created) = new_offline {
        created.commit();
    }
    Ok((site, dir, needs_offline.then_some(offline)))
}

fn renew(dir: &Path, issuer: &ServerIssuer, if_due: bool) -> Result<()> {
    let _lock = registry::exclusive(&dir.join("renew.lock"))?;
    renew_locked(dir, issuer, if_due)
}

fn same_pem_path(path: &Path, expected: &Path) -> Result<bool> {
    if path.try_exists()? {
        return Ok(path.canonicalize()? == expected.canonicalize()?);
    }
    let path = std::path::absolute(path)?;
    Ok(path.file_name() == expected.file_name()
        && path
            .parent()
            .ok_or("missing certificate directory")?
            .canonicalize()?
            == expected.parent().ok_or("missing site")?)
}

fn renew_locked(dir: &Path, issuer: &ServerIssuer, if_due: bool) -> Result<()> {
    let site = load_site(dir)?;
    issuer.check_pin(&site)?;
    let cfg = Config::load_file(&dir.join("gateaegis.toml"))?;
    let entry = cfg
        .certificates
        .iter()
        .find(|c| c.id == "site")
        .ok_or("missing site certificate")?;
    let pem = dir.join("server.pem");
    if !matches!(&entry.source, CertificateSource::Files {certificate, private_key,..}
        if same_pem_path(certificate, &pem)? && same_pem_path(private_key, &pem)?)
    {
        return Err("site certificate paths changed".into());
    }
    warn_short(issuer.expires(), 90);
    if if_due && pem.try_exists()? {
        let previous = Zeroizing::new(fs::read(&pem)?);
        if valid_until(&previous).is_ok_and(|expiry| {
            expiry >= issuer.expires().unix_timestamp() || !cert_pem_needs_renewal(&previous, 30)
        }) {
            return Ok(());
        }
    }
    let names: Vec<_> = entry.server_names.iter().map(|n| bare(n)).collect();
    if names != site.hosts {
        return Err("host assignment changed; create a fresh site generation".into());
    }
    atomic_write_file(&pem, issuer.issue(&names)?.as_bytes(), true)?;
    println!("Renewed server certificate.");
    Ok(())
}

fn warn_short(expiry: OffsetDateTime, days: i64) {
    if expiry < OffsetDateTime::now_utc() + time::Duration::days(days) {
        eprintln!(
            "Certificate lifetime limited by the signing CA (expires {expiry}). For delegated sites use 'site renew-issuer' with the offline roots."
        );
    }
}

fn load_site(dir: &Path) -> Result<Site> {
    if dir.join("retired.toml").try_exists()? {
        return Err("site is retired".into());
    }
    read_site(dir)
}

fn read_site(dir: &Path) -> Result<Site> {
    let site: Site = serde_json::from_slice(&fs::read(dir.join("site.json"))?)?;
    if site.fingerprint != fingerprint(&fs::read(dir.join("root.cer"))?) {
        return Err("unexpected site root".into());
    }
    Ok(site)
}

fn archive_site(dir: &Path, owner: &str, generation: &str) -> Result<()> {
    let site = load_site(dir)?;
    if site.owner != owner || site.generation != generation {
        return Err("owner or generation does not match".into());
    }
    fs::rename(dir.join("gateaegis.toml"), dir.join("retired.toml"))?;
    Ok(())
}

fn export_password(password_file: Option<&Path>) -> Result<Zeroizing<String>> {
    let pass = Zeroizing::new(if let Some(file) = password_file {
        fs::read_to_string(file)?
    } else {
        rpassword::prompt_password("New PKCS#12 password (12+ printable ASCII characters): ")?
    });
    let password = pass.trim_end_matches(['\r', '\n']);
    if !(12..=128).contains(&password.len()) || !password.bytes().all(|c| c.is_ascii_graphic()) {
        return Err("use 12..128 printable ASCII characters without spaces".into());
    }
    if password_file.is_none()
        && *Zeroizing::new(rpassword::prompt_password("Confirm PKCS#12 password: ")?) != password
    {
        return Err("PKCS#12 passwords differ".into());
    }
    Ok(Zeroizing::new(password.to_owned()))
}

fn p12(
    signer: &Authority,
    name: &str,
    password_file: Option<&Path>,
    pass: &Password,
) -> Result<(Vec<u8>, Device)> {
    let password = export_password(password_file)?;
    p12_with_password(signer, name, &password, pass)
}

fn p12_with_password(
    signer: &Authority,
    name: &str,
    password: &str,
    pass: &Password,
) -> Result<(Vec<u8>, Device)> {
    if pass.matches(password) {
        return Err("use a different password for the device and the CA".into());
    }
    let leaf = signer.device(name)?;
    let data = export::pkcs12(&leaf, password)?;
    Ok((data, Device::new(leaf.serial)))
}

fn device_authority(dir: &Path, pass: &Password) -> Result<Authority> {
    let (signer, cert) = authority(&dir.join("devices"), Purpose::Device, pass)?;
    if fs::read_to_string(dir.join("devices.pem"))? != Authority::trust_pem(&cert) {
        return Err("unexpected device CA".into());
    }
    warn_short(signer.expires(), 365);
    Ok(signer)
}

fn outside_public(cfg: &Config, folder: &Path) -> Result<()> {
    for route in &cfg.routes {
        if let RouteAction::StaticFiles { root, .. } | RouteAction::FastCgi { root, .. } =
            &route.action
            && folder.starts_with(root.canonicalize()?)
        {
            return Err("keep keys and device exports outside the document root".into());
        }
    }
    Ok(())
}

mod managed;
mod tenant;
use managed::{serve, valid_until};

fn status(dir: &Path) -> Result<()> {
    let site = load_site(dir)?;
    println!(
        "{} / {}\nRoot SHA-256: {}\nRenewal due: {}",
        site.owner,
        site.generation,
        site.fingerprint,
        cert_pem_needs_renewal(&Zeroizing::new(fs::read(dir.join("server.pem"))?), 30)
    );
    for kind in ["ca", "devices"] {
        let path = dir.join(kind).join("issuer.cer");
        if path.try_exists()? {
            let cert = fs::read(path)?;
            let (_, x509) =
                x509_parser::parse_x509_certificate(&cert).map_err(|_| "invalid issuer")?;
            let expiry =
                OffsetDateTime::from_unix_timestamp(x509.validity().not_after.timestamp())?;
            println!("{kind} issuer expires: {expiry}");
            warn_short(expiry, if kind == "ca" { 90 } else { 365 });
        }
    }
    if site.mtls {
        if dir.join("devices/registry.pending").try_exists()? {
            eprintln!(
                "A device update is pending. Run site serve or retry the device operation to finish it."
            );
        }
        for (name, d) in Registry::snapshot(dir)? {
            println!(
                "{name} {}",
                if d.revoked.is_some() {
                    "revoked"
                } else {
                    "issued"
                }
            );
        }
    }
    Ok(())
}

pub async fn run(
    Command {
        action,
        ca_password_file,
    }: Command,
) -> Result<()> {
    let pass = Password::new(ca_password_file);
    match action {
        Action::Receiver { out } => write_new(&out, qr::receiver().as_bytes()),
        Action::Receive(opts) => receive::run(opts).await,
        Action::Qr(opts) => qr::run(*opts, pass).await,
        Action::Protect { dir, ca } => keys::protect(&dir, ca.as_deref(), &pass),
        Action::Serve { dir, ca } => {
            let dir = dir.canonicalize()?;
            tenant::require_standalone(&dir)?;
            serve(&dir, ca.as_deref(), &pass).await
        }
        Action::Retire {
            dir,
            owner,
            generation,
        } => {
            tenant::require_standalone(&dir)?;
            archive_site(&dir, &owner, &generation)?;
            println!(
                "Site retired. Wait for the managed process to exit before reassigning the host."
            );
            Ok(())
        }
        Action::Init { dir } => {
            pass.confirm_new()?;
            initialize(&dir, Purpose::Server, &pass)?;
            println!(
                "Public root: {}\nSHA-256: {}",
                dir.join("root.cer").display(),
                fingerprint(&fs::read(dir.join("root.cer"))?)
            );
            Ok(())
        }
        Action::Create(opts) => create(opts, &pass),
        Action::Wizard { out } => write_new(&out, include_bytes!("site.html")),
        Action::Import {
            input,
            root_password_file,
        } => {
            let mut opts: Create = serde_json::from_slice(&fs::read(input)?)?;
            opts.root_password_file = root_password_file;
            create(opts, &pass)
        }
        Action::InspectApi(opts) => inspect_api::run(&opts),
        Action::RenewIssuer {
            dir,
            offline_dir,
            ca,
            root_password_file,
        } => keys::renew_issuers(
            &dir.canonicalize()?,
            offline_dir,
            ca.as_deref(),
            root_password_file,
            &pass,
        ),
        Action::Renew { dir, ca, if_due } => renew(
            &dir.canonicalize()?,
            &ServerIssuer::load(&dir, ca.as_deref(), &pass)?,
            if_due,
        ),
        Action::Client {
            dir,
            name,
            out,
            replace,
            password_file,
        } => edit_device(
            &dir,
            &pass,
            name,
            Some((
                &out,
                DevicePassword::FileOrPrompt(password_file.as_deref()),
                replace,
            )),
        ),
        Action::Revoke { dir, name } => edit_device(&dir, &pass, name, None),
        Action::Status { dir } => status(&dir),
        Action::Tenant(command) => Box::pin(tenant::run(command, &pass)).await,
    }
}
