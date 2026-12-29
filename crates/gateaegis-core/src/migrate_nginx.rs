//! `gateaegis migrate nginx` — 100% Pure-Rust `nginx.conf` tokenizer, AST parser, declarative
//! `gateaegis.toml` converter, and fail-loud migration diagnostics.
//!
//! # Guarantees
//! - Never silently drops unsupported Nginx directives (such as `lua_*`, `js_*`, `if`, `rewrite`,
//!   `try_files`, `include`, or complex regex locations): every unhandled directive produces a
//!   line-numbered [`MigrationDiagnostic`] explaining the exact remediation step.
//! - Rejects legacy insecure `ssl_protocols` (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`) without
//!   enabling them, and annotates `TLSv1.2` opt-in with migration guidance.
//! - Detects `proxy_pass` trailing-slash URI replacement semantics and emits explicit `strip_prefix`
//!   rules + verification notes.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use gateaegis_platform::SocketOptionsConfig;
use gateaegis_tls::{MinTlsVersion, TlsPolicySpec, TlsProfileKind};
use serde::Serialize;

use crate::Error;
use crate::access_log::{AccessLogConfig, AccessLogFormat, AccessLogSink};
use crate::acl::{
    AccessAction, AddHeaderConfig, ConnLimitConfig, CookieFlagRule, ErrorPageTarget, ExpiresConfig,
    IpAccessRule, RewriteFlag, RewritePrefixRule, RewriteRuleConfig, compile_bounded_regex,
};
use crate::auth::AuthBasicConfig;
use crate::cache::RouteCacheRules;
use crate::compression::{SubFilterConfig, SubFilterRule};
use crate::config::{
    CacheConfig, CertificateConfig, CertificateSource, Config, FastCgiUpstreamConfig,
    ListenerConfig, ListenerProtocol, RouteAction, RouteConfig, ServerConfigSection,
    UpstreamConfig, UpstreamEndpointConfig,
};
use crate::fastcgi::FastCgiEndpoint;
use crate::gateway::{MemcachedUpstreamConfig, ScgiUpstreamConfig, UwsgiUpstreamConfig};
use crate::lb::{ConsistentHashKey, LbPolicyKind};
use crate::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use crate::proxy_protocol::ProxyProtocolVersion;
use crate::rate_limit::{RateLimitConfig, RateLimitKey};
use crate::ssrf::is_globally_routable_ip;
use crate::static_files::AutoIndexFormat;
use crate::stream::{StreamListenerConfig, StreamProtocol, StreamUpstreamConfig};
use crate::traffic::{
    GeoConfig, GeoEntry, MapConfig, MapEntry, MirrorConfig, SplitClientBucket, SplitClientsConfig,
    ValidReferersConfig,
};

mod security_coverage;
pub use security_coverage::SourceSecurityUnknown;

/// Severity of an Nginx migration diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationSeverity {
    /// Informational migration note (e.g. automatic improvement applied).
    Info,
    /// Non-blocking warning requiring operator review.
    Warning,
    /// Unsupported Nginx feature requiring manual follow-up in `gateaegis.toml` or Rust `ProxyHandler`.
    ManualActionRequired,
}

/// Line-numbered diagnostic emitted during `nginx.conf` -> `gateaegis.toml` migration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MigrationDiagnostic {
    /// 1-based line number in the source `nginx.conf`.
    pub line: usize,
    /// Severity level.
    pub severity: MigrationSeverity,
    /// Nginx directive name associated with this diagnostic.
    pub directive: String,
    /// Human-readable explanation and remediation guidance.
    pub message: String,
}

/// Output produced by [`migrate_nginx_conf`].
#[derive(Clone, Debug)]
pub struct NginxMigrationReport {
    /// Generated strongly-typed GateAegis [`Config`].
    pub config: Config,
    /// Pretty-printed `gateaegis.toml` document.
    pub toml: String,
    /// All line-numbered informational notes, warnings, and manual-action diagnostics.
    pub diagnostics: Vec<MigrationDiagnostic>,
}

impl NginxMigrationReport {
    /// Returns `true` if any diagnostic requires manual follow-up.
    pub fn has_manual_actions(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == MigrationSeverity::ManualActionRequired)
    }

    /// Returns `true` if any diagnostic is a warning or requires manual follow-up.
    pub fn has_warnings(&self) -> bool {
        self.diagnostics.iter().any(|d| {
            matches!(
                d.severity,
                MigrationSeverity::Warning | MigrationSeverity::ManualActionRequired
            )
        })
    }
}

/// Parses an `nginx.conf` source document and converts it into a validated [`Config`] + TOML
/// output + complete line-numbered [`MigrationDiagnostic`] report.
pub fn migrate_nginx_conf(src: &str) -> Result<NginxMigrationReport, Error> {
    convert_statements(parse_nginx(src)?)
}

/// Convert nginx configuration and identify source semantics requiring independent review.
/// These coverage notices do not change the converter's `--strict` diagnostic categories.
///
/// # Errors
///
/// Returns an error if the source cannot be parsed or the result cannot be serialized.
pub fn migrate_nginx_with_security_coverage(
    src: &str,
) -> Result<(NginxMigrationReport, Vec<SourceSecurityUnknown>), Error> {
    let statements = parse_nginx(src)?;
    let mut unknowns = Vec::new();
    security_coverage::collect(&statements, &mut unknowns);
    Ok((convert_statements(statements)?, unknowns))
}

fn parse_nginx(src: &str) -> Result<Vec<Statement>, Error> {
    NginxParser {
        tokens: tokenize_nginx(src)?.into_iter(),
    }
    .parse_block(0)
}

fn convert_statements(statements: Vec<Statement>) -> Result<NginxMigrationReport, Error> {
    let mut conv = NginxConverter::default();
    conv.convert_top_level(statements);
    let (config, diagnostics) = conv.finish();

    let toml_body = toml::to_string_pretty(&config)
        .map_err(|err| Error::ConfigParse(format!("serializing migrated gateaegis.toml: {err}")))?;
    let mut toml = String::from(
        "# Generated by `gateaegis migrate nginx` — review all migration diagnostics before production cutover.\n\n",
    );
    toml.push_str(&toml_body);

    Ok(NginxMigrationReport {
        config,
        toml,
        diagnostics,
    })
}

#[derive(Debug)]
enum TokenKind {
    Word(String),
    LBrace,
    RBrace,
    Semicolon,
}

#[derive(Debug)]
struct Token {
    kind: TokenKind,
    line: usize,
}

#[allow(clippy::too_many_lines)]
fn tokenize_nginx(src: &str) -> Result<Vec<Token>, Error> {
    let mut tokens = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    line,
                });
                i += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    line,
                });
                i += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    line,
                });
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                let start_line = line;
                i += 1;
                let mut raw_val: Vec<u8> = Vec::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if ch == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        let esc = bytes[i];
                        if esc == b'\n' {
                            line += 1;
                        }
                        raw_val.push(esc);
                        i += 1;
                        continue;
                    }
                    if ch == quote {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if ch == b'\n' {
                        line += 1;
                    }
                    raw_val.push(ch);
                    i += 1;
                }
                if !closed {
                    return Err(Error::ConfigParse(format!(
                        "unterminated string literal in nginx.conf at line {start_line}"
                    )));
                }
                let val = String::from_utf8(raw_val).map_err(|_| {
                    Error::ConfigParse(format!(
                        "invalid UTF-8 inside quoted string in nginx.conf at line {start_line}"
                    ))
                })?;
                tokens.push(Token {
                    kind: TokenKind::Word(val),
                    line: start_line,
                });
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'}' | b';' | b'#'
                    )
                {
                    i += 1;
                }
                let word = std::str::from_utf8(&bytes[start..i]).map_err(|_| {
                    Error::ConfigParse(format!("invalid UTF-8 in nginx.conf at line {line}"))
                })?;
                tokens.push(Token {
                    kind: TokenKind::Word(word.to_string()),
                    line,
                });
            }
        }
    }

    Ok(tokens)
}

#[derive(Debug)]
struct Statement {
    name: String,
    args: Vec<String>,
    block: Option<Vec<Statement>>,
    line: usize,
}

// Bound recursion during parsing and when dropping the statement tree.
const MAX_NGINX_BLOCK_DEPTH: usize = 128;

struct NginxParser {
    tokens: std::vec::IntoIter<Token>,
}

impl NginxParser {
    fn parse_block(&mut self, depth: usize) -> Result<Vec<Statement>, Error> {
        let mut stmts = Vec::new();
        while let Some(Token { kind, line }) = self.tokens.next() {
            let name = match kind {
                TokenKind::RBrace if depth != 0 => return Ok(stmts),
                TokenKind::RBrace => {
                    return Err(Error::ConfigParse(format!(
                        "unexpected '}}' at line {line}"
                    )));
                }
                TokenKind::Semicolon => continue,
                TokenKind::LBrace => {
                    return Err(Error::ConfigParse(format!(
                        "unexpected '{{' without directive at line {line}"
                    )));
                }
                TokenKind::Word(name) => name,
            };
            let mut args = Vec::new();
            let block = loop {
                match self.tokens.next().map(|token| token.kind) {
                    Some(TokenKind::Word(word)) => args.push(word),
                    Some(TokenKind::Semicolon) => break None,
                    Some(TokenKind::LBrace) => {
                        if depth >= MAX_NGINX_BLOCK_DEPTH {
                            return Err(Error::ConfigParse(format!(
                                "nginx block depth exceeds {MAX_NGINX_BLOCK_DEPTH} at line {line}"
                            )));
                        }
                        break Some(self.parse_block(depth + 1)?);
                    }
                    Some(TokenKind::RBrace) => {
                        return Err(Error::ConfigParse(format!(
                            "missing ';' before '}}' in directive '{name}' at line {line}"
                        )));
                    }
                    None => {
                        return Err(Error::ConfigParse(format!(
                            "unterminated directive '{name}' starting at line {line}"
                        )));
                    }
                }
            };
            stmts.push(Statement {
                name,
                args,
                block,
                line,
            });
        }
        if depth != 0 {
            return Err(Error::ConfigParse(
                "unexpected EOF while expecting '}' in nginx.conf".into(),
            ));
        }
        Ok(stmts)
    }
}

#[derive(Default)]
struct NginxConverter {
    listeners: Vec<ListenerConfig>,
    listener_by_addr_proto: HashMap<(SocketAddr, ListenerProtocol), usize>,
    tls_profiles: BTreeMap<String, TlsPolicySpec>,
    certificates: Vec<CertificateConfig>,
    upstreams: Vec<UpstreamConfig>,
    upstream_names: HashMap<String, usize>,
    fastcgi_upstreams: Vec<FastCgiUpstreamConfig>,
    fastcgi_by_endpoint: HashMap<String, String>,
    uwsgi_upstreams: Vec<UwsgiUpstreamConfig>,
    uwsgi_by_endpoint: HashMap<String, String>,
    scgi_upstreams: Vec<ScgiUpstreamConfig>,
    scgi_by_endpoint: HashMap<String, String>,
    memcached_upstreams: Vec<MemcachedUpstreamConfig>,
    memcached_by_endpoint: HashMap<String, String>,
    caches: BTreeMap<String, CacheConfig>,
    rate_limits: BTreeMap<String, RateLimitConfig>,
    conn_limits: BTreeMap<String, ConnLimitConfig>,
    conn_limit_zones: HashMap<String, RateLimitKey>,
    maps: BTreeMap<String, MapConfig>,
    geos: BTreeMap<String, GeoConfig>,
    split_clients: BTreeMap<String, SplitClientsConfig>,
    global_access_log: Option<AccessLogConfig>,
    routes: Vec<RouteConfig>,
    stream_upstreams: Vec<StreamUpstreamConfig>,
    stream_upstream_names: HashMap<String, usize>,
    stream_listeners: Vec<StreamListenerConfig>,
    stream_listener_counter: usize,
    diagnostics: Vec<MigrationDiagnostic>,
    inline_upstream_counter: usize,
    cert_counter: usize,
}

impl NginxConverter {
    fn diag(
        &mut self,
        line: usize,
        severity: MigrationSeverity,
        directive: &str,
        msg: impl Into<String>,
    ) {
        self.diagnostics.push(MigrationDiagnostic {
            line,
            severity,
            directive: directive.to_string(),
            message: msg.into(),
        });
    }

    fn diag_proxy_buffering(&mut self, stmt: &Statement) {
        let guidance = if stmt.name == "proxy_buffering" {
            concat!(
                "For SSE, return `Content-Type: text/event-stream` so GateAegis bypasses response ",
                "compression. Review response buffering and caching through every intermediary, and ",
                "check that events reach clients before EOF. Opt in explicitly with ",
                "`[server.inference.routes.<route-id>]` for inference admission and stream deadlines.",
            )
        } else {
            concat!(
                "For inference, opt in with `[server.inference.routes.<route-id>]` and set ",
                "`max_body_bytes` for bounded request buffering before model authorization and ",
                "upstream dispatch. Review the inherited request buffering policy on other routes.",
            )
        };
        self.diag(
            stmt.line,
            MigrationSeverity::ManualActionRequired,
            &stmt.name,
            format!("`{}` requires manual migration. {guidance}", stmt.name),
        );
    }

    fn convert_top_level(&mut self, stmts: Vec<Statement>) {
        // Also support standalone vhost files (e.g. `sites-enabled/*.conf`) containing top-level
        // `server` / `upstream` / `proxy_cache_path` / `limit_req_zone` directives directly.
        let mut standalone_http_stmts = Vec::new();
        for stmt in stmts {
            match stmt.name.as_str() {
                "http" => {
                    if let Some(block) = &stmt.block {
                        self.convert_http_block(block);
                    }
                }
                "stream" => {
                    if let Some(block) = &stmt.block {
                        self.convert_stream_block(block);
                    }
                }
                "server" | "upstream" | "proxy_cache_path" | "fastcgi_cache_path"
                | "uwsgi_cache_path" | "scgi_cache_path" | "limit_req_zone" | "limit_conn_zone"
                | "map" | "geo" | "split_clients" => {
                    standalone_http_stmts.push(stmt);
                }
                "events" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::Info,
                        "events",
                        "Tokio async runtime manages event loops automatically; verify [limits] in gateaegis.toml",
                    );
                }
                "worker_processes" | "pid" | "user" | "error_log" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::Info,
                        &stmt.name,
                        format!(
                            "top-level Nginx directive '{}' is managed by OS/systemd/CLI runtime flags in GateAegis",
                            stmt.name
                        ),
                    );
                }
                "include" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        "include",
                        format!(
                            "external `include {}` is not automatically expanded; migrate included files separately or inline them before running `gateaegis migrate nginx`",
                            stmt.args.join(" ")
                        ),
                    );
                }
                other => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        other,
                        format!(
                            "unsupported top-level Nginx directive '{other}' requires manual review"
                        ),
                    );
                }
            }
        }
        if !standalone_http_stmts.is_empty() {
            self.convert_http_block(&standalone_http_stmts);
        }
    }

    fn convert_http_block(&mut self, stmts: &[Statement]) {
        // Pass 1: upstreams, caches, rate-limit, conn-limit, and traffic tables (referenced by `server` blocks).
        for stmt in stmts {
            match stmt.name.as_str() {
                "upstream" => self.convert_upstream(stmt),
                "proxy_cache_path" | "fastcgi_cache_path" | "uwsgi_cache_path"
                | "scgi_cache_path" => self.convert_proxy_cache_path(stmt),
                "limit_req_zone" => self.convert_limit_req_zone(stmt),
                "limit_conn_zone" => self.convert_limit_conn_zone(stmt),
                "map" => self.convert_map_block(stmt),
                "geo" => self.convert_geo_block(stmt),
                "split_clients" => self.convert_split_clients_block(stmt),
                _ => {}
            }
        }
        // Pass 2: servers and remaining http-level directives.
        for stmt in stmts {
            match stmt.name.as_str() {
                "upstream" | "proxy_cache_path" | "fastcgi_cache_path" | "uwsgi_cache_path"
                | "scgi_cache_path" | "limit_req_zone" | "limit_conn_zone" | "map" | "geo"
                | "split_clients" => {}
                "server" => {
                    if let Some(block) = &stmt.block {
                        self.convert_server_block(block, stmt.line);
                    }
                }
                "access_log" => {
                    if let Some(cfg) = parse_nginx_access_log(&stmt.args) {
                        self.global_access_log = Some(cfg);
                    }
                }
                "sendfile" | "tcp_nopush" | "tcp_nodelay" | "server_tokens" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::Info,
                        &stmt.name,
                        format!(
                            "http-level '{}' is covered by GateAegis runtime defaults",
                            stmt.name
                        ),
                    );
                }
                "keepalive_timeout" | "types" | "default_type" | "log_format" | "gzip"
                | "gzip_types" | "gzip_comp_level" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        &stmt.name,
                        format!(
                            "http-level `{} {}` is not translated 1:1 and may have different semantics in GateAegis; configure equivalent [limits] / access_log / route compression settings explicitly",
                            stmt.name,
                            stmt.args.join(" ")
                        ),
                    );
                }
                "proxy_buffering" | "proxy_request_buffering" => self.diag_proxy_buffering(stmt),
                "include" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        "include",
                        format!(
                            "`include {}` is not expanded automatically; run migration on included vhost files as well",
                            stmt.args.join(" ")
                        ),
                    );
                }
                other => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        other,
                        format!(
                            "unsupported http-level directive '{other}' requires manual migration"
                        ),
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn convert_upstream(&mut self, stmt: &Statement) {
        let Some(name) = stmt.args.first().cloned() else {
            self.diag(
                stmt.line,
                MigrationSeverity::ManualActionRequired,
                "upstream",
                "upstream block missing name",
            );
            return;
        };
        let Some(block) = &stmt.block else {
            return;
        };

        let mut lb_policy = LbPolicyKind::WeightedRr;
        let mut consistent_hash_key = ConsistentHashKey::ClientIp;
        let mut endpoints = Vec::new();

        for sub in block {
            match sub.name.as_str() {
                "server" => {
                    if let Some(addr_raw) = sub.args.first() {
                        let addr = if addr_raw.contains(':') {
                            addr_raw.clone()
                        } else {
                            format!("{addr_raw}:80")
                        };
                        let mut weight = 1u32;
                        let mut backup = false;
                        let mut down = false;
                        let mut slow_start_ms = 0u64;
                        for opt in sub.args.iter().skip(1) {
                            if let Some(w) = opt.strip_prefix("weight=") {
                                if let Ok(parsed) = w.parse::<u32>()
                                    && parsed >= 1
                                {
                                    weight = parsed;
                                }
                            } else if opt == "backup" {
                                backup = true;
                            } else if opt == "down" {
                                down = true;
                            } else if let Some(ss) = opt.strip_prefix("slow_start=") {
                                if let Some(ms) = parse_nginx_duration_ms(ss) {
                                    slow_start_ms = ms;
                                }
                            } else {
                                self.diag(
                                    sub.line,
                                    MigrationSeverity::Warning,
                                    "server",
                                    format!(
                                        "upstream '{name}' server parameter '{opt}' is not directly mapped; review passive health / failover settings"
                                    ),
                                );
                            }
                        }
                        endpoints.push(UpstreamEndpointConfig {
                            addr,
                            weight,
                            backup,
                            down,
                            slow_start_ms,
                        });
                    }
                }
                "least_conn" => {
                    lb_policy = LbPolicyKind::P2cLeastRequests;
                }
                "ip_hash" => {
                    lb_policy = LbPolicyKind::ConsistentHash;
                    consistent_hash_key = ConsistentHashKey::ClientIp;
                }
                "hash" => {
                    lb_policy = LbPolicyKind::ConsistentHash;
                    consistent_hash_key = ConsistentHashKey::Path;
                    self.diag(
                        sub.line,
                        MigrationSeverity::Warning,
                        "hash",
                        format!(
                            "upstream '{name}' custom `hash {}` mapped to consistent_hash(path); verify key selector",
                            sub.args.join(" ")
                        ),
                    );
                }
                "keepalive" => {
                    self.diag(
                        sub.line,
                        MigrationSeverity::Info,
                        "keepalive",
                        "GateAegis enables bounded generation-aware upstream connection pooling by default",
                    );
                }
                other => {
                    self.diag(
                        sub.line,
                        MigrationSeverity::ManualActionRequired,
                        other,
                        format!("unsupported directive '{other}' inside upstream '{name}'"),
                    );
                }
            }
        }

        if endpoints.is_empty() {
            self.diag(
                stmt.line,
                MigrationSeverity::ManualActionRequired,
                "upstream",
                format!("upstream '{name}' declared zero endpoints"),
            );
            return;
        }

        let ep_addrs: Vec<&str> = endpoints.iter().map(|e| e.addr.as_str()).collect();
        let allowed_cidrs =
            self.collect_ssrf_allowlist_for_endpoints(stmt.line, "upstream", &name, &ep_addrs);

        let idx = self.upstreams.len();
        self.upstreams.push(UpstreamConfig {
            id: name.clone(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: false,
            allowed_cidrs,
            lb_policy,
            consistent_hash_key,
            http_version: UpstreamHttpVersion::Auto,
            http2: crate::config::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 15_000,
            stream_idle_timeout_ms: 60_000,
            max_connections_per_endpoint: 128,
            max_pending_requests: 256,
            retry: RetryPolicyConfig::default(),
            adaptive: crate::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 3,
            passive_eject_ms: 10_000,
            max_ejection_percent: 100,
            ejection_fail_closed: false,
            circuit_breaker: None,
            outlier_detection: None,
            dns_ttl_ms: 2_000,
            srv_service: None,
            dns_server: None,
            srv_refresh_secs: 30,
            sticky_cookie: None,
            proxy_protocol: None,
            allowed_spiffe_trust_domains: Vec::new(),
            allowed_spiffe_ids: Vec::new(),
            endpoints,
        });
        self.upstream_names.insert(name, idx);
    }

    fn convert_map_block(&mut self, stmt: &Statement) {
        let (Some(source), Some(raw_var), Some(block)) =
            (stmt.args.first(), stmt.args.get(1), stmt.block.as_ref())
        else {
            self.diag(
                stmt.line,
                MigrationSeverity::ManualActionRequired,
                "map",
                "malformed `map` block",
            );
            return;
        };
        let var_name = raw_var.trim_start_matches('$').to_string();
        let mut default = String::new();
        let mut entries = Vec::new();
        for sub in block {
            if sub.name == "default" {
                default = sub.args.first().cloned().unwrap_or_default();
            } else if sub.name == "hostnames" || sub.name == "volatile" {
                // Handled automatically by GateAegis map suffix & per-request evaluation.
            } else if sub.name == "include" {
                self.diag(
                    sub.line,
                    MigrationSeverity::ManualActionRequired,
                    "map",
                    format!(
                        "`map` directive `include {}` is not expanded automatically; inline entries into `[maps.{var_name}]`",
                        sub.args.join(" ")
                    ),
                );
            } else if let Some(val) = sub.args.first() {
                entries.push(MapEntry {
                    pattern: sub.name.clone(),
                    value: val.clone(),
                });
            }
        }
        self.maps.insert(
            var_name,
            MapConfig {
                source: source.clone(),
                default,
                entries,
            },
        );
    }

    fn convert_geo_block(&mut self, stmt: &Statement) {
        let Some(block) = &stmt.block else {
            return;
        };
        let raw_var = stmt.args.last().map_or("geo", String::as_str);
        let var_name = raw_var.trim_start_matches('$').to_string();
        let mut default = String::new();
        let mut entries = Vec::new();
        for sub in block {
            if sub.name == "default" {
                default = sub.args.first().cloned().unwrap_or_default();
            } else if matches!(
                sub.name.as_str(),
                "proxy" | "proxy_recursive" | "ranges" | "delete" | "include"
            ) {
                self.diag(
                    sub.line,
                    MigrationSeverity::ManualActionRequired,
                    "geo",
                    format!(
                        "unsupported `geo` directive `{} {}` requires manual review in `[geos.{var_name}]`",
                        sub.name,
                        sub.args.join(" ")
                    ),
                );
            } else if let Some(val) = sub.args.first() {
                entries.push(GeoEntry {
                    cidr: sub.name.clone(),
                    value: val.clone(),
                });
            }
        }
        self.geos.insert(var_name, GeoConfig { default, entries });
    }

    fn convert_split_clients_block(&mut self, stmt: &Statement) {
        let (Some(source), Some(raw_var), Some(block)) =
            (stmt.args.first(), stmt.args.get(1), stmt.block.as_ref())
        else {
            self.diag(
                stmt.line,
                MigrationSeverity::ManualActionRequired,
                "split_clients",
                "malformed `split_clients` block",
            );
            return;
        };
        let var_name = raw_var.trim_start_matches('$').to_string();
        let mut buckets = Vec::new();
        for sub in block {
            let Some(val) = sub.args.first() else {
                continue;
            };
            if sub.name == "*" {
                buckets.push(SplitClientBucket {
                    percent: None,
                    value: val.clone(),
                });
            } else if let Some(num) = sub.name.strip_suffix('%')
                && let Ok(pct) = num.parse::<f64>()
            {
                buckets.push(SplitClientBucket {
                    percent: Some(pct),
                    value: val.clone(),
                });
            }
        }
        self.split_clients.insert(
            var_name,
            SplitClientsConfig {
                source: source.clone(),
                buckets,
            },
        );
    }

    fn convert_proxy_cache_path(&mut self, stmt: &Statement) {
        let Some(disk_path) = stmt.args.first() else {
            return;
        };
        let mut zone_name = "default_cache".to_string();
        let mut disk_max_bytes = 1024 * 1024 * 1024u64;
        for arg in stmt.args.iter().skip(1) {
            if let Some(kz) = arg.strip_prefix("keys_zone=") {
                if let Some((name, _)) = kz.split_once(':') {
                    zone_name = name.to_string();
                } else {
                    zone_name = kz.to_string();
                }
            } else if let Some(ms) = arg.strip_prefix("max_size=")
                && let Some(bytes) = parse_nginx_size_bytes(ms)
            {
                disk_max_bytes = bytes;
            }
        }
        self.caches.insert(
            zone_name,
            CacheConfig {
                memory_max_bytes: 64 * 1024 * 1024,
                disk_dir: Some(PathBuf::from(disk_path)),
                disk_max_bytes,
                max_object_bytes: 10 * 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: crate::cache::CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
    }

    fn convert_limit_req_zone(&mut self, stmt: &Statement) {
        let mut zone_name = None;
        let mut rps = 10u32;
        for arg in &stmt.args {
            if let Some(z) = arg.strip_prefix("zone=") {
                zone_name = Some(z.split(':').next().unwrap_or(z).to_string());
            } else if let Some(r) = arg.strip_prefix("rate=") {
                if let Some(n) = r.strip_suffix("r/s")
                    && let Ok(v) = n.parse::<u32>()
                {
                    rps = v.max(1);
                } else if let Some(n) = r.strip_suffix("r/m")
                    && let Ok(v) = n.parse::<u32>()
                {
                    rps = (v / 60).max(1);
                }
            }
        }
        if let Some(name) = zone_name {
            self.rate_limits.insert(
                name,
                RateLimitConfig {
                    requests_per_second: rps,
                    burst: rps.saturating_mul(2).max(1),
                    key: RateLimitKey::ClientIp,
                    max_entries: 65_536,
                },
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    fn convert_server_block(&mut self, stmts: &[Statement], server_line: usize) {
        let mut listens: Vec<ParsedNginxListen> = Vec::new();
        let mut server_names: Vec<String> = Vec::new();
        let mut ssl_cert: Option<PathBuf> = None;
        let mut ssl_key: Option<PathBuf> = None;
        let mut ssl_key_password_file: Option<PathBuf> = None;
        let mut ssl_stapling_file: Option<PathBuf> = None;
        let mut ssl_client_cert: Option<PathBuf> = None;
        let mut ssl_crl_files: Vec<PathBuf> = Vec::new();
        let mut wants_tls12 = false;
        let mut server_root: Option<PathBuf> = None;
        let mut server_index = "index.html".to_string();
        let mut server_gzip = true;
        let mut server_return: Option<(u16, String)> = None;
        let mut server_add_headers: Vec<AddHeaderConfig> = Vec::new();
        let mut server_add_trailers: Vec<AddHeaderConfig> = Vec::new();
        let mut server_access_rules: Vec<IpAccessRule> = Vec::new();
        let mut server_error_pages: BTreeMap<String, ErrorPageTarget> = BTreeMap::new();
        let mut server_rewrites: Vec<RewriteRuleConfig> = Vec::new();
        let mut server_expires: Option<ExpiresConfig> = None;
        let mut server_access_log: Option<AccessLogConfig> = None;
        let mut server_auth_basic_realm: Option<String> = None;
        let mut server_auth_basic_file: Option<PathBuf> = None;
        let mut locations: Vec<&Statement> = Vec::new();

        for stmt in stmts {
            match stmt.name.as_str() {
                "listen" => {
                    if let Some(parsed) = parse_nginx_listen(&stmt.args) {
                        listens.push(parsed);
                    } else {
                        self.diag(
                            stmt.line,
                            MigrationSeverity::ManualActionRequired,
                            "listen",
                            format!("could not parse `listen {}`", stmt.args.join(" ")),
                        );
                    }
                }
                "server_name" => {
                    for name in &stmt.args {
                        if name == "_" {
                            server_names.push("*".to_string());
                        } else {
                            server_names.push(name.clone());
                        }
                    }
                }
                "ssl_certificate" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_cert = Some(PathBuf::from(p));
                    }
                }
                "ssl_certificate_key" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_key = Some(PathBuf::from(p));
                    }
                }
                "ssl_password_file" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_key_password_file = Some(PathBuf::from(p));
                    }
                }
                "ssl_stapling_file" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_stapling_file = Some(PathBuf::from(p));
                    }
                }
                "ssl_stapling" => {
                    if stmt.args.first().is_some_and(|v| v == "on") {
                        self.diag(
                            stmt.line,
                            MigrationSeverity::Info,
                            "ssl_stapling",
                            "provide a DER-encoded OCSPResponse file via `ocsp_staple_file` (`ssl_stapling_file`) for zero-network-latency OCSP stapling",
                        );
                    }
                }
                "ssl_client_certificate" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_client_cert = Some(PathBuf::from(p));
                    }
                }
                "ssl_crl" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_crl_files.push(PathBuf::from(p));
                    }
                }
                "ssl_protocols" => {
                    for p in &stmt.args {
                        match p.as_str() {
                            "TLSv1.3" => {}
                            "TLSv1.2" => {
                                wants_tls12 = true;
                                self.diag(
                                    stmt.line,
                                    MigrationSeverity::Warning,
                                    "ssl_protocols",
                                    "TLSv1.2 enabled via safe ECDHE+AEAD fallback (`min_version = \"1.2\"`); raise to \"1.3\" after legacy clients retire",
                                );
                            }
                            legacy => {
                                self.diag(
                                    stmt.line,
                                    MigrationSeverity::Warning,
                                    "ssl_protocols",
                                    format!(
                                        "insecure legacy protocol '{legacy}' dropped (GateAegis forbids SSLv3/TLS 1.0/TLS 1.1)"
                                    ),
                                );
                            }
                        }
                    }
                }
                "ssl_ciphers"
                | "ssl_prefer_server_ciphers"
                | "ssl_session_cache"
                | "ssl_session_timeout"
                | "http2" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::Info,
                        &stmt.name,
                        format!(
                            "'{}' is superseded by GateAegis QuantAegis TLS profiles (RFC 10024 PQC hybrid KX enabled automatically)",
                            stmt.name
                        ),
                    );
                }
                "root" => {
                    if let Some(r) = stmt.args.first() {
                        server_root = Some(PathBuf::from(r));
                    }
                }
                "index" => {
                    if let Some(idx) = stmt.args.first() {
                        server_index.clone_from(idx);
                    }
                }
                "gzip" => {
                    server_gzip = stmt.args.first().is_none_or(|v| v != "off");
                }
                "return" => {
                    if let Some(code_str) = stmt.args.first()
                        && let Ok(code) = code_str.parse::<u16>()
                    {
                        let target = stmt.args.get(1).cloned().unwrap_or_default();
                        server_return = Some((code, target));
                    }
                }
                "location" => {
                    locations.push(stmt);
                }
                "add_header" => {
                    if let Some(h) = parse_nginx_add_header(&stmt.args) {
                        server_add_headers.push(h);
                    }
                }
                "add_trailer" => {
                    if let Some(h) = parse_nginx_add_header(&stmt.args) {
                        server_add_trailers.push(h);
                    }
                }
                "expires" => {
                    if let Some(exp) = stmt.args.first().and_then(|s| parse_nginx_expires(s)) {
                        server_expires = Some(exp);
                    }
                }
                "allow" => {
                    if let Some(cidr) = stmt.args.first() {
                        server_access_rules.push(IpAccessRule {
                            action: AccessAction::Allow,
                            cidr: cidr.clone(),
                        });
                    }
                }
                "deny" => {
                    if let Some(cidr) = stmt.args.first() {
                        server_access_rules.push(IpAccessRule {
                            action: AccessAction::Deny,
                            cidr: cidr.clone(),
                        });
                    }
                }
                "rewrite" => {
                    if let Some(rw) = parse_nginx_rewrite(&stmt.args) {
                        server_rewrites.push(rw);
                    } else {
                        self.diag(
                            stmt.line,
                            MigrationSeverity::ManualActionRequired,
                            "rewrite",
                            format!("could not parse rewrite `{}`", stmt.args.join(" ")),
                        );
                    }
                }
                "error_page" => {
                    parse_nginx_error_page(&stmt.args, &mut server_error_pages);
                }
                "access_log" => {
                    if let Some(cfg) = parse_nginx_access_log(&stmt.args) {
                        server_access_log = Some(cfg);
                    }
                }
                "auth_basic" => {
                    if let Some(v) = stmt.args.first() {
                        if v.eq_ignore_ascii_case("off") {
                            server_auth_basic_realm = None;
                        } else {
                            server_auth_basic_realm = Some(v.clone());
                        }
                    }
                }
                "auth_basic_user_file" => {
                    if let Some(p) = stmt.args.first() {
                        server_auth_basic_file = Some(PathBuf::from(p));
                    }
                }
                "error_log" => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::Info,
                        "error_log",
                        "GateAegis emits structured runtime diagnostics via `tracing`",
                    );
                }
                "proxy_buffering" | "proxy_request_buffering" => self.diag_proxy_buffering(stmt),
                other => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        other,
                        format!("unsupported server directive '{other}' requires manual migration"),
                    );
                }
            }
        }

        if listens.is_empty() {
            listens.push(ParsedNginxListen {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 80),
                protocol: ListenerProtocol::Http,
                is_quic: false,
                proxy_protocol: false,
                unix_bind: None,
                socket_options: SocketOptionsConfig::default(),
            });
        }
        if server_names.is_empty() {
            server_names.push("*".to_string());
        }

        // Determine TLS profile & register certificate if HTTPS.
        let has_https = listens
            .iter()
            .any(|l| l.protocol == ListenerProtocol::Https);
        let has_quic = listens.iter().any(|l| l.is_quic);
        let effective_tls12 = if wants_tls12 && has_quic {
            self.diag(
                server_line,
                MigrationSeverity::Warning,
                "ssl_protocols",
                "HTTP/3 (QUIC) strictly requires TLS 1.3; keeping `min_version = \"1.3\"` on this HTTP/3-enabled listener (disable `enable_http3` or split legacy TLS 1.2 traffic if TLS 1.2 is required)",
            );
            false
        } else {
            wants_tls12
        };
        let profile_name = if has_https {
            let pname = if effective_tls12 {
                "nginx_compat_tls12".to_string()
            } else {
                "nginx_compat".to_string()
            };
            self.tls_profiles.entry(pname.clone()).or_insert_with(|| {
                TlsPolicySpec {
                    policy: TlsProfileKind::Compatible,
                    min_version: if effective_tls12 {
                        MinTlsVersion::Tls12
                    } else {
                        MinTlsVersion::Tls13
                    },
                    // Enable opt-in Pure-Rust RSA signing for smooth Nginx migration while
                    // `gateaegis check` advises migrating to ECDSA / Ed25519 / ML-DSA.
                    allow_rsa_signing: true,
                }
            });
            if let (Some(cert_p), Some(key_p)) = (ssl_cert, ssl_key) {
                self.cert_counter += 1;
                let cert_id = format!("nginx_cert_{}", self.cert_counter);
                let cert_hosts: Vec<String> = server_names
                    .iter()
                    .filter(|h| h.as_str() != "*")
                    .cloned()
                    .collect();
                if cert_hosts.is_empty() {
                    self.diag(
                        server_line,
                        MigrationSeverity::ManualActionRequired,
                        "server_name",
                        format!(
                            "HTTPS server has wildcard '_' server_name; replace `certificates[{cert_id}].server_names` with explicit domain names"
                        ),
                    );
                }
                self.certificates.push(CertificateConfig {
                    id: cert_id,
                    server_names: if cert_hosts.is_empty() {
                        vec!["example.invalid".to_string()]
                    } else {
                        cert_hosts
                    },
                    source: CertificateSource::Files {
                        certificate: cert_p,
                        private_key: key_p,
                        private_key_password_file: ssl_key_password_file.clone(),
                        ocsp_staple_file: ssl_stapling_file.clone(),
                    },
                });
                self.diag(
                    server_line,
                    MigrationSeverity::Info,
                    "ssl_certificate",
                    "Migrated TLS certificate with `allow_rsa_signing = true` for zero-friction Nginx cutover; run `gateaegis check` to verify key type, pairwise signing, and IW10 flight size",
                );
            } else {
                self.diag(
                    server_line,
                    MigrationSeverity::ManualActionRequired,
                    "listen",
                    "HTTPS server block missing `ssl_certificate` / `ssl_certificate_key`",
                );
            }
            Some(pname)
        } else {
            None
        };

        // Ensure deduplicated listeners exist with collision-free dual-stack IDs and reconciled
        // TLS 1.2 vs QUIC profiles (H-6).
        let mut listener_ids = Vec::new();
        for parsed_l in listens {
            let addr = parsed_l.addr;
            let proto = parsed_l.protocol;
            let is_quic = parsed_l.is_quic;
            if parsed_l.proxy_protocol {
                self.diag(
                    server_line,
                    MigrationSeverity::Warning,
                    "listen",
                    "PROXY protocol enabled on migrated listener; configure `server.trusted_proxies` with your load balancer CIDRs before startup (fail-closed)",
                );
            }
            if let Some(&idx) = self.listener_by_addr_proto.get(&(addr, proto)) {
                if is_quic && proto == ListenerProtocol::Https {
                    self.listeners[idx].enable_http3 = true;
                    // If an earlier server block on this same socket set `nginx_compat_tls12`,
                    // upgrade to `nginx_compat` (TLS 1.3) so QUIC validation succeeds (H-6).
                    if self.listeners[idx].tls_profile.as_deref() == Some("nginx_compat_tls12") {
                        self.tls_profiles
                            .entry("nginx_compat".to_string())
                            .or_insert_with(|| TlsPolicySpec {
                                policy: TlsProfileKind::Compatible,
                                min_version: MinTlsVersion::Tls13,
                                allow_rsa_signing: true,
                            });
                        self.listeners[idx].tls_profile = Some("nginx_compat".to_string());
                        self.diag(
                            server_line,
                            MigrationSeverity::Warning,
                            "listen",
                            format!(
                                "listener '{}' combines TLS 1.2 and QUIC across server blocks; switched shared listener profile to TLS 1.3 (`nginx_compat`)",
                                self.listeners[idx].id
                            ),
                        );
                    }
                } else if proto == ListenerProtocol::Https
                    && effective_tls12
                    && !self.listeners[idx].enable_http3
                    && self.listeners[idx].tls_profile.as_deref() != Some("nginx_compat_tls12")
                {
                    self.listeners[idx].tls_profile = Some("nginx_compat_tls12".to_string());
                }
                if parsed_l.proxy_protocol {
                    self.listeners[idx].proxy_protocol = true;
                }
                if parsed_l.unix_bind.is_some() && self.listeners[idx].unix_bind.is_none() {
                    self.listeners[idx].unix_bind = parsed_l.unix_bind;
                }
                if proto == ListenerProtocol::Https {
                    if self.listeners[idx].client_auth_trust_bundle.is_none()
                        && ssl_client_cert.is_some()
                    {
                        self.listeners[idx]
                            .client_auth_trust_bundle
                            .clone_from(&ssl_client_cert);
                    }
                    for crl in &ssl_crl_files {
                        if !self.listeners[idx].client_auth_crl_files.contains(crl) {
                            self.listeners[idx].client_auth_crl_files.push(crl.clone());
                        }
                    }
                }
                let id = self.listeners[idx].id.clone();
                if !listener_ids.contains(&id) {
                    listener_ids.push(id);
                }
                continue;
            }
            let base_id = format!(
                "{}_{}{}",
                match proto {
                    ListenerProtocol::Http => "http",
                    ListenerProtocol::Https => "https",
                },
                if addr.is_ipv6() { "v6_" } else { "" },
                addr.port()
            );
            let mut id = base_id.clone();
            let mut suffix = 2usize;
            while self.listeners.iter().any(|l| l.id == id) {
                id = format!("{base_id}_{suffix}");
                suffix += 1;
            }
            let idx = self.listeners.len();
            self.listeners.push(ListenerConfig {
                id: id.clone(),
                bind: addr,
                protocol: proto,
                tls_profile: if proto == ListenerProtocol::Https {
                    profile_name.clone()
                } else {
                    None
                },
                strict_sni: true,
                certificates: Vec::new(),
                client_auth_trust_bundle: if proto == ListenerProtocol::Https {
                    ssl_client_cert.clone()
                } else {
                    None
                },
                client_auth_crl_files: if proto == ListenerProtocol::Https {
                    ssl_crl_files.clone()
                } else {
                    Vec::new()
                },
                enable_http3: is_quic && proto == ListenerProtocol::Https,
                quic_require_retry: false,
                proxy_protocol: parsed_l.proxy_protocol,
                unix_bind: parsed_l.unix_bind,
                unix_mode: None,
                socket_options: parsed_l.socket_options,
                http2: crate::config::Http2TuningConfig::default(),
                quic: gateaegis_tls::QuicTransportTuning::default(),
                enable_ja4: false,
            });
            self.listener_by_addr_proto.insert((addr, proto), idx);
            listener_ids.push(id);
        }

        let server_routes_before = self.routes.len();

        let server_defaults = ServerLocationDefaults {
            root: server_root.as_ref(),
            index: &server_index,
            gzip: server_gzip,
            add_headers: &server_add_headers,
            add_trailers: &server_add_trailers,
            access_rules: &server_access_rules,
            error_pages: &server_error_pages,
            rewrites: &server_rewrites,
            expires: server_expires.as_ref(),
            access_log: server_access_log.as_ref(),
            auth_basic_realm: server_auth_basic_realm.as_deref(),
            auth_basic_file: server_auth_basic_file.as_ref(),
        };

        // Convert each `location` block first (more specific than server-level fallback).
        for loc in locations {
            self.convert_location_block(loc, &listener_ids, &server_names, &server_defaults);
        }

        // Convert server-level `return` (always emitted as fallback `/` even when `location`
        // blocks like `/.well-known/acme-challenge/` coexist, H-6).
        let action = if let Some((status, target)) = server_return {
            Self::convert_return_action(status, &target)
        } else if self.routes.len() == server_routes_before
            && let Some(root) = server_root
        {
            // Only synthesize a static fallback if THIS server added no routes.
            RouteAction::StaticFiles {
                root,
                index: server_index,
                precompressed: true,
                dynamic_compression: server_gzip,
                autoindex: AutoIndexFormat::Off,
                mime_types: BTreeMap::new(),
                default_type: None,
            }
        } else {
            return;
        };
        self.push_routes(
            &listener_ids,
            &server_names,
            RouteConfig {
                path_prefix: Some("/".to_string()),
                rewrites: server_rewrites,
                access_rules: server_access_rules,
                add_headers: server_add_headers,
                add_trailers: server_add_trailers,
                expires: server_expires,
                error_pages: server_error_pages,
                access_log: server_access_log,
                action,
                ..RouteConfig::default()
            },
        );
    }

    // Each output must own its fields. Move the last (usually only) route.
    fn push_routes(
        &mut self,
        listener_ids: &[String],
        server_names: &[String],
        mut route: RouteConfig,
    ) {
        let mut targets = listener_ids
            .iter()
            .flat_map(|id| server_names.iter().map(move |host| (id, host)))
            .peekable();
        while let Some((listener, host)) = targets.next() {
            route.listener.clone_from(listener);
            route.host.clone_from(host);
            if targets.peek().is_none() {
                self.routes.push(route);
                return;
            }
            self.routes.push(route.clone());
        }
    }

    fn convert_limit_conn_zone(&mut self, stmt: &Statement) {
        let key_expr = stmt.args.first().map_or("", String::as_str);
        let key = if key_expr.contains("http_") {
            let hdr = key_expr.trim_start_matches("$http_").replace('_', "-");
            RateLimitKey::Header { name: hdr }
        } else {
            RateLimitKey::ClientIp
        };
        for arg in stmt.args.iter().skip(1) {
            if let Some(z) = arg.strip_prefix("zone=") {
                let name = z.split(':').next().unwrap_or(z).to_string();
                if !name.is_empty() {
                    self.conn_limit_zones.insert(name, key.clone());
                }
            }
        }
    }

    fn convert_return_action(status: u16, target: &str) -> RouteAction {
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if is_same_host_https_redirect(target) && status != 303 {
                return RouteAction::RedirectHttps { status };
            }
            if !target.trim().is_empty() {
                return RouteAction::Redirect {
                    status,
                    location: target.to_string(),
                };
            }
        }
        RouteAction::FixedResponse {
            status,
            body: target.to_string(),
            content_type: "text/plain; charset=utf-8".to_string(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn convert_location_block(
        &mut self,
        loc: &Statement,
        listener_ids: &[String],
        server_names: &[String],
        defaults: &ServerLocationDefaults<'_>,
    ) {
        let (path_exact, path_prefix_priority, path_regex, path_regex_ci, path_prefix, path_suffix) =
            match loc.args.as_slice() {
                [op, pat] if op == "=" => (Some(pat.clone()), None, None, None, None, None),
                [op, pat] if op == "^~" => (None, Some(pat.clone()), None, None, None, None),
                [op, pat] if op == "~" => {
                    if let Err(err) = compile_bounded_regex(pat, false) {
                        self.diag(
                            loc.line,
                            MigrationSeverity::ManualActionRequired,
                            "location",
                            format!("regex `location ~ {pat}` is not supported by linear-time Rust regex ({err})"),
                        );
                        return;
                    }
                    (None, None, Some(pat.clone()), None, None, None)
                }
                [op, pat] if op == "~*" => {
                    if let Err(err) = compile_bounded_regex(pat, true) {
                        self.diag(
                            loc.line,
                            MigrationSeverity::ManualActionRequired,
                            "location",
                            format!("regex `location ~* {pat}` is not supported by linear-time Rust regex ({err})"),
                        );
                        return;
                    }
                    (None, None, None, Some(pat.clone()), None, None)
                }
                [pat] => (None, None, None, None, Some(pat.clone()), None),
                _ => {
                    self.diag(
                        loc.line,
                        MigrationSeverity::ManualActionRequired,
                        "location",
                        format!("unrecognized location arguments `{}`", loc.args.join(" ")),
                    );
                    return;
                }
            };

        let Some(block) = &loc.block else {
            return;
        };

        let mut proxy_pass: Option<(String, usize)> = None;
        let mut proxy_cache: Option<String> = None;
        let mut fastcgi_pass: Option<(String, usize)> = None;
        let mut fastcgi_index: Option<String> = None;
        let mut uwsgi_pass: Option<(String, usize)> = None;
        let mut uwsgi_modifier1: u8 = 0;
        let mut uwsgi_modifier2: u8 = 0;
        let mut uwsgi_params: BTreeMap<String, String> = BTreeMap::new();
        let mut loc_uwsgi_cache: Option<(String, usize)> = None;
        let mut scgi_pass: Option<(String, usize)> = None;
        let mut scgi_params: BTreeMap<String, String> = BTreeMap::new();
        let mut loc_scgi_cache: Option<(String, usize)> = None;
        let mut memcached_pass: Option<(String, usize)> = None;
        let mut memcached_key: Option<String> = None;
        let mut memcached_key_unsupported = false;
        let mut memcached_gzip_flag: Option<u32> = None;
        let mut loc_root: Option<PathBuf> = defaults.root.cloned();
        let mut loc_alias = false;
        let mut loc_index = defaults.index.to_string();
        let mut loc_try_files: Vec<String> = Vec::new();
        let mut loc_rewrites: Vec<RewriteRuleConfig> = defaults.rewrites.to_vec();
        let mut loc_rate_limit: Option<String> = None;
        let mut loc_conn_limit: Option<String> = None;
        let mut loc_limit_rate: Option<u64> = None;
        let mut loc_limit_rate_after: u64 = 0;
        let mut loc_access_rules: Vec<IpAccessRule> = Vec::new();
        let mut loc_allowed_methods: Vec<String> = Vec::new();
        let mut loc_add_headers: Vec<AddHeaderConfig> = Vec::new();
        let mut loc_add_trailers: Vec<AddHeaderConfig> = Vec::new();
        let mut loc_expires: Option<ExpiresConfig> = defaults.expires.cloned();
        let mut loc_proxy_set_headers: BTreeMap<String, String> = BTreeMap::new();
        let mut loc_proxy_hide_headers: Vec<String> = Vec::new();
        let mut loc_proxy_redirect: Vec<RewritePrefixRule> = Vec::new();
        let mut loc_proxy_cookie_domain: Vec<RewritePrefixRule> = Vec::new();
        let mut loc_proxy_cookie_path: Vec<RewritePrefixRule> = Vec::new();
        let mut loc_proxy_cookie_flags: Vec<CookieFlagRule> = Vec::new();
        let mut loc_error_pages: BTreeMap<String, ErrorPageTarget> = defaults.error_pages.clone();
        let mut loc_access_log: Option<AccessLogConfig> = defaults.access_log.cloned();
        let mut loc_autoindex = AutoIndexFormat::Off;
        let mut loc_autoindex_format = AutoIndexFormat::Html;
        let mut loc_fastcgi_cache: Option<(String, usize)> = None;
        let mut loc_auth_basic_realm: Option<String> =
            defaults.auth_basic_realm.map(str::to_string);
        let mut loc_auth_basic_file: Option<PathBuf> = defaults.auth_basic_file.cloned();
        let mut loc_auth_basic_line: usize = loc.line;
        let mut loc_sub_filter_rules: Vec<SubFilterRule> = Vec::new();
        let mut loc_sub_filter_once = true;
        let mut loc_sub_filter_types: Vec<String> = Vec::new();
        let mut loc_cache_rules = RouteCacheRules::default();
        let mut loc_valid_referers: Option<ValidReferersConfig> = None;
        let mut loc_mirror: Option<MirrorConfig> = None;
        let mut loc_return: Option<(u16, String)> = None;

        for sub in block {
            match sub.name.as_str() {
                "proxy_pass" => {
                    if let Some(url) = sub.args.first() {
                        proxy_pass = Some((url.clone(), sub.line));
                    }
                }
                "proxy_cache" => {
                    if let Some(c) = sub.args.first()
                        && c != "off"
                    {
                        proxy_cache = Some(c.clone());
                    }
                }
                "proxy_set_header" => {
                    if let (Some(k), Some(v)) = (sub.args.first(), sub.args.get(1)) {
                        loc_proxy_set_headers.insert(k.clone(), v.clone());
                    }
                }
                "proxy_hide_header" => {
                    if let Some(k) = sub.args.first() {
                        loc_proxy_hide_headers.push(k.clone());
                    }
                }
                "proxy_redirect" => {
                    if sub.args.len() >= 2 && sub.args[0] != "off" && sub.args[0] != "default" {
                        loc_proxy_redirect.push(RewritePrefixRule {
                            from: sub.args[0].clone(),
                            to: sub.args[1].clone(),
                        });
                    }
                }
                "proxy_cookie_domain" => {
                    if sub.args.len() >= 2 && sub.args[0] != "off" {
                        loc_proxy_cookie_domain.push(RewritePrefixRule {
                            from: sub.args[0].clone(),
                            to: sub.args[1].clone(),
                        });
                    }
                }
                "proxy_cookie_path" => {
                    if sub.args.len() >= 2 && sub.args[0] != "off" {
                        loc_proxy_cookie_path.push(RewritePrefixRule {
                            from: sub.args[0].clone(),
                            to: sub.args[1].clone(),
                        });
                    }
                }
                "proxy_cookie_flags" => {
                    if sub.args.len() >= 2 && sub.args[0] != "off" {
                        let cookie = if sub.args[0] == "~" || sub.args[0] == "~*" {
                            "*".to_string()
                        } else {
                            sub.args[0].clone()
                        };
                        loc_proxy_cookie_flags.push(CookieFlagRule {
                            cookie,
                            flags: sub.args[1..].to_vec(),
                        });
                    }
                }
                "proxy_cache_valid" => {
                    if let Some(ttl_raw) = sub.args.last()
                        && let Some(ms) = parse_nginx_duration_ms(ttl_raw)
                    {
                        let secs = (ms / 1000).max(1);
                        if sub.args.len() == 1 {
                            for code in ["200", "301", "302"] {
                                loc_cache_rules
                                    .valid_statuses
                                    .insert(code.to_string(), secs);
                            }
                        } else {
                            for key in &sub.args[..sub.args.len() - 1] {
                                loc_cache_rules.valid_statuses.insert(key.clone(), secs);
                            }
                        }
                    } else {
                        self.diag(
                            sub.line,
                            MigrationSeverity::ManualActionRequired,
                            "proxy_cache_valid",
                            format!("could not parse `proxy_cache_valid {}`", sub.args.join(" ")),
                        );
                    }
                }
                "valid_referers" => {
                    let mut cfg = ValidReferersConfig {
                        allow_none: false,
                        allow_blocked: false,
                        allow_server_names: false,
                        allowed_hosts: Vec::new(),
                        reject_status: 403,
                    };
                    for arg in &sub.args {
                        match arg.as_str() {
                            "none" => cfg.allow_none = true,
                            "blocked" => cfg.allow_blocked = true,
                            "server_names" => cfg.allow_server_names = true,
                            other => cfg.allowed_hosts.push(other.to_string()),
                        }
                    }
                    loc_valid_referers = Some(cfg);
                }
                "mirror" => {
                    if let Some(target) = sub.args.first()
                        && target != "off"
                    {
                        let candidate = target.trim_start_matches('/').to_string();
                        if self.upstream_names.contains_key(&candidate) {
                            loc_mirror = Some(MirrorConfig {
                                upstream: candidate,
                                uri: target.starts_with('/').then(|| target.clone()),
                                sample_percent: 100,
                                max_in_flight: 64,
                            });
                            self.diag(
                                sub.line,
                                MigrationSeverity::Warning,
                                "mirror",
                                format!(
                                    "`mirror {target}` mapped to route `mirror` upstream; verify shadow URI and sampling rate"
                                ),
                            );
                        } else {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "mirror",
                                format!(
                                    "`mirror {target}` targets an internal Nginx location rather than a declared [[upstreams]] cluster; define a shadow upstream in [[upstreams]] and attach `[routes.mirror]` explicitly"
                                ),
                            );
                        }
                    }
                }
                "proxy_http_version"
                | "proxy_connect_timeout"
                | "proxy_read_timeout"
                | "proxy_send_timeout" => {
                    self.diag(
                        sub.line,
                        MigrationSeverity::ManualActionRequired,
                        &sub.name,
                        format!(
                            "location directive `{} {}` is not translated 1:1; configure equivalent [[upstreams]] timeouts/http_version explicitly to preserve semantics",
                            sub.name,
                            sub.args.join(" ")
                        ),
                    );
                }
                "proxy_buffering" | "proxy_request_buffering" => self.diag_proxy_buffering(sub),
                "fastcgi_pass" => {
                    if let Some(ep) = sub.args.first() {
                        fastcgi_pass = Some((ep.clone(), sub.line));
                    }
                }
                "fastcgi_index" => {
                    if let Some(idx) = sub.args.first() {
                        fastcgi_index = Some(idx.clone());
                    }
                }
                "fastcgi_cache" => {
                    if let Some(c) = sub.args.first()
                        && c != "off"
                    {
                        loc_fastcgi_cache = Some((c.clone(), sub.line));
                    }
                }
                "uwsgi_pass" => {
                    if let Some(ep) = sub.args.first() {
                        uwsgi_pass = Some((ep.clone(), sub.line));
                    }
                }
                "uwsgi_param" => {
                    if let (Some(k), Some(v)) = (sub.args.first(), sub.args.get(1)) {
                        if sub.args.len() > 2 {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "uwsgi_param",
                                format!(
                                    "`uwsgi_param {}` uses extra modifier(s) (e.g. `if_not_empty`) that require manual review in gateaegis.toml",
                                    sub.args.join(" ")
                                ),
                            );
                        } else {
                            let unsupported = self.unsupported_gateway_vars(v);
                            if unsupported.is_empty() {
                                uwsgi_params.insert(k.clone(), v.clone());
                            } else {
                                self.diag(
                                    sub.line,
                                    MigrationSeverity::ManualActionRequired,
                                    "uwsgi_param",
                                    format!(
                                        "`uwsgi_param {k} {v}` references unsupported Nginx variable(s) ({}) and was omitted; configure manually in gateaegis.toml",
                                        unsupported.join(", ")
                                    ),
                                );
                            }
                        }
                    }
                }
                "uwsgi_modifier1" => {
                    if let Some(raw) = sub.args.first() {
                        if let Ok(m) = raw.parse::<u8>() {
                            uwsgi_modifier1 = m;
                        } else {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "uwsgi_modifier1",
                                format!("invalid uwsgi_modifier1 value '{raw}' (expected 0..=255)"),
                            );
                        }
                    }
                }
                "uwsgi_modifier2" => {
                    if let Some(raw) = sub.args.first() {
                        if let Ok(m) = raw.parse::<u8>() {
                            uwsgi_modifier2 = m;
                        } else {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "uwsgi_modifier2",
                                format!("invalid uwsgi_modifier2 value '{raw}' (expected 0..=255)"),
                            );
                        }
                    }
                }
                "uwsgi_cache" => {
                    if let Some(c) = sub.args.first()
                        && c != "off"
                    {
                        loc_uwsgi_cache = Some((c.clone(), sub.line));
                    }
                }
                "scgi_pass" => {
                    if let Some(ep) = sub.args.first() {
                        scgi_pass = Some((ep.clone(), sub.line));
                    }
                }
                "scgi_param" => {
                    if let (Some(k), Some(v)) = (sub.args.first(), sub.args.get(1)) {
                        if sub.args.len() > 2 {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "scgi_param",
                                format!(
                                    "`scgi_param {}` uses extra modifier(s) (e.g. `if_not_empty`) that require manual review in gateaegis.toml",
                                    sub.args.join(" ")
                                ),
                            );
                        } else {
                            let unsupported = self.unsupported_gateway_vars(v);
                            if unsupported.is_empty() {
                                scgi_params.insert(k.clone(), v.clone());
                            } else {
                                self.diag(
                                    sub.line,
                                    MigrationSeverity::ManualActionRequired,
                                    "scgi_param",
                                    format!(
                                        "`scgi_param {k} {v}` references unsupported Nginx variable(s) ({}) and was omitted; configure manually in gateaegis.toml",
                                        unsupported.join(", ")
                                    ),
                                );
                            }
                        }
                    }
                }
                "scgi_cache" => {
                    if let Some(c) = sub.args.first()
                        && c != "off"
                    {
                        loc_scgi_cache = Some((c.clone(), sub.line));
                    }
                }
                "memcached_pass" => {
                    if let Some(ep) = sub.args.first() {
                        memcached_pass = Some((ep.clone(), sub.line));
                    }
                }
                "memcached_gzip_flag" => {
                    if let Some(raw) = sub.args.first() {
                        if let Ok(flag) = raw.parse::<u32>() {
                            memcached_gzip_flag = Some(flag);
                        } else {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "memcached_gzip_flag",
                                format!(
                                    "invalid memcached_gzip_flag '{raw}' (expected u32 bitmask)"
                                ),
                            );
                        }
                    }
                }
                "set"
                    if sub.args.first().map(String::as_str) == Some("$memcached_key")
                        && sub.args.len() >= 2 =>
                {
                    let tmpl = &sub.args[1];
                    let unsupported = self.unsupported_gateway_vars(tmpl);
                    if unsupported.is_empty() {
                        memcached_key = Some(tmpl.clone());
                        memcached_key_unsupported = false;
                    } else {
                        memcached_key_unsupported = true;
                        self.diag(
                            sub.line,
                            MigrationSeverity::ManualActionRequired,
                            "set",
                            format!(
                                "`set $memcached_key {tmpl}` references unsupported Nginx variable(s) ({}); configure `key_template` manually in gateaegis.toml",
                                unsupported.join(", ")
                            ),
                        );
                    }
                }
                "autoindex" => {
                    if let Some(v) = sub.args.first() {
                        if v.eq_ignore_ascii_case("on") {
                            loc_autoindex = loc_autoindex_format;
                        } else {
                            loc_autoindex = AutoIndexFormat::Off;
                        }
                    }
                }
                "autoindex_format" => {
                    if let Some(v) = sub.args.first() {
                        loc_autoindex_format = if v.eq_ignore_ascii_case("json") {
                            AutoIndexFormat::Json
                        } else {
                            AutoIndexFormat::Html
                        };
                        if loc_autoindex != AutoIndexFormat::Off {
                            loc_autoindex = loc_autoindex_format;
                        }
                    }
                }
                "auth_basic" => {
                    if let Some(v) = sub.args.first() {
                        loc_auth_basic_line = sub.line;
                        if v.eq_ignore_ascii_case("off") {
                            loc_auth_basic_realm = None;
                        } else {
                            loc_auth_basic_realm = Some(v.clone());
                        }
                    }
                }
                "auth_basic_user_file" => {
                    if let Some(p) = sub.args.first() {
                        loc_auth_basic_line = sub.line;
                        loc_auth_basic_file = Some(PathBuf::from(p));
                    }
                }
                "sub_filter" => {
                    if let (Some(pat), Some(repl)) = (sub.args.first(), sub.args.get(1)) {
                        loc_sub_filter_rules.push(SubFilterRule {
                            pattern: pat.clone(),
                            replacement: repl.clone(),
                            case_insensitive: true,
                            once: loc_sub_filter_once,
                        });
                    }
                }
                "sub_filter_once" => {
                    if let Some(v) = sub.args.first() {
                        loc_sub_filter_once = !v.eq_ignore_ascii_case("off");
                        for rule in &mut loc_sub_filter_rules {
                            rule.once = loc_sub_filter_once;
                        }
                    }
                }
                "sub_filter_types" => {
                    loc_sub_filter_types.extend(sub.args.iter().cloned());
                }
                "fastcgi_param" => {
                    let param_name = sub.args.first().map_or("", String::as_str);
                    if is_standard_fastcgi_param(param_name) {
                        self.diag(
                            sub.line,
                            MigrationSeverity::Info,
                            "fastcgi_param",
                            format!(
                                "GateAegis FastCGI synthesizes standard CGI param '{param_name}' safely"
                            ),
                        );
                    } else {
                        self.diag(
                            sub.line,
                            MigrationSeverity::ManualActionRequired,
                            "fastcgi_param",
                            format!(
                                "custom `fastcgi_param {}` is not automatically forwarded; verify whether your backend depends on it",
                                sub.args.join(" ")
                            ),
                        );
                    }
                }
                "fastcgi_split_path_info" => {
                    self.diag(
                        sub.line,
                        MigrationSeverity::Warning,
                        "fastcgi_split_path_info",
                        format!(
                            "GateAegis FastCGI splits `.php` paths via `split_path_info = true`; verify custom regex `{}` matches `.php` semantics",
                            sub.args.join(" ")
                        ),
                    );
                }
                "root" => {
                    if let Some(r) = sub.args.first() {
                        loc_root = Some(PathBuf::from(r));
                        loc_alias = false;
                    }
                }
                "alias" => {
                    if let Some(a) = sub.args.first() {
                        loc_root = Some(PathBuf::from(a));
                        loc_alias = true;
                    }
                }
                "index" => {
                    if let Some(idx) = sub.args.first() {
                        loc_index.clone_from(idx);
                    }
                }
                "try_files" => {
                    loc_try_files.clone_from(&sub.args);
                }
                "rewrite" => {
                    if let Some(rw) = parse_nginx_rewrite(&sub.args) {
                        loc_rewrites.push(rw);
                    } else {
                        self.diag(
                            sub.line,
                            MigrationSeverity::ManualActionRequired,
                            "rewrite",
                            format!("could not parse rewrite `{}`", sub.args.join(" ")),
                        );
                    }
                }
                "add_header" => {
                    if let Some(h) = parse_nginx_add_header(&sub.args) {
                        loc_add_headers.push(h);
                    }
                }
                "add_trailer" => {
                    if let Some(h) = parse_nginx_add_header(&sub.args) {
                        loc_add_trailers.push(h);
                    }
                }
                "expires" => {
                    if let Some(exp) = sub.args.first().and_then(|s| parse_nginx_expires(s)) {
                        loc_expires = Some(exp);
                    }
                }
                "allow" => {
                    if let Some(cidr) = sub.args.first() {
                        loc_access_rules.push(IpAccessRule {
                            action: AccessAction::Allow,
                            cidr: cidr.clone(),
                        });
                    }
                }
                "deny" => {
                    if let Some(cidr) = sub.args.first() {
                        loc_access_rules.push(IpAccessRule {
                            action: AccessAction::Deny,
                            cidr: cidr.clone(),
                        });
                    }
                }
                "limit_except" => {
                    loc_allowed_methods.extend(sub.args.iter().map(|m| m.to_ascii_uppercase()));
                    if loc_allowed_methods.iter().any(|m| m == "GET")
                        && !loc_allowed_methods.iter().any(|m| m == "HEAD")
                    {
                        loc_allowed_methods.push("HEAD".to_string());
                    }
                    if let Some(inner) = &sub.block {
                        let only_deny_all = inner.len() == 1
                            && inner[0].name == "deny"
                            && inner[0].args.as_slice() == ["all"];
                        if !only_deny_all {
                            self.diag(
                                sub.line,
                                MigrationSeverity::ManualActionRequired,
                                "limit_except",
                                "`limit_except` contains conditional inner directives beyond `deny all`; review method-specific ACL/auth rules manually",
                            );
                        }
                    }
                }
                "limit_req" => {
                    for arg in &sub.args {
                        if let Some(z) = arg.strip_prefix("zone=") {
                            loc_rate_limit = Some(z.to_string());
                        }
                    }
                }
                "limit_conn" => {
                    if let (Some(zone), Some(max_str)) = (sub.args.first(), sub.args.get(1))
                        && let Ok(max_c) = max_str.parse::<usize>()
                        && max_c >= 1
                    {
                        let key = self
                            .conn_limit_zones
                            .get(zone)
                            .cloned()
                            .unwrap_or(RateLimitKey::ClientIp);
                        let cl_id = format!("{zone}_{max_c}");
                        self.conn_limits
                            .entry(cl_id.clone())
                            .or_insert_with(|| ConnLimitConfig {
                                max_concurrent: max_c,
                                key,
                                max_entries: 65_536,
                                status: 503,
                            });
                        loc_conn_limit = Some(cl_id);
                    }
                }
                "limit_rate" => {
                    if let Some(sz) = sub.args.first().and_then(|s| parse_nginx_size_bytes(s)) {
                        loc_limit_rate = (sz > 0).then_some(sz);
                    }
                }
                "limit_rate_after" => {
                    if let Some(sz) = sub.args.first().and_then(|s| parse_nginx_size_bytes(s)) {
                        loc_limit_rate_after = sz;
                    }
                }
                "error_page" => {
                    parse_nginx_error_page(&sub.args, &mut loc_error_pages);
                }
                "access_log" => {
                    if let Some(cfg) = parse_nginx_access_log(&sub.args) {
                        loc_access_log = Some(cfg);
                    }
                }
                "return" => {
                    if let Some(code_str) = sub.args.first()
                        && let Ok(code) = code_str.parse::<u16>()
                    {
                        loc_return = Some((code, sub.args.get(1).cloned().unwrap_or_default()));
                    }
                }
                "include" | "if" => {
                    self.diag(
                        sub.line,
                        MigrationSeverity::ManualActionRequired,
                        &sub.name,
                        format!(
                            "Nginx directive `{} {}` requires explicit migration review (use top-level `include = [...]` for TOML fragments or ProxyHandler::early_request_filter for conditional logic)",
                            sub.name,
                            sub.args.join(" ")
                        ),
                    );
                }
                other => {
                    self.diag(
                        sub.line,
                        MigrationSeverity::ManualActionRequired,
                        other,
                        format!(
                            "unsupported location directive '{other}' requires manual migration"
                        ),
                    );
                }
            }
        }

        // Nginx ACL inheritance (H10): location-level `allow`/`deny` directives REPLACE
        // server-level ACL rules; inherit parent rules ONLY when the location defines none.
        if loc_access_rules.is_empty() {
            loc_access_rules = defaults.access_rules.to_vec();
        }
        if loc_add_headers.is_empty() {
            loc_add_headers = defaults.add_headers.to_vec();
        }
        if loc_add_trailers.is_empty() {
            loc_add_trailers = defaults.add_trailers.to_vec();
        }
        let loc_auth_basic = match (&loc_auth_basic_realm, &loc_auth_basic_file) {
            (Some(realm), Some(file)) => Some(AuthBasicConfig {
                realm: realm.clone(),
                users: BTreeMap::new(),
                htpasswd_file: Some(file.clone()),
                user_header: None,
            }),
            (Some(realm), None) => {
                self.diag(
                    loc_auth_basic_line,
                    MigrationSeverity::ManualActionRequired,
                    "auth_basic",
                    format!(
                        "`auth_basic \"{realm}\"` is enabled without `auth_basic_user_file`; configure `auth_basic.htpasswd_file` or inline `users` before exposing this route"
                    ),
                );
                None
            }
            _ => None,
        };

        let mut strip_prefix = None;
        let action = if let Some((code, target)) = loc_return {
            Self::convert_return_action(code, &target)
        } else if let Some((url, pp_line)) = proxy_pass {
            if url.contains('$') {
                self.diag(
                    pp_line,
                    MigrationSeverity::ManualActionRequired,
                    "proxy_pass",
                    format!(
                        "`proxy_pass {url}` uses Nginx runtime variables; implement dynamic routing via a custom `ProxyHandler` (`early_request_filter` / `handle_request`)"
                    ),
                );
            }
            let (upstream_id, uri_tail) = self.resolve_proxy_pass(&url, pp_line);
            if let Some(tail) = uri_tail {
                if tail != "/" {
                    self.diag(
                        pp_line,
                        MigrationSeverity::ManualActionRequired,
                        "proxy_pass",
                        format!(
                            "`proxy_pass {url}` rewrites to non-root upstream path '{tail}'; configure `rewrites` or `ProxyHandler::early_request_filter` for custom path prefixing"
                        ),
                    );
                }
                let pfx_opt = path_prefix.as_ref().or(path_prefix_priority.as_ref());
                if let Some(pfx) = pfx_opt
                    && pfx != "/"
                {
                    strip_prefix = Some(pfx.trim_end_matches('/').to_string());
                    self.diag(
                        pp_line,
                        MigrationSeverity::Warning,
                        "proxy_pass",
                        format!(
                            "`proxy_pass {url}` includes a URI path/trailing slash; mapped to `strip_prefix = \"{}\"` — verify exact upstream path rewriting",
                            strip_prefix.as_deref().unwrap_or("")
                        ),
                    );
                }
            }
            let cache_ref = if let Some(c) = proxy_cache {
                if self.caches.contains_key(&c) {
                    Some(c)
                } else {
                    self.diag(
                        loc.line,
                        MigrationSeverity::ManualActionRequired,
                        "proxy_cache",
                        format!(
                            "`proxy_cache {c}` references unknown cache zone '{c}' (possibly defined in an included file); declare `[caches.{c}]` in gateaegis.toml"
                        ),
                    );
                    None
                }
            } else {
                None
            };
            RouteAction::Proxy {
                upstream: upstream_id,
                cache: cache_ref,
            }
        } else if let Some((ep, fcgi_line)) = fastcgi_pass {
            let fcgi_id = self.ensure_fastcgi_upstream(&ep, fcgi_line);
            let root = loc_root.unwrap_or_else(|| PathBuf::from("/var/www/html"));
            let fcgi_cache_ref = if let Some((c, c_line)) = loc_fastcgi_cache {
                if self.caches.contains_key(&c) {
                    Some(c)
                } else {
                    self.diag(
                        c_line,
                        MigrationSeverity::ManualActionRequired,
                        "fastcgi_cache",
                        format!(
                            "`fastcgi_cache {c}` references unknown cache zone '{c}'; declare `[caches.{c}]` in gateaegis.toml"
                        ),
                    );
                    None
                }
            } else {
                None
            };
            RouteAction::FastCgi {
                upstream: fcgi_id,
                root,
                index: fastcgi_index,
                split_path_info: true,
                verify_local_root: false,
                cache: fcgi_cache_ref,
            }
        } else if let Some((ep, gw_line)) = uwsgi_pass {
            if let Some(uwsgi_id) = self.ensure_uwsgi_upstream(&ep, gw_line) {
                let cache_ref = if let Some((c, c_line)) = loc_uwsgi_cache {
                    if self.caches.contains_key(&c) {
                        Some(c)
                    } else {
                        self.diag(
                            c_line,
                            MigrationSeverity::ManualActionRequired,
                            "uwsgi_cache",
                            format!(
                                "`uwsgi_cache {c}` references unknown cache zone '{c}'; declare `[caches.{c}]` in gateaegis.toml"
                            ),
                        );
                        None
                    }
                } else {
                    None
                };
                RouteAction::Uwsgi {
                    upstream: uwsgi_id,
                    modifier1: uwsgi_modifier1,
                    modifier2: uwsgi_modifier2,
                    params: uwsgi_params,
                    cache: cache_ref,
                }
            } else {
                RouteAction::Default
            }
        } else if let Some((ep, gw_line)) = scgi_pass {
            if let Some(scgi_id) = self.ensure_scgi_upstream(&ep, gw_line) {
                let cache_ref = if let Some((c, c_line)) = loc_scgi_cache {
                    if self.caches.contains_key(&c) {
                        Some(c)
                    } else {
                        self.diag(
                            c_line,
                            MigrationSeverity::ManualActionRequired,
                            "scgi_cache",
                            format!(
                                "`scgi_cache {c}` references unknown cache zone '{c}'; declare `[caches.{c}]` in gateaegis.toml"
                            ),
                        );
                        None
                    }
                } else {
                    None
                };
                RouteAction::Scgi {
                    upstream: scgi_id,
                    params: scgi_params,
                    cache: cache_ref,
                }
            } else {
                RouteAction::Default
            }
        } else if let Some((ep, gw_line)) = memcached_pass {
            if memcached_key_unsupported {
                RouteAction::Default
            } else if let Some(mc_id) = self.ensure_memcached_upstream(&ep, gw_line) {
                RouteAction::Memcached {
                    upstream: mc_id,
                    key_template: memcached_key.unwrap_or_else(|| "$request_uri".to_string()),
                    default_content_type: "application/octet-stream".to_string(),
                    gzip_flag: memcached_gzip_flag,
                }
            } else {
                RouteAction::Default
            }
        } else if let Some(root) = loc_root {
            RouteAction::StaticFiles {
                root,
                index: loc_index,
                precompressed: true,
                dynamic_compression: defaults.gzip,
                autoindex: loc_autoindex,
                mime_types: BTreeMap::new(),
                default_type: None,
            }
        } else {
            RouteAction::Default
        };

        let rl_ref = if let Some(id) = loc_rate_limit {
            if self.rate_limits.contains_key(&id) {
                Some(id)
            } else {
                self.diag(
                    loc.line,
                    MigrationSeverity::ManualActionRequired,
                    "limit_req",
                    format!(
                        "`limit_req zone={id}` references unknown rate-limit zone '{id}'; declare `[rate_limits.{id}]` in gateaegis.toml to preserve rate limiting"
                    ),
                );
                None
            }
        } else {
            None
        };
        self.push_routes(
            listener_ids,
            server_names,
            RouteConfig {
                id: None,
                listener: String::new(),
                host: String::new(),
                path_exact,
                path_prefix_priority,
                path_regex,
                path_regex_ci,
                path_prefix,
                path_suffix,
                strip_prefix,
                alias: loc_alias,
                try_files: loc_try_files,
                rewrites: loc_rewrites,
                propagate_pqc_headers: false,
                access_rules: loc_access_rules,
                allowed_methods: loc_allowed_methods,
                rate_limit: rl_ref,
                conn_limit: loc_conn_limit,
                limit_rate_bytes_per_sec: loc_limit_rate,
                limit_rate_after_bytes: loc_limit_rate_after,
                add_headers: loc_add_headers,
                add_trailers: loc_add_trailers,
                expires: loc_expires,
                proxy_set_headers: loc_proxy_set_headers,
                proxy_hide_headers: loc_proxy_hide_headers,
                proxy_redirect: loc_proxy_redirect,
                proxy_cookie_domain: loc_proxy_cookie_domain,
                proxy_cookie_path: loc_proxy_cookie_path,
                proxy_cookie_flags: loc_proxy_cookie_flags,
                error_pages: loc_error_pages,
                cache_rules: loc_cache_rules,
                auth_basic: loc_auth_basic,
                auth_request: None,
                auth_jwt: None,
                secure_link: None,
                signed_cookie: None,
                cors: None,
                media: crate::media::MediaStreamingConfig::default(),
                allowed_spiffe_trust_domains: Vec::new(),
                allowed_spiffe_ids: Vec::new(),
                compression: None,
                sub_filter: SubFilterConfig {
                    rules: loc_sub_filter_rules,
                    types: loc_sub_filter_types,
                    max_body_bytes: 4 * 1024 * 1024,
                },
                early_hints: Vec::new(),
                valid_referers: loc_valid_referers,
                mirror: loc_mirror,
                upstream_var: None,
                wasm_plugins: Vec::new(),
                response_header_timeout_ms: None,
                access_log: loc_access_log,
                action,
            },
        );
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_proxy_pass(&mut self, url: &str, line: usize) -> (String, Option<String>) {
        let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
            (UpstreamScheme::Https, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (UpstreamScheme::Http, r)
        } else {
            (UpstreamScheme::Http, url)
        };
        let (authority, uri_tail) = match rest.find('/') {
            Some(idx) => (&rest[..idx], Some(rest[idx..].to_string())),
            None => (rest, None),
        };

        if let Some(&existing_idx) = self.upstream_names.get(authority) {
            // Preserve `https://` scheme on named upstream clusters instead of silently
            // downgrading to plaintext HTTP (H10).
            if scheme == UpstreamScheme::Https
                && self.upstreams[existing_idx].scheme != UpstreamScheme::Https
            {
                let tls_id = format!("{authority}_https");
                if !self.upstream_names.contains_key(&tls_id) {
                    self.tls_profiles
                        .entry("upstream_compat".to_string())
                        .or_default();
                    let mut cloned = self.upstreams[existing_idx].clone();
                    cloned.id.clone_from(&tls_id);
                    cloned.scheme = UpstreamScheme::Https;
                    cloned.tls_profile = Some("upstream_compat".to_string());
                    cloned.sni_server_name = Some(authority.to_string());
                    let new_idx = self.upstreams.len();
                    self.upstreams.push(cloned);
                    self.upstream_names.insert(tls_id.clone(), new_idx);
                    self.diag(
                        line,
                        MigrationSeverity::ManualActionRequired,
                        "proxy_pass",
                        format!(
                            "HTTPS named upstream '{tls_id}' (cloned from `{authority}`) requires an explicit `trust_bundle` PEM path and verified `sni_server_name` in gateaegis.toml"
                        ),
                    );
                }
                return (tls_id, uri_tail);
            }
            return (authority.to_string(), uri_tail);
        }

        // Synthesize inline upstream for direct `proxy_pass http://127.0.0.1:8080` or
        // `https://[::1]:8443` (H-6: handle bracketed IPv6 properly).
        self.inline_upstream_counter += 1;
        let id = format!("inline_upstream_{}", self.inline_upstream_counter);
        let (host_only, has_port) = split_authority_host_port(authority);
        let addr = if has_port {
            authority.to_string()
        } else if scheme == UpstreamScheme::Https {
            format!("{authority}:443")
        } else {
            format!("{authority}:80")
        };

        let (tls_profile, sni_server_name) = if scheme == UpstreamScheme::Https {
            self.tls_profiles
                .entry("upstream_compat".to_string())
                .or_default();
            self.diag(
                line,
                MigrationSeverity::ManualActionRequired,
                "proxy_pass",
                format!(
                    "HTTPS upstream '{id}' requires an explicit `trust_bundle` PEM path in gateaegis.toml (Pure-Rust Policy B requires explicit trust anchors)"
                ),
            );
            (Some("upstream_compat".to_string()), Some(host_only))
        } else {
            (None, None)
        };

        let allowed_cidrs =
            self.collect_ssrf_allowlist_for_endpoints(line, "proxy_pass", &id, &[addr.as_str()]);

        let idx = self.upstreams.len();
        self.upstreams.push(UpstreamConfig {
            id: id.clone(),
            scheme,
            sni_server_name,
            tls_profile,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: false,
            allowed_cidrs,
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::ClientIp,
            http_version: UpstreamHttpVersion::Auto,
            http2: crate::config::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 15_000,
            stream_idle_timeout_ms: 60_000,
            max_connections_per_endpoint: 128,
            max_pending_requests: 256,
            retry: RetryPolicyConfig::default(),
            adaptive: crate::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 3,
            passive_eject_ms: 10_000,
            max_ejection_percent: 100,
            ejection_fail_closed: false,
            circuit_breaker: None,
            outlier_detection: None,
            dns_ttl_ms: 2_000,
            srv_service: None,
            dns_server: None,
            srv_refresh_secs: 30,
            sticky_cookie: None,
            proxy_protocol: None,
            allowed_spiffe_trust_domains: Vec::new(),
            allowed_spiffe_ids: Vec::new(),
            endpoints: vec![UpstreamEndpointConfig {
                addr,
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
        });
        self.upstream_names.insert(id.clone(), idx);
        (id, uri_tail)
    }

    fn ensure_fastcgi_upstream(&mut self, raw_ep: &str, line: usize) -> String {
        let normalized = if raw_ep.starts_with("unix:") || raw_ep.starts_with("tcp:") {
            raw_ep.to_string()
        } else {
            format!("tcp:{raw_ep}")
        };
        if let Some(existing) = self.fastcgi_by_endpoint.get(&normalized) {
            return existing.clone();
        }
        let id = format!("php_fpm_{}", self.fastcgi_upstreams.len() + 1);
        let allowed_cidrs = self.collect_ssrf_allowlist_for_endpoints(
            line,
            "fastcgi_pass",
            &id,
            &[normalized.as_str()],
        );
        self.fastcgi_upstreams.push(FastCgiUpstreamConfig {
            id: id.clone(),
            endpoint: normalized.clone(),
            allow_private_ips: false,
            allowed_cidrs,
            connect_timeout_ms: 2_000,
            response_timeout_ms: 30_000,
            max_connections: 64,
            keep_conn: true,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 64 * 1024 * 1024,
        });
        self.fastcgi_by_endpoint.insert(normalized, id.clone());
        id
    }

    fn unsupported_gateway_vars(&self, template: &str) -> Vec<String> {
        let mut unsupported = Vec::new();
        let bytes = template.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let Some(offset) = template[i..].find('$') else {
                break;
            };
            i += offset;
            let start = i + 1;
            let (var_name, end) = if bytes.get(start) == Some(&b'{') {
                if let Some(close) = template[start + 1..].find('}') {
                    (&template[start + 1..start + 1 + close], start + 2 + close)
                } else {
                    i = start;
                    continue;
                }
            } else {
                let mut e = start;
                while e < bytes.len() && (bytes[e].is_ascii_alphanumeric() || bytes[e] == b'_') {
                    e += 1;
                }
                (&template[start..e], e)
            };
            i = end;
            if var_name.is_empty() {
                continue;
            }
            let supported = matches!(
                var_name,
                "scheme"
                    | "host"
                    | "http_host"
                    | "remote_addr"
                    | "uri"
                    | "args"
                    | "query_string"
                    | "request_uri"
                    | "proxy_add_x_forwarded_for"
                    | "ssl_protocol"
                    | "tls_protocol"
                    | "ssl_cipher"
                    | "tls_cipher"
                    | "tls_kx"
                    | "tls_ja4"
                    | "ja4"
                    | "tls_client_spiffe_id"
                    | "ssl_client_spiffe_id"
                    | "spiffe_id"
            ) || var_name
                .strip_prefix("http_")
                .is_some_and(|s| !s.is_empty())
                || self.maps.contains_key(var_name)
                || self.geos.contains_key(var_name)
                || self.split_clients.contains_key(var_name);
            if !supported {
                let rendered = format!("${var_name}");
                if !unsupported.contains(&rendered) {
                    unsupported.push(rendered);
                }
            }
        }
        unsupported
    }

    fn normalize_gateway_endpoint(
        &mut self,
        directive: &str,
        raw_ep: &str,
        allowed_scheme: Option<&str>,
        line: usize,
    ) -> Option<String> {
        if raw_ep.starts_with("suwsgi://") {
            self.diag(
                line,
                MigrationSeverity::ManualActionRequired,
                directive,
                format!(
                    "`{directive} {raw_ep}` uses TLS-wrapped suwsgi://; GateAegis uWSGI upstreams speak plaintext TCP/UDS — route was not emitted as plaintext TCP; terminate TLS via an HTTPS proxy/tunnel or switch to local Unix socket"
                ),
            );
            return None;
        }
        if raw_ep.contains('$') {
            self.diag(
                line,
                MigrationSeverity::ManualActionRequired,
                directive,
                format!(
                    "`{directive} {raw_ep}` uses dynamic Nginx variable(s) that cannot be statically mapped to a gateway upstream; configure explicitly in gateaegis.toml"
                ),
            );
            return None;
        }
        let stripped = if let Some(scheme) = allowed_scheme
            && let Some(rest) = raw_ep.strip_prefix(scheme)
        {
            rest
        } else if raw_ep.contains("://") {
            self.diag(
                line,
                MigrationSeverity::ManualActionRequired,
                directive,
                format!(
                    "`{directive} {raw_ep}` uses an unsupported URL scheme for this gateway; configure an explicit tcp:<host:port> or unix:<path> endpoint manually"
                ),
            );
            return None;
        } else {
            raw_ep
        };

        if stripped.starts_with("unix:") || stripped.starts_with("pipe:") {
            if FastCgiEndpoint::parse(stripped).is_err() {
                self.diag(
                    line,
                    MigrationSeverity::ManualActionRequired,
                    directive,
                    format!(
                        "`{directive} {raw_ep}` is not a valid local socket/pipe endpoint; configure manually in gateaegis.toml"
                    ),
                );
                return None;
            }
            return Some(stripped.to_string());
        }

        let tcp_part = stripped.strip_prefix("tcp:").unwrap_or(stripped);
        if self.upstream_names.contains_key(tcp_part) {
            self.diag(
                line,
                MigrationSeverity::ManualActionRequired,
                directive,
                format!(
                    "`{directive} {raw_ep}` references named Nginx upstream `{tcp_part}`; gateway upstreams take a single `tcp:<host:port>` or `unix:<path>` endpoint — configure explicitly in gateaegis.toml"
                ),
            );
            return None;
        }
        let normalized = format!("tcp:{tcp_part}");
        if FastCgiEndpoint::parse(&normalized).is_err() {
            self.diag(
                line,
                MigrationSeverity::ManualActionRequired,
                directive,
                format!(
                    "`{directive} {raw_ep}` could not be parsed as a `host:port` gateway endpoint; configure explicitly in gateaegis.toml"
                ),
            );
            return None;
        }
        Some(normalized)
    }

    fn ensure_uwsgi_upstream(&mut self, raw_ep: &str, line: usize) -> Option<String> {
        let normalized =
            self.normalize_gateway_endpoint("uwsgi_pass", raw_ep, Some("uwsgi://"), line)?;
        if let Some(existing) = self.uwsgi_by_endpoint.get(&normalized) {
            return Some(existing.clone());
        }
        let id = format!("uwsgi_{}", self.uwsgi_upstreams.len() + 1);
        let allowed_cidrs = self.collect_ssrf_allowlist_for_endpoints(
            line,
            "uwsgi_pass",
            &id,
            &[normalized.as_str()],
        );
        self.uwsgi_upstreams.push(UwsgiUpstreamConfig {
            id: id.clone(),
            endpoint: normalized.clone(),
            allow_private_ips: false,
            allowed_cidrs,
            connect_timeout_ms: 2_000,
            response_timeout_ms: 30_000,
            max_connections: 64,
            max_response_header_bytes: 32_768,
            max_response_body_bytes: 64 * 1024 * 1024,
        });
        self.uwsgi_by_endpoint.insert(normalized, id.clone());
        Some(id)
    }

    fn ensure_scgi_upstream(&mut self, raw_ep: &str, line: usize) -> Option<String> {
        let normalized =
            self.normalize_gateway_endpoint("scgi_pass", raw_ep, Some("scgi://"), line)?;
        if let Some(existing) = self.scgi_by_endpoint.get(&normalized) {
            return Some(existing.clone());
        }
        let id = format!("scgi_{}", self.scgi_upstreams.len() + 1);
        let allowed_cidrs = self.collect_ssrf_allowlist_for_endpoints(
            line,
            "scgi_pass",
            &id,
            &[normalized.as_str()],
        );
        self.scgi_upstreams.push(ScgiUpstreamConfig {
            id: id.clone(),
            endpoint: normalized.clone(),
            allow_private_ips: false,
            allowed_cidrs,
            connect_timeout_ms: 2_000,
            response_timeout_ms: 30_000,
            max_connections: 64,
            max_response_header_bytes: 32_768,
            max_response_body_bytes: 64 * 1024 * 1024,
        });
        self.scgi_by_endpoint.insert(normalized, id.clone());
        Some(id)
    }

    fn ensure_memcached_upstream(&mut self, raw_ep: &str, line: usize) -> Option<String> {
        let normalized = self.normalize_gateway_endpoint("memcached_pass", raw_ep, None, line)?;
        if let Some(existing) = self.memcached_by_endpoint.get(&normalized) {
            return Some(existing.clone());
        }
        let id = format!("memcached_{}", self.memcached_upstreams.len() + 1);
        let allowed_cidrs = self.collect_ssrf_allowlist_for_endpoints(
            line,
            "memcached_pass",
            &id,
            &[normalized.as_str()],
        );
        self.memcached_upstreams.push(MemcachedUpstreamConfig {
            id: id.clone(),
            endpoint: normalized.clone(),
            allow_private_ips: false,
            allowed_cidrs,
            connect_timeout_ms: 2_000,
            response_timeout_ms: 30_000,
            max_connections: 64,
            keepalive: true,
            max_response_body_bytes: 16 * 1024 * 1024,
        });
        self.memcached_by_endpoint.insert(normalized, id.clone());
        Some(id)
    }

    /// Computes minimal exact-host `allowed_cidrs` (`/32` or `/128`) for literal non-global IP
    /// endpoints while ALWAYS keeping `allow_private_ips = false` (SSRF defense), and emits
    /// loud `Warning` diagnostics for private IP literals and hostnames.
    fn collect_ssrf_allowlist_for_endpoints(
        &mut self,
        line: usize,
        directive: &str,
        upstream_id: &str,
        endpoints: &[&str],
    ) -> Vec<String> {
        let mut allowed_cidrs = Vec::new();
        for raw in endpoints {
            if raw.starts_with("unix:") || raw.starts_with("pipe:") {
                continue;
            }
            let addr_str = raw.strip_prefix("tcp:").unwrap_or(raw);
            let parsed_ip = addr_str
                .parse::<SocketAddr>()
                .map(|sa| sa.ip())
                .or_else(|_| addr_str.parse::<IpAddr>())
                .or_else(|_| {
                    let (host_only, _) = split_authority_host_port(addr_str);
                    host_only.parse::<IpAddr>()
                });
            match parsed_ip {
                Ok(ip) => {
                    let canon = ip.to_canonical();
                    if !is_globally_routable_ip(canon) {
                        let cidr = match canon {
                            IpAddr::V4(v4) => format!("{v4}/32"),
                            IpAddr::V6(v6) => format!("{v6}/128"),
                        };
                        if !allowed_cidrs.contains(&cidr) {
                            allowed_cidrs.push(cidr.clone());
                            self.diag(
                                line,
                                MigrationSeverity::Warning,
                                directive,
                                format!(
                                    "upstream '{upstream_id}' references non-global IP '{canon}'; scoped to exact `allowed_cidrs` entry '{cidr}' while keeping `allow_private_ips = false` (SSRF defense)"
                                ),
                            );
                        }
                    }
                }
                Err(_) => {
                    self.diag(
                        line,
                        MigrationSeverity::Warning,
                        directive,
                        format!(
                            "upstream '{upstream_id}' targets hostname '{addr_str}' with `allow_private_ips = false`; if it resolves to private/internal IPs, add the narrowest required CIDRs to `allowed_cidrs`"
                        ),
                    );
                }
            }
        }
        allowed_cidrs
    }

    fn convert_stream_block(&mut self, stmts: &[Statement]) {
        // Pass 1: stream upstreams.
        for stmt in stmts {
            if stmt.name == "upstream" {
                self.convert_stream_upstream(stmt);
            }
        }
        // Pass 2: stream server blocks.
        for stmt in stmts {
            match stmt.name.as_str() {
                "upstream" => {}
                "server" => {
                    if let Some(block) = &stmt.block {
                        self.convert_stream_server_block(block, stmt.line);
                    }
                }
                other => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::ManualActionRequired,
                        other,
                        format!(
                            "unsupported Nginx stream directive '{other}' requires manual review"
                        ),
                    );
                }
            }
        }
    }

    fn convert_stream_upstream(&mut self, stmt: &Statement) {
        let Some(name) = stmt.args.first().cloned() else {
            self.diag(
                stmt.line,
                MigrationSeverity::Warning,
                "upstream",
                "stream `upstream` block missing name; skipped",
            );
            return;
        };
        let Some(block) = &stmt.block else {
            return;
        };
        let mut lb_policy = LbPolicyKind::WeightedRr;
        let mut endpoints = Vec::new();
        for item in block {
            match item.name.as_str() {
                "least_conn" => lb_policy = LbPolicyKind::P2cLeastRequests,
                "least_time" => lb_policy = LbPolicyKind::PeakEwma,
                "hash" => lb_policy = LbPolicyKind::ConsistentHash,
                "server" => {
                    let Some(addr) = item.args.first().cloned() else {
                        continue;
                    };
                    let mut weight = 1u32;
                    let mut backup = false;
                    let mut down = false;
                    for flag in item.args.iter().skip(1) {
                        if let Some(w) = flag.strip_prefix("weight=")
                            && let Ok(parsed) = w.parse::<u32>()
                            && parsed >= 1
                        {
                            weight = parsed;
                        } else if flag == "backup" {
                            backup = true;
                        } else if flag == "down" {
                            down = true;
                        }
                    }
                    endpoints.push(UpstreamEndpointConfig {
                        addr,
                        weight,
                        backup,
                        down,
                        slow_start_ms: 0,
                    });
                }
                other => {
                    self.diag(
                        item.line,
                        MigrationSeverity::Warning,
                        other,
                        format!(
                            "stream upstream '{name}' directive '{other}' is not mapped automatically"
                        ),
                    );
                }
            }
        }
        if endpoints.is_empty() {
            self.diag(
                stmt.line,
                MigrationSeverity::Warning,
                "upstream",
                format!("stream upstream '{name}' had no `server` entries; skipped"),
            );
            return;
        }
        let ep_strs: Vec<&str> = endpoints.iter().map(|e| e.addr.as_str()).collect();
        let allowed_cidrs = self.collect_ssrf_allowlist_for_endpoints(
            stmt.line,
            "stream.upstream",
            &name,
            &ep_strs,
        );
        let idx = self.stream_upstreams.len();
        self.stream_upstreams.push(StreamUpstreamConfig {
            id: name.clone(),
            lb_policy,
            allow_private_ips: false,
            allowed_cidrs,
            connect_timeout_ms: 2_000,
            idle_timeout_ms: 60_000,
            proxy_protocol: None,
            passive_unhealthy_threshold: 3,
            passive_eject_ms: 10_000,
            endpoints,
        });
        self.stream_upstream_names.insert(name, idx);
    }

    #[allow(clippy::too_many_lines)]
    fn convert_stream_server_block(&mut self, stmts: &[Statement], server_line: usize) {
        let mut listens: Vec<(SocketAddr, StreamProtocol, bool, bool, SocketOptionsConfig)> =
            Vec::new();
        let mut proxy_pass: Option<(String, usize)> = None;
        let mut ssl_preread = false;
        let mut outbound_pp = false;
        let mut ssl_cert: Option<PathBuf> = None;
        let mut ssl_key: Option<PathBuf> = None;
        let mut access_rules: Vec<IpAccessRule> = Vec::new();
        let mut connect_timeout_ms: Option<u64> = None;
        let mut idle_timeout_ms: Option<u64> = None;

        for stmt in stmts {
            match stmt.name.as_str() {
                "listen" => {
                    let is_udp = stmt.args.iter().skip(1).any(|f| f == "udp");
                    let is_ssl = stmt.args.iter().skip(1).any(|f| f == "ssl");
                    let is_pp = stmt.args.iter().skip(1).any(|f| f == "proxy_protocol");
                    if let Some(parsed) = parse_nginx_listen(&stmt.args) {
                        let proto = if is_udp {
                            StreamProtocol::Udp
                        } else {
                            StreamProtocol::Tcp
                        };
                        listens.push((parsed.addr, proto, is_ssl, is_pp, parsed.socket_options));
                    } else {
                        self.diag(
                            stmt.line,
                            MigrationSeverity::ManualActionRequired,
                            "listen",
                            format!(
                                "unrecognized stream `listen` directive: {}",
                                stmt.args.join(" ")
                            ),
                        );
                    }
                }
                "proxy_pass" => {
                    if let Some(target) = stmt.args.first() {
                        proxy_pass = Some((target.clone(), stmt.line));
                    }
                }
                "ssl_preread" => {
                    if stmt
                        .args
                        .first()
                        .is_some_and(|v| v.eq_ignore_ascii_case("on"))
                    {
                        ssl_preread = true;
                    }
                }
                "proxy_protocol" => {
                    if stmt
                        .args
                        .first()
                        .is_some_and(|v| v.eq_ignore_ascii_case("on"))
                    {
                        outbound_pp = true;
                    }
                }
                "ssl_certificate" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_cert = Some(PathBuf::from(p));
                    }
                }
                "ssl_certificate_key" => {
                    if let Some(p) = stmt.args.first() {
                        ssl_key = Some(PathBuf::from(p));
                    }
                }
                "allow" => {
                    if let Some(v) = stmt.args.first() {
                        access_rules.push(IpAccessRule {
                            action: AccessAction::Allow,
                            cidr: v.clone(),
                        });
                    }
                }
                "deny" => {
                    if let Some(v) = stmt.args.first() {
                        access_rules.push(IpAccessRule {
                            action: AccessAction::Deny,
                            cidr: v.clone(),
                        });
                    }
                }
                "proxy_connect_timeout" => {
                    if let Some(raw) = stmt.args.first()
                        && let Some(ms) = parse_nginx_duration_ms(raw)
                        && ms > 0
                    {
                        connect_timeout_ms = Some(ms);
                    }
                }
                "proxy_timeout" => {
                    if let Some(raw) = stmt.args.first()
                        && let Some(ms) = parse_nginx_duration_ms(raw)
                        && ms > 0
                    {
                        idle_timeout_ms = Some(ms);
                    }
                }
                other => {
                    self.diag(
                        stmt.line,
                        MigrationSeverity::Warning,
                        other,
                        format!("stream server directive '{other}' is not mapped automatically"),
                    );
                }
            }
        }

        if listens.is_empty() {
            self.diag(
                server_line,
                MigrationSeverity::Warning,
                "server",
                "stream `server` block has no `listen` directive; skipped",
            );
            return;
        }

        let upstream_id = if let Some((target, pp_line)) = proxy_pass {
            if let Some(&idx) = self.stream_upstream_names.get(&target) {
                let base = &self.stream_upstreams[idx];
                let desired_pp = outbound_pp.then_some(ProxyProtocolVersion::V2);
                let needs_clone = connect_timeout_ms
                    .is_some_and(|ms| ms != base.connect_timeout_ms)
                    || desired_pp != base.proxy_protocol;
                if needs_clone {
                    // Clone a per-server variant with a guaranteed-unique name so sibling `server`
                    // blocks never overwrite each other or collide with user-declared upstreams.
                    let variant_id = loop {
                        self.inline_upstream_counter += 1;
                        let candidate = format!("{target}_s{}", self.inline_upstream_counter);
                        if !self.stream_upstream_names.contains_key(&candidate) {
                            break candidate;
                        }
                    };
                    let mut cloned = base.clone();
                    cloned.id.clone_from(&variant_id);
                    if let Some(ms) = connect_timeout_ms {
                        cloned.connect_timeout_ms = ms;
                    }
                    cloned.proxy_protocol = desired_pp;
                    let new_idx = self.stream_upstreams.len();
                    self.stream_upstreams.push(cloned);
                    self.stream_upstream_names
                        .insert(variant_id.clone(), new_idx);
                    Some(variant_id)
                } else {
                    Some(target)
                }
            } else if target.contains('$') {
                self.diag(
                    pp_line,
                    MigrationSeverity::ManualActionRequired,
                    "proxy_pass",
                    format!(
                        "dynamic stream `proxy_pass {target}` uses Nginx variables; configure `[[stream_listeners.routes]]` with `sni`/`alpn` rules in gateaegis.toml"
                    ),
                );
                None
            } else {
                let id = loop {
                    self.inline_upstream_counter += 1;
                    let candidate = format!("stream_inline_{}", self.inline_upstream_counter);
                    if !self.stream_upstream_names.contains_key(&candidate) {
                        break candidate;
                    }
                };
                let allowed_cidrs = self.collect_ssrf_allowlist_for_endpoints(
                    pp_line,
                    "stream.proxy_pass",
                    &id,
                    &[target.as_str()],
                );
                let idx = self.stream_upstreams.len();
                self.stream_upstreams.push(StreamUpstreamConfig {
                    id: id.clone(),
                    lb_policy: LbPolicyKind::WeightedRr,
                    allow_private_ips: false,
                    allowed_cidrs,
                    connect_timeout_ms: connect_timeout_ms.unwrap_or(2_000),
                    idle_timeout_ms: idle_timeout_ms.unwrap_or(60_000),
                    proxy_protocol: outbound_pp.then_some(ProxyProtocolVersion::V2),
                    passive_unhealthy_threshold: 3,
                    passive_eject_ms: 10_000,
                    endpoints: vec![UpstreamEndpointConfig {
                        addr: target,
                        weight: 1,
                        backup: false,
                        down: false,
                        slow_start_ms: 0,
                    }],
                });
                self.stream_upstream_names.insert(id.clone(), idx);
                Some(id)
            }
        } else {
            self.diag(
                server_line,
                MigrationSeverity::ManualActionRequired,
                "server",
                "stream `server` block has no `proxy_pass` target",
            );
            None
        };

        let mut cert_ids = Vec::new();
        let mut tls_profile_name = None;
        if listens.iter().any(|(_, _, is_ssl, _, _)| *is_ssl) {
            let prof_name = "default_stream_tls".to_string();
            self.tls_profiles
                .entry(prof_name.clone())
                .or_insert_with(|| TlsPolicySpec {
                    policy: TlsProfileKind::Compatible,
                    min_version: MinTlsVersion::Tls13,
                    ..TlsPolicySpec::default()
                });
            tls_profile_name = Some(prof_name);
            if let (Some(cert), Some(key)) = (ssl_cert, ssl_key) {
                self.cert_counter += 1;
                let cid = format!("stream_cert_{}", self.cert_counter);
                self.certificates.push(CertificateConfig {
                    id: cid.clone(),
                    server_names: vec!["localhost".into()],
                    source: CertificateSource::Files {
                        certificate: cert,
                        private_key: key,
                        private_key_password_file: None,
                        ocsp_staple_file: None,
                    },
                });
                cert_ids.push(cid);
            }
        }

        for (addr, proto, is_ssl, is_pp, socket_options) in listens {
            self.stream_listener_counter += 1;
            let lid = format!(
                "stream_{}_{}",
                match proto {
                    StreamProtocol::Tcp => "tcp",
                    StreamProtocol::Udp => "udp",
                },
                self.stream_listener_counter
            );
            self.stream_listeners.push(StreamListenerConfig {
                id: lid,
                bind: addr,
                protocol: proto,
                upstream: upstream_id.clone(),
                tls_profile: if is_ssl && proto == StreamProtocol::Tcp {
                    tls_profile_name.clone()
                } else {
                    None
                },
                strict_sni: false,
                certificates: if is_ssl { cert_ids.clone() } else { Vec::new() },
                ssl_preread: ssl_preread && proto == StreamProtocol::Tcp && !is_ssl,
                proxy_protocol: is_pp && proto == StreamProtocol::Tcp,
                access_rules: access_rules.clone(),
                idle_timeout_ms,
                socket_options,
                ..StreamListenerConfig::default()
            });
        }
    }

    fn finish(self) -> (Config, Vec<MigrationDiagnostic>) {
        (
            Config {
                tls_profiles: self.tls_profiles,
                listeners: self.listeners,
                server: ServerConfigSection {
                    access_log: self.global_access_log,
                    ..ServerConfigSection::default()
                },
                certificates: self.certificates,
                upstreams: self.upstreams,
                fastcgi_upstreams: self.fastcgi_upstreams,
                uwsgi_upstreams: self.uwsgi_upstreams,
                scgi_upstreams: self.scgi_upstreams,
                memcached_upstreams: self.memcached_upstreams,
                caches: self.caches,
                rate_limits: self.rate_limits,
                conn_limits: self.conn_limits,
                maps: self.maps,
                geos: self.geos,
                split_clients: self.split_clients,
                routes: self.routes,
                stream_upstreams: self.stream_upstreams,
                stream_listeners: self.stream_listeners,
                ..Config::default()
            },
            self.diagnostics,
        )
    }
}

struct ServerLocationDefaults<'a> {
    root: Option<&'a PathBuf>,
    index: &'a str,
    gzip: bool,
    add_headers: &'a [AddHeaderConfig],
    add_trailers: &'a [AddHeaderConfig],
    access_rules: &'a [IpAccessRule],
    error_pages: &'a BTreeMap<String, ErrorPageTarget>,
    rewrites: &'a [RewriteRuleConfig],
    expires: Option<&'a ExpiresConfig>,
    access_log: Option<&'a AccessLogConfig>,
    auth_basic_realm: Option<&'a str>,
    auth_basic_file: Option<&'a PathBuf>,
}

fn parse_nginx_add_header(args: &[String]) -> Option<AddHeaderConfig> {
    if args.len() < 2 {
        return None;
    }
    let always = args
        .get(2)
        .is_some_and(|flag| flag.eq_ignore_ascii_case("always"));
    Some(AddHeaderConfig {
        name: args[0].clone(),
        value: args[1].clone(),
        always,
        overwrite: false,
    })
}

fn parse_nginx_duration_ms(raw: &str) -> Option<u64> {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(v) = lower.strip_suffix("ms") {
        return v.parse::<u64>().ok();
    }
    if let Some(v) = lower.strip_suffix('s') {
        return v.parse::<u64>().ok().map(|n| n.saturating_mul(1_000));
    }
    if let Some(v) = lower.strip_suffix('m') {
        return v.parse::<u64>().ok().map(|n| n.saturating_mul(60_000));
    }
    if let Some(v) = lower.strip_suffix('h') {
        return v.parse::<u64>().ok().map(|n| n.saturating_mul(3_600_000));
    }
    if let Some(v) = lower.strip_suffix('d') {
        return v.parse::<u64>().ok().map(|n| n.saturating_mul(86_400_000));
    }
    lower.parse::<u64>().ok().map(|n| n.saturating_mul(1_000))
}

fn parse_nginx_expires(raw: &str) -> Option<ExpiresConfig> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "off" => Some(ExpiresConfig::Off),
        "epoch" => Some(ExpiresConfig::Epoch),
        "max" => Some(ExpiresConfig::Max),
        _ => {
            let secs = if let Some(v) = lower.strip_suffix('d') {
                v.parse::<u64>().ok()?.saturating_mul(86_400)
            } else if let Some(v) = lower.strip_suffix('h') {
                v.parse::<u64>().ok()?.saturating_mul(3_600)
            } else if let Some(v) = lower.strip_suffix('m') {
                v.parse::<u64>().ok()?.saturating_mul(60)
            } else if let Some(v) = lower.strip_suffix('s') {
                v.parse::<u64>().ok()?
            } else {
                lower.parse::<u64>().ok()?
            };
            Some(ExpiresConfig::Seconds { seconds: secs })
        }
    }
}

fn parse_nginx_rewrite(args: &[String]) -> Option<RewriteRuleConfig> {
    if args.len() < 2 {
        return None;
    }
    let pattern = args[0].clone();
    compile_bounded_regex(&pattern, false).ok()?;
    let replacement = args[1].clone();
    let flag = match args.get(2).map(String::as_str) {
        Some("last") => RewriteFlag::Last,
        Some("redirect") => RewriteFlag::Redirect,
        Some("permanent") => RewriteFlag::Permanent,
        _ => RewriteFlag::Break,
    };
    Some(RewriteRuleConfig {
        pattern,
        replacement,
        flag,
    })
}

fn parse_nginx_error_page(args: &[String], out: &mut BTreeMap<String, ErrorPageTarget>) {
    if args.len() < 2 {
        return;
    }
    let Some(target_uri) = args.last() else {
        return;
    };
    if !target_uri.starts_with('/') {
        return;
    }
    let mut codes = Vec::new();
    let mut status_override = None;
    for arg in &args[..args.len() - 1] {
        if let Some(ov) = arg.strip_prefix('=') {
            if let Ok(c) = ov.parse::<u16>() {
                status_override = Some(c);
            }
        } else if let Ok(c) = arg.parse::<u16>()
            && (400..=599).contains(&c)
        {
            codes.push(c);
        }
    }
    for code in codes {
        out.insert(
            code.to_string(),
            ErrorPageTarget::InternalUri {
                uri: target_uri.clone(),
                status_override,
            },
        );
    }
}

fn parse_nginx_access_log(args: &[String]) -> Option<AccessLogConfig> {
    let first = args.first()?;
    if first.eq_ignore_ascii_case("off") {
        return Some(AccessLogConfig {
            enabled: false,
            ..AccessLogConfig::default()
        });
    }
    let sink = if first == "/dev/stdout" || first == "stdout" {
        AccessLogSink::Stdout
    } else {
        AccessLogSink::File {
            path: PathBuf::from(first),
            max_bytes: None,
            max_backups: 5,
        }
    };
    let format = match args.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("json") => AccessLogFormat::Json,
        _ => AccessLogFormat::Combined,
    };
    Some(AccessLogConfig {
        enabled: true,
        format,
        sink,
        min_status: None,
        exclude_paths: Vec::new(),
        redact_path: false,
    })
}

struct ParsedNginxListen {
    addr: SocketAddr,
    protocol: ListenerProtocol,
    is_quic: bool,
    proxy_protocol: bool,
    unix_bind: Option<PathBuf>,
    socket_options: SocketOptionsConfig,
}

fn parse_nginx_listen(args: &[String]) -> Option<ParsedNginxListen> {
    let first = args.first()?;
    let mut is_ssl = false;
    let mut is_quic = false;
    let mut proxy_protocol = false;
    let mut socket_options = SocketOptionsConfig::default();

    for flag in args.iter().skip(1) {
        match flag.as_str() {
            "ssl" => is_ssl = true,
            "quic" | "http3" => {
                is_quic = true;
                is_ssl = true;
            }
            "proxy_protocol" => proxy_protocol = true,
            "reuseport" => socket_options.reuseport = true,
            other => {
                if let Some(b) = other.strip_prefix("backlog=")
                    && let Ok(v) = b.parse::<u32>()
                    && v >= 1
                {
                    socket_options.backlog = Some(v);
                } else if let Some(fo) = other.strip_prefix("fastopen=")
                    && let Ok(v) = fo.parse::<u32>()
                {
                    socket_options.tcp_fastopen = Some(v);
                } else if let Some(v6) = other.strip_prefix("ipv6only=") {
                    socket_options.ipv6_only = Some(v6.eq_ignore_ascii_case("on"));
                } else if other == "so_keepalive=on" {
                    socket_options.tcp_keepalive_secs = Some(60);
                }
            }
        }
    }

    let protocol = if is_ssl || is_quic {
        ListenerProtocol::Https
    } else {
        ListenerProtocol::Http
    };

    if let Some(unix_path) = first.strip_prefix("unix:") {
        if unix_path.is_empty() {
            return None;
        }
        return Some(ParsedNginxListen {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            protocol,
            is_quic: false,
            proxy_protocol,
            unix_bind: Some(PathBuf::from(unix_path)),
            socket_options,
        });
    }

    let addr = if let Ok(sa) = first.parse::<SocketAddr>() {
        sa
    } else if let Ok(port) = first.parse::<u16>() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    } else if let Some(port_str) = first.strip_prefix("*:") {
        let port = port_str.parse::<u16>().ok()?;
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    } else if let Ok(ip) = first.parse::<IpAddr>() {
        SocketAddr::new(ip, if is_ssl { 443 } else { 80 })
    } else {
        let port_str = first.strip_prefix("[::]:")?;
        let port = port_str.parse::<u16>().ok()?;
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    };
    Some(ParsedNginxListen {
        addr,
        protocol,
        is_quic,
        proxy_protocol,
        unix_bind: None,
        socket_options,
    })
}

fn is_standard_fastcgi_param(name: &str) -> bool {
    matches!(
        name,
        "SCRIPT_FILENAME"
            | "SCRIPT_NAME"
            | "PATH_INFO"
            | "DOCUMENT_ROOT"
            | "DOCUMENT_URI"
            | "QUERY_STRING"
            | "REQUEST_METHOD"
            | "CONTENT_TYPE"
            | "CONTENT_LENGTH"
            | "REQUEST_URI"
            | "SERVER_PROTOCOL"
            | "GATEWAY_INTERFACE"
            | "SERVER_SOFTWARE"
            | "REMOTE_ADDR"
            | "REMOTE_PORT"
            | "SERVER_ADDR"
            | "SERVER_PORT"
            | "SERVER_NAME"
            | "HTTPS"
    )
}

fn is_same_host_https_redirect(target: &str) -> bool {
    matches!(
        target.trim(),
        "https://$host$request_uri"
            | "https://$server_name$request_uri"
            | "https://$http_host$request_uri"
    )
}

fn split_authority_host_port(authority: &str) -> (String, bool) {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((v6, after)) = rest.split_once(']')
    {
        return (v6.to_string(), after.starts_with(':'));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            (h.to_string(), true)
        }
        _ => (authority.to_string(), false),
    }
}

fn parse_nginx_size_bytes(raw: &str) -> Option<u64> {
    let lower = raw.to_ascii_lowercase();
    if let Some(n) = lower.strip_suffix('g') {
        n.parse::<u64>()
            .ok()
            .map(|v| v.saturating_mul(1024 * 1024 * 1024))
    } else if let Some(n) = lower.strip_suffix('m') {
        n.parse::<u64>().ok().map(|v| v.saturating_mul(1024 * 1024))
    } else if let Some(n) = lower.strip_suffix('k') {
        n.parse::<u64>().ok().map(|v| v.saturating_mul(1024))
    } else {
        lower.parse::<u64>().ok()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn migration_depth_is_bounded_and_preserves_directive_lines() {
        let blocks = |n| format!("{}{}", "http {\n".repeat(n), "}".repeat(n));
        assert!(migrate_nginx_conf(&blocks(MAX_NGINX_BLOCK_DEPTH)).is_ok());
        assert!(
            matches!(migrate_nginx_conf(&blocks(MAX_NGINX_BLOCK_DEPTH+1)), Err(Error::ConfigParse(e)) if e.contains("depth") && e.ends_with("129"))
        );
        assert!(
            matches!(migrate_nginx_conf("server {\nreturn 200 }"), Err(Error::ConfigParse(e)) if e.contains("missing ';'") && e.ends_with('2'))
        );
    }

    #[test]
    fn proxy_buffering_requires_manual_review_with_sse_and_inference_guidance() {
        let report = migrate_nginx_conf(
            r"
http {
    proxy_buffering off;
    server {
        listen 80;
        proxy_request_buffering on;
        location /v1/chat/completions {
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:8000;
        }
    }
}",
        )
        .expect("migrate inference location");
        let buffering: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|item| item.directive.ends_with("buffering"))
            .collect();
        assert_eq!(buffering.len(), 4);
        for item in buffering {
            assert_eq!(item.severity, MigrationSeverity::ManualActionRequired);
            assert!(!item.message.contains('+'));
            assert!(
                item.message
                    .contains("[server.inference.routes.<route-id>]")
            );
            if item.directive == "proxy_buffering" {
                assert!(item.message.contains("text/event-stream"));
                assert!(item.message.contains("before EOF"));
            } else {
                assert!(item.message.contains("max_body_bytes"));
            }
        }
        assert!(report.config.server.inference.is_none());
    }

    #[test]
    fn standalone_route_fanout_preserves_order_and_inheritance() {
        let cfg = migrate_nginx_conf(
            r#"server {
            listen 81; listen 82; server_name a.test b.test;
            add_header X-Test "two words"; location /x { return 200 ok; }
            return 404;
        }"#,
        )
        .expect("migrate")
        .config;
        assert_eq!(cfg.routes.len(), 8);
        for (i, route) in cfg.routes.iter().enumerate() {
            assert_eq!(route.host, ["a.test", "b.test"][i % 2]);
            assert_eq!(route.listener, cfg.listeners[(i / 2) % 2].id);
            assert_eq!(route.add_headers[0].value, "two words");
            assert_eq!(
                route.path_prefix.as_deref(),
                Some(if i < 4 { "/x" } else { "/" })
            );
        }
    }

    #[test]
    fn migrates_wordpress_and_spa_api_nginx_conf_with_loud_diagnostics() {
        let nginx_conf = r"
http {
    proxy_cache_path /var/cache/nginx keys_zone=edge_cache:10m max_size=2g;
    limit_req_zone $binary_remote_addr zone=api_rl:10m rate=20r/s;

    upstream backend_api {
        least_conn;
        server 10.0.0.10:8080 weight=3;
        server 10.0.0.11:8080 weight=1;
    }

    server {
        listen 80;
        server_name example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl http2;
        listen 443 quic;
        server_name example.com;
        ssl_certificate /etc/ssl/example.pem;
        ssl_certificate_key /etc/ssl/example.key;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        root /srv/www;
        index index.html;

        location /api/ {
            limit_req zone=api_rl;
            proxy_cache edge_cache;
            proxy_pass http://backend_api/;
        }

        location ~ \.php$ {
            fastcgi_pass 127.0.0.1:9000;
            fastcgi_index index.php;
        }

        location / {
            try_files $uri $uri/ /index.html;
        }
    }
}
";
        let report = migrate_nginx_conf(nginx_conf).expect("migrate");
        assert!(report.config.validate().is_ok());
        assert_eq!(report.config.listeners.len(), 2);
        let https_l = report
            .config
            .listeners
            .iter()
            .find(|l| l.protocol == ListenerProtocol::Https)
            .expect("https");
        assert!(https_l.enable_http3);
        assert_eq!(report.config.upstreams.len(), 1);
        assert_eq!(
            report.config.upstreams[0].lb_policy,
            LbPolicyKind::P2cLeastRequests
        );
        assert_eq!(report.config.fastcgi_upstreams.len(), 1);
        assert!(report.config.caches.contains_key("edge_cache"));
        assert!(report.config.rate_limits.contains_key("api_rl"));
        // `try_files` and `location ~ \.php$` now migrate natively 1:1 into GateAegis routes!
        assert!(
            report
                .config
                .routes
                .iter()
                .any(|r| r.try_files == vec!["$uri", "$uri/", "/index.html"])
        );
        assert!(
            report
                .config
                .routes
                .iter()
                .any(|r| r.path_regex.as_deref() == Some(r"\.php$"))
        );
        // WordPress + SPA + API nginx.conf now migrates 100% natively with zero manual actions!
        assert!(!report.has_manual_actions());
        // Legacy `TLSv1.1` MUST still emit a loud Warning when dropped!
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.directive == "ssl_protocols" && d.message.contains("TLSv1.1"))
        );
        // Output TOML parses back cleanly as valid GateAegis config.
        assert!(Config::from_toml_str(&report.toml).is_ok());
    }
}
