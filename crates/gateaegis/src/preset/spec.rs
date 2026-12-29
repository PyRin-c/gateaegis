//! Translate validated operator inputs into the existing configuration and policy schemas.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use gateaegis_core::aegis_guard::PolicyMode;
use gateaegis_core::auth::{AuthJwtConfig, JwtAlgorithm};
use gateaegis_core::config::Config;
use gateaegis_core::http_sec::{IpNet, validate_and_normalize_path};
use gateaegis_core::inference::{Api, Budget, Tenant};
use gateaegis_core::router::RouteTable;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Preset, Result, failure};

const MAX_SPEC_BYTES: u64 = 256 * 1024;
const CHAT_PATH: &str = "/v1/chat/completions";
const TENANT_HEADER: &str = "x-verified-tenant";
const MAX_LEEWAY_SECS: u64 = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spec {
    scope: Scope,
    server: Option<Server>,
    upstream: Option<Upstream>,
    jwt: Option<Jwt>,
    inference: Option<Inference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    host: String,
    #[serde(default = "default_listener")]
    listener: String,
    path_prefix: Option<String>,
    #[serde(default)]
    client_cidrs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    #[serde(default = "default_bind")]
    bind: SocketAddr,
    certificate: PathBuf,
    private_key: PathBuf,
    private_key_password_file: Option<PathBuf>,
    security_log: PathBuf,
    client_ca: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    audit_key_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    address: SocketAddr,
    server_name: String,
    trust_bundle: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jwt {
    jwks_file: PathBuf,
    issuer: String,
    audience: String,
    algorithm: JwtAlgorithm,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inference {
    #[serde(default)]
    limits: InferenceLimits,
    tenants: BTreeMap<String, Tenant>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_field_names)] // Match the admission configuration field names.
struct InferenceLimits {
    max_in_flight: usize,
    max_pending: usize,
    max_body_bytes: usize,
    max_input_tokens: u64,
    max_output_tokens: u64,
}

impl Default for InferenceLimits {
    fn default() -> Self {
        Self {
            max_in_flight: 32,
            max_pending: 16,
            max_body_bytes: 256 * 1024,
            max_input_tokens: 8192,
            max_output_tokens: 2048,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Target<'a> {
    listener: &'a str,
    host: &'a str,
    path: &'a str,
    path_match: &'static str,
    generation_bind: Option<SocketAddr>,
}

impl Spec {
    pub(super) fn load(path: &Path, preset: Preset) -> Result<Self> {
        let file = File::open(path).map_err(|_| input("spec_unreadable"))?;
        if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
            return Err(input("spec_not_regular_file"));
        }
        let mut text = String::new();
        file.take(MAX_SPEC_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|_| input("spec_unreadable"))?;
        if text.len() as u64 > MAX_SPEC_BYTES {
            return Err(input("spec_too_large"));
        }
        let mut spec: Self =
            toml::from_str(&text).map_err(|_| input("spec_invalid_toml_or_schema"))?;
        spec.scope.host = dns_name(&spec.scope.host, "scope_host_invalid")?;
        if let Some(upstream) = &mut spec.upstream {
            upstream.server_name = dns_name(&upstream.server_name, "upstream_server_name_invalid")?;
        }
        spec.validate(preset)?;
        Ok(spec)
    }

    fn validate(&self, preset: Preset) -> Result<()> {
        let scope = &self.scope;
        if scope.listener.is_empty()
            || scope.listener.len() > 64
            || !scope
                .listener
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(input("scope_listener_invalid"));
        }
        if let Some(prefix) = &scope.path_prefix {
            if preset == Preset::Inference {
                return Err(input("inference_scope_requires_chat_endpoint"));
            }
            if prefix.len() > 256
                || prefix.contains(['?', '#'])
                || !validate_and_normalize_path(prefix).is_ok_and(|path| path == *prefix)
            {
                return Err(input("scope_path_prefix_invalid"));
            }
        }
        if preset.mtls() && scope.client_cidrs.is_empty() {
            return Err(input("scope_client_cidrs_required"));
        }
        validate_networks(&scope.client_cidrs)?;
        if let Some(server) = &self.server {
            server.validate(preset)?;
        }
        if let Some(upstream) = &self.upstream {
            upstream.validate()?;
        }
        if let Some(jwt) = &self.jwt {
            if !preset.jwt() {
                return Err(input("jwt_not_used_by_preset"));
            }
            jwt.validate()?;
        }
        if let Some(inference) = &self.inference {
            if preset != Preset::Inference {
                return Err(input("inference_not_used_by_preset"));
            }
            inference.validate()?;
        }
        Ok(())
    }

    pub(super) fn target(&self, preset: Preset) -> Target<'_> {
        let exact = preset == Preset::Inference;
        Target {
            listener: &self.scope.listener,
            host: &self.scope.host,
            path: if exact {
                CHAT_PATH
            } else {
                self.scope.path_prefix.as_deref().unwrap_or("/")
            },
            path_match: if exact { "exact" } else { "prefix" },
            generation_bind: self.server.as_ref().map(|server| server.bind),
        }
    }

    pub(super) fn print_target(&self, preset: Preset) {
        let target = self.target(preset);
        println!(
            "Preset {preset}  listener={}  host={}  {}={}",
            target.listener, target.host, target.path_match, target.path
        );
        if let Some(bind) = target.generation_bind {
            println!("Generation bind: {bind}");
        }
    }

    pub(super) fn policy(&self, preset: Preset, mode: PolicyMode) -> Result<String> {
        let target = self.target(preset);
        let mut scope = json!({
            "listener": target.listener, "host": target.host, "min_tls_version": preset.tls(),
            "require_verified_https": true, "require_path_masking": true,
        });
        scope[path_key(preset)] = json!(target.path);
        if preset.mtls() {
            scope["require_mtls"] = json!(true);
        }
        if preset.jwt() {
            scope["required_auth"] = json!("jwt");
        }
        if !self.scope.client_cidrs.is_empty() {
            scope["allowed_client_cidrs"] = json!(self.scope.client_cidrs);
            scope["trusted_proxy_cidrs"] = json!([]);
        }
        toml_text(&json!({
            "version": 1, "mode": mode, "require_security_log": true,
            "require_audit_log": preset == Preset::Strict, "scopes": [scope],
        }))
    }

    pub(super) fn server(&self, preset: Preset) -> Result<String> {
        let server = self
            .server
            .as_ref()
            .ok_or_else(|| input("server_inputs_required"))?;
        let origin = self
            .upstream
            .as_ref()
            .ok_or_else(|| input("upstream_inputs_required"))?;
        let target = self.target(preset);
        let mut listener = json!({
            "id": target.listener, "bind": server.bind, "protocol": "https", "tls_profile": "edge",
            "strict_sni": true, "certificates": ["edge"],
        });
        let mut logging = json!({
            "security_log": {"path": server.security_log},
            "access_log": {"redact_path": true},
        });
        let mut source = json!({
            "type": "files", "certificate": server.certificate, "private_key": server.private_key,
        });
        if let Some(path) = &server.private_key_password_file {
            source["private_key_password_file"] = json!(path);
        }
        if let Some(path) = &server.client_ca {
            listener["client_auth_trust_bundle"] = json!(path);
        }
        if let (Some(path), Some(key_file)) = (&server.audit_log, &server.audit_key_file) {
            logging["audit_log"] = json!({"path": path, "key_file": key_file});
        }

        let mut route = json!({
            "id": "application", "listener": target.listener, "host": target.host,
            "action": {"type": "proxy", "upstream": "application"},
        });
        route[path_key(preset)] = json!(target.path);
        if !self.scope.client_cidrs.is_empty() {
            let mut rules: Vec<_> = self
                .scope
                .client_cidrs
                .iter()
                .map(|cidr| json!({"action": "allow", "cidr": cidr}))
                .collect();
            rules.push(json!({"action": "deny", "cidr": "all"}));
            route["access_rules"] = json!(rules);
        }
        if preset.jwt() {
            let jwt = self
                .jwt
                .as_ref()
                .ok_or_else(|| input("jwt_inputs_required"))?;
            route["auth_jwt"] = jwt.config(preset);
        }
        if preset == Preset::Inference {
            let inference = self
                .inference
                .as_ref()
                .ok_or_else(|| input("inference_inputs_required"))?;
            route["allowed_methods"] = json!(["POST"]);
            logging["inference"] = inference.config();
        }
        let host = origin.address.ip().to_canonical();
        let mut upstream = json!({
            "id": "application", "scheme": "https", "tls_profile": "edge",
            "sni_server_name": origin.server_name,
            "trust_bundle": origin.trust_bundle, "endpoints": [{"addr": origin.address}],
            "allowed_cidrs": [host.to_string()], "retry": {"max_retries": 0},
        });
        if preset == Preset::Inference {
            upstream["response_header_timeout_ms"] = json!(15_000);
            upstream["stream_idle_timeout_ms"] = json!(30_000);
        }
        toml_text(&json!({
            "server": logging,
            "tls_profiles": {"edge": {"policy": "compatible", "min_version": preset.tls()}},
            "listeners": [listener],
            "certificates": [{"id": "edge", "server_names": [target.host], "source": source}],
            "upstreams": [upstream],
            "routes": [route],
        }))
    }

    pub(super) fn findings(&self, preset: Preset, config: &Config) -> Result<Vec<&'static str>> {
        if preset != Preset::Inference {
            return Ok(Vec::new());
        }
        let expected = self
            .inference
            .as_ref()
            .ok_or_else(|| input("inference_inputs_required"))?;
        let Some(inference) = &config.server.inference else {
            return Ok(vec!["inference_admission_required"]);
        };
        let table = RouteTable::compile(&config.routes);
        let Some(route) = table.match_request(&self.scope.listener, &self.scope.host, CHAT_PATH)
        else {
            return Ok(vec!["inference_effective_route_missing"]);
        };
        let Some(profile) = inference.routes.get(route.id) else {
            return Ok(vec!["inference_effective_route_unprotected"]);
        };
        let mut findings = Vec::new();
        // Match a declarative ID, excluding anonymous routes with coincident synthesized IDs.
        let jwt = config
            .routes
            .iter()
            .find(|item| item.id.as_deref() == Some(route.id))
            .and_then(|item| item.auth_jwt.as_ref());
        if !profile
            .tenant_header
            .as_deref()
            .is_some_and(|header| header.eq_ignore_ascii_case(TENANT_HEADER))
            || profile.fixed_tenant.is_some()
            || !jwt.is_some_and(|jwt| tenant_jwt(jwt, self.jwt.as_ref()))
        {
            findings.push("inference_verified_tenant_required");
        }
        let limits = &expected.limits;
        if profile.api != Api::Chat
            || profile.max_choices > 1
            || profile.max_body_bytes > limits.max_body_bytes
            || profile.max_input_tokens > limits.max_input_tokens
            || profile.max_output_tokens > limits.max_output_tokens
            || inference.max_in_flight > limits.max_in_flight
            || inference.max_pending > limits.max_pending
        {
            findings.push("inference_generation_or_admission_limit_exceeded");
        }
        if !inference.tenants.iter().all(|(subject, tenant)| {
            expected.tenants.get(subject).is_some_and(|approved| {
                tenant
                    .models
                    .iter()
                    .all(|model| approved.models.contains(model))
                    && within_budget(&tenant.budget, &approved.budget)
            })
        }) {
            findings.push("inference_entitlement_or_budget_exceeded");
        }
        Ok(findings)
    }
}

impl Server {
    fn validate(&self, preset: Preset) -> Result<()> {
        if self.client_ca.is_none() && preset.mtls() {
            return Err(input("server_client_ca_required"));
        }
        if self.client_ca.is_some() && !preset.mtls() {
            return Err(input("server_client_ca_not_used_by_preset"));
        }
        if self.audit_log.is_some() != self.audit_key_file.is_some()
            || (preset == Preset::Strict && self.audit_log.is_none())
        {
            return Err(input("server_audit_log_and_key_required"));
        }
        for path in [
            Some(&self.certificate),
            Some(&self.private_key),
            Some(&self.security_log),
            self.private_key_password_file.as_ref(),
            self.client_ca.as_ref(),
            self.audit_log.as_ref(),
            self.audit_key_file.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            absolute_file(path)?;
        }
        Ok(())
    }
}

impl Upstream {
    fn validate(&self) -> Result<()> {
        let ip = self.address.ip().to_canonical();
        if self.address.port() == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
        {
            return Err(input("upstream_address_invalid"));
        }
        absolute_file(&self.trust_bundle)
    }
}

impl Jwt {
    fn validate(&self) -> Result<()> {
        if !asymmetric(self.algorithm) {
            return Err(input("jwt_asymmetric_algorithm_required"));
        }
        let issuer = self
            .issuer
            .parse::<http::Uri>()
            .map_err(|_| input("jwt_issuer_invalid"))?;
        if issuer.scheme_str() != Some("https")
            || issuer.authority().is_none_or(|a| a.as_str().contains('@'))
            || issuer.query().is_some()
            || self.issuer.contains('#')
            || self.issuer.len() > 512
        {
            return Err(input("jwt_issuer_invalid"));
        }
        if self.audience.trim().is_empty()
            || self.audience.len() > 256
            || self.audience.chars().any(char::is_control)
        {
            return Err(input("jwt_audience_invalid"));
        }
        absolute_file(&self.jwks_file)
    }

    fn config(&self, preset: Preset) -> Value {
        let mut result = json!({
            "jwks_file": self.jwks_file, "allowed_algorithms": [self.algorithm],
            "issuer": self.issuer, "audience": self.audience, "allow_no_exp": false,
            "leeway_secs": MAX_LEEWAY_SECS,
        });
        if preset == Preset::Inference {
            result["forward_claims"] = json!({"sub": TENANT_HEADER});
        }
        result
    }
}

impl Inference {
    fn validate(&self) -> Result<()> {
        if self.tenants.is_empty()
            || self.tenants.len() > 1024
            || self.tenants.values().any(|tenant| {
                let budget = &tenant.budget;
                tenant.models.is_empty()
                    || budget.requests_per_minute == 0
                    || budget.tokens_per_minute == 0
                    || budget.max_concurrent == 0
                    || (budget.daily_cost_limit > 0
                        && (budget.input_cost_per_token == 0 || budget.output_cost_per_token == 0))
            })
        {
            return Err(input("inference_finite_tenant_budgets_and_models_required"));
        }
        for (id, tenant) in &self.tenants {
            tenant
                .validate(id)
                .map_err(|_| input("inference_tenant_invalid"))?;
        }
        let limits = &self.limits;
        if !(1..=4096).contains(&limits.max_in_flight)
            || limits.max_pending > 4096
            || !(1..=1024 * 1024).contains(&limits.max_body_bytes)
            || !(1..=8 * 1024 * 1024).contains(&limits.max_input_tokens)
            || !(1..=8 * 1024 * 1024).contains(&limits.max_output_tokens)
        {
            return Err(input("inference_limits_out_of_range"));
        }
        Ok(())
    }

    fn config(&self) -> Value {
        json!({
            "max_in_flight": self.limits.max_in_flight, "max_pending": self.limits.max_pending,
            "routes": {"application": {
                "api": "chat", "tenant_header": TENANT_HEADER, "max_choices": 1,
                "max_body_bytes": self.limits.max_body_bytes, "max_input_tokens": self.limits.max_input_tokens,
                "max_output_tokens": self.limits.max_output_tokens,
                "queue_timeout_ms": 100, "first_output_timeout_ms": 15_000,
                "progress_timeout_ms": 20_000, "total_timeout_ms": 120_000,
            }},
            "tenants": self.tenants,
        })
    }
}

fn tenant_jwt(jwt: &AuthJwtConfig, expected: Option<&Jwt>) -> bool {
    jwt.issuer.as_ref().is_some_and(|issuer| !issuer.is_empty())
        && jwt
            .audience
            .as_ref()
            .is_some_and(|audience| !audience.is_empty())
        && !jwt.allowed_algorithms.is_empty()
        && jwt.allowed_algorithms.iter().copied().all(asymmetric)
        && !jwt.allow_no_exp
        && jwt.leeway_secs <= MAX_LEEWAY_SECS
        && jwt
            .forward_claims
            .get("sub")
            .is_some_and(|header| header.eq_ignore_ascii_case(TENANT_HEADER))
        && jwt
            .forward_claims
            .values()
            .filter(|header| header.eq_ignore_ascii_case(TENANT_HEADER))
            .count()
            == 1
        && expected.is_none_or(|expected| {
            jwt.issuer.as_deref() == Some(&expected.issuer)
                && jwt.audience.as_deref() == Some(&expected.audience)
                && jwt.allowed_algorithms == [expected.algorithm]
        })
}

fn within_budget(actual: &Budget, ceiling: &Budget) -> bool {
    (1..=ceiling.requests_per_minute).contains(&actual.requests_per_minute)
        && (1..=ceiling.tokens_per_minute).contains(&actual.tokens_per_minute)
        && (1..=ceiling.max_concurrent).contains(&actual.max_concurrent)
        && (ceiling.daily_cost_limit == 0
            || ((1..=ceiling.daily_cost_limit).contains(&actual.daily_cost_limit)
                && actual.input_cost_per_token == ceiling.input_cost_per_token
                && actual.output_cost_per_token == ceiling.output_cost_per_token))
}

fn validate_networks(cidrs: &[String]) -> Result<()> {
    if cidrs.len() > 128 {
        return Err(input("scope_client_cidr_limit"));
    }
    for cidr in cidrs {
        match IpNet::parse(cidr) {
            Ok(
                IpNet::V4 {
                    prefix_len: 2.., ..
                }
                | IpNet::V6 {
                    prefix_len: 2.., ..
                },
            ) => {}
            _ => return Err(input("scope_client_cidr_invalid_or_too_broad")),
        }
    }
    Ok(())
}

fn absolute_file(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .to_str()
            .is_none_or(|path| path.chars().any(char::is_control))
    {
        return Err(input("absolute_resource_file_path_required"));
    }
    Ok(())
}

fn dns_name(value: &str, error: &'static str) -> Result<String> {
    let name = gateaegis_tls::validate_server_name(value).map_err(|_| input(error))?;
    if name.len() > 253
        || !matches!(
            gateaegis_tls::parse_sni_server_name(&name),
            Ok(rustls_pki_types::ServerName::DnsName(_))
        )
    {
        return Err(input(error));
    }
    Ok(name)
}

const fn asymmetric(algorithm: JwtAlgorithm) -> bool {
    !matches!(
        algorithm,
        JwtAlgorithm::HS256 | JwtAlgorithm::HS384 | JwtAlgorithm::HS512
    )
}

fn toml_text(value: &Value) -> Result<String> {
    toml::to_string_pretty(value).map_err(|_| failure("render", "toml_serialization_failed"))
}

const fn input(code: &'static str) -> super::Failure {
    failure("spec", code)
}

const fn path_key(preset: Preset) -> &'static str {
    match preset {
        Preset::Inference => "path_exact",
        _ => "path_prefix",
    }
}

fn default_listener() -> String {
    "edge".into()
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}
