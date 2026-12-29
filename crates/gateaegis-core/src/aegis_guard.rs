//! Independently managed security requirements for declarative HTTP ingress.

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use gateaegis_tls::MinTlsVersion;
use serde::{Deserialize, Serialize};

use crate::access_log::AccessLogConfig;
use crate::acl::{CompiledAccessList, ErrorPageTarget, RewriteFlag};
use crate::config::{
    Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig, normalize_route_host,
};
use crate::http_sec::{IpNet, validate_and_normalize_path};
use crate::proxy::UpstreamScheme;
use crate::router::{RouteTable, path_prefix_matches};
use crate::signed_policy::PolicyIdentity;

pub mod migration_diff;

pub(crate) const MAX_POLICY_BYTES: usize = 64 * 1024;
const MAX_SCOPES: usize = 64;
const MAX_NETWORKS: usize = 128;
const MAX_PROBES: usize = 4096;
const MAX_MATCH_WORK: usize = 1_048_576;

/// Controls whether findings prevent publication.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Report every finding and permit publication.
    Observe,
    /// Reject a demonstrated policy violation.
    Enforce,
    /// Also reject requirements that cannot be established statically.
    Strict,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Authentication {
    Any,
    Basic,
    Jwt,
    AuthRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDocument {
    version: u32,
    mode: PolicyMode,
    #[serde(default)]
    require_audit_log: bool,
    #[serde(default)]
    require_security_log: bool,
    #[serde(default)]
    scopes: Vec<Scope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    listener: Option<String>,
    host: String,
    path_exact: Option<String>,
    path_prefix: Option<String>,
    required_auth: Option<Authentication>,
    min_tls_version: Option<MinTlsVersion>,
    #[serde(default)]
    require_mtls: bool,
    #[serde(default)]
    require_verified_https: bool,
    #[serde(default)]
    require_path_masking: bool,
    allowed_client_cidrs: Option<Vec<String>>,
    #[serde(default)]
    trusted_proxy_cidrs: Vec<String>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum Host {
    Any,
    Wildcard(String),
    Exact(String),
}

impl Host {
    fn new(host: &str) -> Self {
        let host = normalize_route_host(host);
        if host == "*" {
            Self::Any
        } else if let Some(parent) = host.strip_prefix("*.") {
            Self::Wildcard(parent.into())
        } else {
            Self::Exact(host)
        }
    }

    fn rank(&self, host: &str) -> Option<u8> {
        match self {
            Self::Any => Some(0),
            Self::Wildcard(parent) => host
                .split_once('.')
                .filter(|(label, rest)| {
                    rest == parent
                        && !label.is_empty()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
                .map(|_| 1),
            Self::Exact(name) => (name == host).then_some(2),
        }
    }

    fn representatives(
        &self,
        routes: &[(usize, &RouteConfig, Host)],
        mixed_host_matching: bool,
    ) -> BTreeSet<String> {
        if let Self::Exact(host) = self {
            return BTreeSet::from([host.clone()]);
        }
        let mut exact = BTreeSet::new();
        let mut parents = BTreeSet::new();
        for (_, _, matcher) in routes {
            match matcher {
                Self::Exact(host) if self.rank(host).is_some() => {
                    exact.insert(host.clone());
                }
                Self::Wildcard(parent) if *self == Self::Any => {
                    parents.insert(parent.as_str());
                }
                _ => {}
            }
        }
        if let Self::Wildcard(parent) = self {
            parents.insert(parent);
        } else {
            // A bare DNS label has no wildcard parent.
            parents.insert("");
        }
        for &parent in &parents {
            let capacity = if parent.is_empty() {
                63
            } else {
                252_usize.saturating_sub(parent.len())
            };
            for index in 0..=exact.len() {
                let mut host = dns_label(index);
                if host.len() > capacity {
                    break;
                }
                if !parent.is_empty() {
                    host.push('.');
                    host.push_str(parent);
                }
                if exact.insert(host) {
                    break;
                }
            }
            if mixed_host_matching && !parent.is_empty() {
                // nginx wildcards also match multiple labels. Probe that part of the
                // bucket independently of the native single-label wildcard.
                for index in 0..=exact.len() + parents.len() {
                    let label = dns_label(index);
                    if label.len() + 2 > capacity {
                        break;
                    }
                    let suffix = format!("{label}.{parent}");
                    if !parents.contains(suffix.as_str()) && exact.insert(format!("a.{suffix}")) {
                        break;
                    }
                }
            }
        }
        exact
    }
}

// Enumerate the short labels first so even a wildcard on a near-maximum-length host
// can be evaluated using a valid representative of its non-exact host bucket.
fn dns_label(mut index: usize) -> String {
    const LABEL_BYTES: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut label = String::new();
    loop {
        label.push(char::from(LABEL_BYTES[index % LABEL_BYTES.len()]));
        index /= LABEL_BYTES.len();
        if index == 0 {
            return label;
        }
        index -= 1;
    }
}

struct ProtectedScope {
    scope: Scope,
    host: Host,
    allowed_clients: Option<Vec<IpNet>>,
    trusted_proxies: Vec<IpNet>,
}

/// Validated policy loaded from a trusted startup input separate from [`Config`].
pub struct AegisPolicy {
    protected_paths: Option<crate::signed_policy::paths::PolicyPaths>,
    verified: Option<PolicyIdentity>,
    mode: PolicyMode,
    require_audit_log: bool,
    require_security_log: bool,
    scopes: Vec<ProtectedScope>,
}

/// Secret-free policy input error. Scope indexes are zero-based.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct PolicyInputError {
    /// Stable error code.
    pub code: &'static str,
    /// Offending scope when available.
    pub scope: Option<usize>,
}

impl std::fmt::Display for PolicyInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)?;
        if let Some(scope) = self.scope {
            write!(f, " (scope {scope})")?;
        }
        Ok(())
    }
}

impl std::error::Error for PolicyInputError {}

/// Whether the finding was demonstrated or requires runtime knowledge.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A requirement is unmet.
    Violation,
    /// The available static information cannot establish a requirement.
    Unknown,
}

/// A secret-free, machine-readable reason for a policy decision.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PolicyFinding {
    /// Zero-based index into the policy's `scopes` array, or null for a global requirement.
    pub scope: Option<usize>,
    /// Zero-based index into the candidate's `listeners` array when applicable.
    pub listener: Option<usize>,
    /// Classification used by enforcement modes.
    pub kind: FindingKind,
    /// Stable, input-independent reason.
    pub code: &'static str,
}

/// Policy evaluation result. May contain findings even if publication is allowed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PolicyReport {
    /// Configured decision mode.
    pub mode: PolicyMode,
    /// Whether publication may proceed under this policy.
    pub allowed: bool,
    /// Stable findings in deterministic order.
    pub findings: BTreeSet<PolicyFinding>,
    /// Signature-verified policy pinned to this evaluation, when enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<Box<PolicyIdentity>>,
}

impl PolicyReport {
    pub(crate) fn decision_code(&self) -> &'static str {
        if !self.allowed {
            "aegis_policy_rejected"
        } else if self.findings.is_empty() {
            "aegis_policy_passed"
        } else {
            "aegis_policy_allowed_with_findings"
        }
    }

    pub(crate) fn trace(&self, source: &'static str, generation: u64) {
        tracing::info!(source, generation, mode = ?self.mode, reason = self.decision_code(),
            verified = ?self.verified,
            findings = self.findings.len(), "Aegis Guard evaluated configuration");
        for finding in &self.findings {
            tracing::warn!(source, generation, scope = ?finding.scope, listener = ?finding.listener,
                kind = ?finding.kind, reason = finding.code, "Aegis Guard finding");
        }
    }

    pub(crate) async fn record(
        &self,
        metrics: &crate::metrics::ServerMetrics,
        source: &'static str,
        generation: u64,
    ) -> std::io::Result<()> {
        use crate::audit_log::{AuditActor, AuditEvent};

        let action = if self.allowed { "allowed" } else { "denied" };
        let security = metrics.security("aegis_guard", source, generation, None);
        for finding in &self.findings {
            security.policy("finding", finding.code);
        }
        if let Some(log) = &metrics.audit_log {
            let result = log
                .append_mutation(AuditEvent {
                    actor: AuditActor {
                        transport: "internal",
                        peer: None,
                        unix_uid: None,
                    },
                    authentication: "local_policy",
                    endpoint: source,
                    operation: "aegis_policy_check",
                    target: "configuration",
                    target_id: self.verified.as_deref().map(PolicyIdentity::audit_label),
                    result: action,
                    reason: self.decision_code(),
                    generation,
                    expected_generation: None,
                    intent_sequence: None,
                    http_status: None,
                })
                .await;
            if let Err(error) = result {
                security.policy("denied", "audit_unavailable");
                return Err(error);
            }
        }
        security.policy(action, self.decision_code());
        Ok(())
    }
}

/// Before/after evaluation alongside the existing static and replay diff.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PolicyDiff {
    /// Evaluation of the previous configuration.
    pub before: PolicyReport,
    /// Evaluation of the candidate configuration.
    pub after: PolicyReport,
    /// Finding locations and reasons introduced by the candidate.
    pub introduced: Vec<PolicyFinding>,
    /// Finding locations and reasons cleared by the candidate.
    pub resolved: Vec<PolicyFinding>,
}

impl AegisPolicy {
    pub(crate) fn with_protected_paths(
        mut self,
        paths: crate::signed_policy::paths::PolicyPaths,
    ) -> Self {
        self.protected_paths = Some(paths);
        self
    }

    /// Reject configuration destinations that overlap the file-backed policy or its stores.
    pub fn validate_destinations(&self, config: &Config) -> Result<(), crate::Error> {
        if let Some(paths) = &self.protected_paths {
            paths.validate(config)?;
        }
        Ok(())
    }

    pub(crate) fn with_verified_identity(mut self, identity: PolicyIdentity) -> Self {
        self.verified = Some(identity);
        self
    }

    pub(crate) fn verified_identity(&self) -> Option<&PolicyIdentity> {
        self.verified.as_ref()
    }

    /// Read one bounded TOML policy document. Includes are disallowed.
    pub fn load_file(path: &Path) -> Result<Self, PolicyInputError> {
        if !std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file()) {
            return Err(input_error("policy_unreadable", None));
        }
        let mut contents = Vec::new();
        File::open(path)
            .and_then(|file| {
                file.take(MAX_POLICY_BYTES as u64 + 1)
                    .read_to_end(&mut contents)
            })
            .map_err(|_| input_error("policy_unreadable", None))?;
        if contents.len() > MAX_POLICY_BYTES {
            return Err(input_error("policy_too_large", None));
        }
        let text = std::str::from_utf8(&contents)
            .map_err(|_| input_error("policy_invalid_encoding", None))?;
        let policy = Self::from_toml_str(text)?;
        let protected = crate::signed_policy::paths::PolicyPaths::new(&[path])
            .map_err(|_| input_error("policy_protected_path_unavailable", None))?;
        Ok(policy.with_protected_paths(protected))
    }

    /// Parse and statically validate a TOML policy without returning input snippets or paths.
    pub fn from_toml_str(text: &str) -> Result<Self, PolicyInputError> {
        if text.len() > MAX_POLICY_BYTES {
            return Err(input_error("policy_too_large", None));
        }
        let doc: PolicyDocument =
            toml::from_str(text).map_err(|_| input_error("policy_invalid_toml_or_schema", None))?;
        if doc.version != 1 {
            return Err(input_error("policy_unsupported_version", None));
        }
        if doc.scopes.len() > MAX_SCOPES {
            return Err(input_error("policy_too_many_scopes", None));
        }
        if doc.scopes.is_empty() && !doc.require_audit_log && !doc.require_security_log {
            return Err(input_error("policy_empty", None));
        }
        let scopes = doc
            .scopes
            .into_iter()
            .enumerate()
            .map(|(index, scope)| compile_scope(scope, index))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            protected_paths: None,
            verified: None,
            mode: doc.mode,
            require_audit_log: doc.require_audit_log,
            require_security_log: doc.require_security_log,
            scopes,
        })
    }

    /// Compare two validated configurations using the same criteria used for server publication.
    pub fn diff(&self, old: &Config, new: &Config) -> PolicyDiff {
        let before = self.evaluate(old);
        let after = self.evaluate(new);
        let introduced = after
            .findings
            .difference(&before.findings)
            .copied()
            .collect();
        let resolved = before
            .findings
            .difference(&after.findings)
            .copied()
            .collect();
        PolicyDiff {
            before,
            after,
            introduced,
            resolved,
        }
    }

    /// Evaluate an already validated, declarative configuration without opening its resources.
    pub fn evaluate(&self, config: &Config) -> PolicyReport {
        self.evaluate_server(config, false, |_| None, |_| None)
    }

    pub(crate) fn evaluate_server(
        &self,
        config: &Config,
        custom_handler: bool,
        client_ca_override: impl Fn(&str) -> Option<bool>,
        upstream_roots_override: impl Fn(&str) -> Option<bool>,
    ) -> PolicyReport {
        let mut findings = BTreeSet::new();
        for (required, absent, code) in [
            (
                self.require_audit_log,
                config.server.audit_log.is_none(),
                "audit_log_required",
            ),
            (
                self.require_security_log,
                config.server.security_log.is_none(),
                "security_log_required",
            ),
        ] {
            if required && absent {
                findings.insert(PolicyFinding {
                    scope: None,
                    listener: None,
                    kind: FindingKind::Violation,
                    code,
                });
            }
        }
        if !self.scopes.is_empty() {
            let evaluation = Evaluation {
                config,
                router: RouteTable::compile(&config.routes),
                global_acl: CompiledAccessList::compile(&config.server.access_rules),
                trusted_proxies: config.parsed_trusted_proxies(),
                custom_handler,
                upstream_roots_override: &upstream_roots_override,
            };
            for (index, scope) in self.scopes.iter().enumerate() {
                evaluation.scope(scope, index, &client_ca_override, &mut findings);
            }
        }
        let allowed = match self.mode {
            PolicyMode::Observe => true,
            PolicyMode::Enforce => !findings
                .iter()
                .any(|item| item.kind == FindingKind::Violation),
            PolicyMode::Strict => findings.is_empty(),
        };
        PolicyReport {
            verified: self.verified.clone().map(Box::new),
            mode: self.mode,
            allowed,
            findings,
        }
    }
}

const fn input_error(code: &'static str, scope: Option<usize>) -> PolicyInputError {
    PolicyInputError { code, scope }
}

fn compile_scope(scope: Scope, index: usize) -> Result<ProtectedScope, PolicyInputError> {
    let bad = |code| input_error(code, Some(index));
    let host = if scope.host == "*" {
        Host::Any
    } else {
        let name = gateaegis_tls::validate_server_name(&scope.host)
            .map_err(|_| bad("policy_invalid_host"))?;
        Host::new(&name)
    };
    if matches!(&host, Host::Exact(name) if name.len() > 253)
        || matches!(&host, Host::Wildcard(parent) if parent.len() >= 252)
    {
        return Err(bad("policy_invalid_host"));
    }
    if scope
        .listener
        .as_ref()
        .is_some_and(|listener| listener.trim().is_empty())
    {
        return Err(bad("policy_invalid_listener"));
    }
    let ((Some(path), None) | (None, Some(path))) = (&scope.path_exact, &scope.path_prefix) else {
        return Err(bad("policy_requires_one_path_selector"));
    };
    if !is_path(path) {
        return Err(bad("policy_invalid_path"));
    }
    if scope.required_auth.is_none()
        && scope.min_tls_version.is_none()
        && !scope.require_mtls
        && !scope.require_verified_https
        && !scope.require_path_masking
        && scope.allowed_client_cidrs.is_none()
    {
        return Err(bad("policy_scope_has_no_requirements"));
    }
    if scope.allowed_client_cidrs.is_none() && !scope.trusted_proxy_cidrs.is_empty() {
        return Err(bad("policy_proxy_ceiling_requires_client_ceiling"));
    }
    let parse = |items: &[String]| {
        if items.len() > MAX_NETWORKS {
            return Err(bad("policy_too_many_networks"));
        }
        items
            .iter()
            .map(|value| IpNet::parse(value).map_err(|_| bad("policy_invalid_cidr")))
            .collect()
    };
    let allowed_clients = scope
        .allowed_client_cidrs
        .as_deref()
        .map(parse)
        .transpose()?;
    let trusted_proxies = parse(&scope.trusted_proxy_cidrs)?;
    Ok(ProtectedScope {
        scope,
        host,
        allowed_clients,
        trusted_proxies,
    })
}

fn is_path(path: &str) -> bool {
    !path.contains(['?', '#']) && validate_and_normalize_path(path).is_ok_and(|norm| norm == path)
}

struct Evaluation<'a> {
    config: &'a Config,
    router: RouteTable,
    global_acl: Result<CompiledAccessList, crate::Error>,
    trusted_proxies: Result<Vec<IpNet>, crate::Error>,
    custom_handler: bool,
    upstream_roots_override: &'a dyn Fn(&str) -> Option<bool>,
}

type Reason = (FindingKind, &'static str);

impl Evaluation<'_> {
    fn scope(
        &self,
        scope: &ProtectedScope,
        index: usize,
        client_ca_override: &impl Fn(&str) -> Option<bool>,
        findings: &mut BTreeSet<PolicyFinding>,
    ) {
        let mut found_listener = false;
        for (listener_index, listener) in self.config.listeners.iter().enumerate() {
            if scope
                .scope
                .listener
                .as_ref()
                .is_some_and(|id| *id != listener.id)
            {
                continue;
            }
            found_listener = true;
            let mut reasons = BTreeSet::new();
            self.listener_requirements(scope, listener, client_ca_override, &mut reasons);
            self.routes(scope, listener, &mut reasons);
            findings.extend(reasons.into_iter().map(|(kind, code)| PolicyFinding {
                scope: Some(index),
                listener: Some(listener_index),
                kind,
                code,
            }));
        }
        if !found_listener {
            findings.insert(PolicyFinding {
                scope: Some(index),
                listener: None,
                kind: FindingKind::Violation,
                code: "protected_listener_missing",
            });
        }
    }

    fn listener_requirements(
        &self,
        scope: &ProtectedScope,
        listener: &ListenerConfig,
        client_ca_override: &impl Fn(&str) -> Option<bool>,
        reasons: &mut BTreeSet<Reason>,
    ) {
        use FindingKind::{Unknown, Violation};
        let requirements = &scope.scope;
        if let Some(minimum) = requirements.min_tls_version {
            let profile = listener
                .tls_profile
                .as_ref()
                .and_then(|id| self.config.tls_profiles.get(id));
            if listener.protocol == ListenerProtocol::Http {
                reasons.insert((Violation, "ingress_tls_required"));
            } else if let Some(profile) = profile {
                if minimum == MinTlsVersion::Tls13 && profile.min_version == MinTlsVersion::Tls12 {
                    reasons.insert((Violation, "ingress_tls_version_below_minimum"));
                }
            } else {
                reasons.insert((Unknown, "ingress_tls_profile_unknown"));
            }
        }
        if requirements.require_mtls {
            match (listener.protocol, client_ca_override(&listener.id)) {
                (ListenerProtocol::Https, Some(true)) => {}
                (ListenerProtocol::Https, Some(false)) => {
                    reasons.insert((Unknown, "ingress_mtls_verification_undetermined"));
                }
                (ListenerProtocol::Https, None) if listener.client_auth_trust_bundle.is_some() => {}
                _ => {
                    reasons.insert((Violation, "ingress_mtls_required"));
                }
            }
        }
        if scope.allowed_clients.is_some() {
            let fits = self.trusted_proxies.as_ref().ok().and_then(|proxies| {
                acl_within(proxies.iter().copied(), &scope.trusted_proxies, |ip| {
                    proxies.iter().any(|net| net.contains(ip))
                })
            });
            match fits {
                Some(true) => {}
                Some(false) => {
                    reasons.insert((Violation, "trusted_proxy_ceiling_exceeded"));
                }
                None => {
                    reasons.insert((Violation, "trusted_proxy_analysis_limit"));
                }
            }
        }
        if requirements.require_path_masking
            && unmasked(self.config.server.access_log.as_ref(), None)
        {
            reasons.insert((Violation, "global_access_path_unmasked"));
        }
    }

    fn routes(
        &self,
        scope: &ProtectedScope,
        listener: &ListenerConfig,
        reasons: &mut BTreeSet<Reason>,
    ) {
        use FindingKind::{Unknown, Violation};
        let routes: Vec<_> = self
            .config
            .routes
            .iter()
            .enumerate()
            .filter(|(_, route)| route.listener == listener.id)
            .map(|(index, route)| (index, route, Host::new(&route.host)))
            .collect();
        if routes.len() > MAX_PROBES {
            reasons.insert((Violation, "route_analysis_limit"));
            return;
        }
        let mut checked = HashSet::new();
        let mut budget = MAX_MATCH_WORK;
        for host in route_hosts(
            &scope.host,
            &routes,
            self.router.is_nginx_listener(&listener.id),
            false,
        ) {
            let applicable =
                route_candidates(self.config, &self.router, &listener.id, &host, &routes);
            let match_cost = applicable.len().max(1);
            let Ok(probes) = path_representatives(
                &scope.scope,
                &applicable,
                (budget / match_cost).min(MAX_PROBES),
            ) else {
                reasons.insert((Violation, "route_analysis_limit"));
                break;
            };
            if !probes.complete {
                reasons.insert((Unknown, "path_partition_incomplete"));
            }
            budget -= match_cost * probes.paths.len();
            for (path, open_cell) in probes.paths {
                let matched = self.router.match_compiled(&listener.id, &host, &path);
                if let Some(matched) = matched {
                    if checked.insert(matched.config_index) {
                        self.route_requirements(
                            scope,
                            &self.config.routes[matched.config_index],
                            reasons,
                        );
                    }
                } else {
                    reasons.insert((Violation, "protected_route_missing"));
                }
                if open_cell && regex_path_possible(&applicable, matched.map(|r| r.config_index)) {
                    reasons.insert((Unknown, "dynamic_path_selection"));
                }
            }
        }
    }

    fn route_requirements(
        &self,
        scope: &ProtectedScope,
        route: &RouteConfig,
        reasons: &mut BTreeSet<Reason>,
    ) {
        use FindingKind::{Unknown, Violation};
        let requirements = &scope.scope;
        if let Some(auth) = requirements.required_auth {
            check_auth(route, auth, reasons);
        }
        if let Some(ceiling) = &scope.allowed_clients {
            let result = self.global_acl.as_ref().ok().and_then(|global| {
                let local = CompiledAccessList::compile(&route.access_rules).ok()?;
                acl_within(global.networks().chain(local.networks()), ceiling, |ip| {
                    global.is_allowed(ip) && local.is_allowed(ip)
                })
            });
            match result {
                Some(false) => {
                    reasons.insert((Violation, "client_acl_ceiling_exceeded"));
                }
                None => {
                    reasons.insert((Violation, "client_acl_analysis_limit"));
                }
                Some(true) => {}
            }
        }
        if requirements.require_path_masking
            && unmasked(
                route.access_log.as_ref(),
                self.config.server.access_log.as_ref(),
            )
        {
            reasons.insert((Violation, "route_access_path_unmasked"));
        }
        if requirements.require_verified_https {
            self.verified_upstreams(route, reasons);
        }
        // A static nginx directory can re-enter routing if an index exists on disk.
        let nginx_directory_index = route.nginx.is_some()
            && matches!(route.action, RouteAction::StaticFiles { .. })
            && (requirements
                .path_exact
                .as_deref()
                .is_none_or(|path| path.ends_with('/'))
                || route.alias
                || route.strip_prefix.is_some()
                || !route.rewrites.is_empty());
        if (requirements.required_auth.is_some()
            || scope.allowed_clients.is_some()
            || requirements.require_verified_https
            || requirements.require_path_masking)
            && (route
                .error_pages
                .values()
                .chain(self.config.server.error_pages.values())
                .any(|target| matches!(target, ErrorPageTarget::InternalUri { .. }))
                || route
                    .rewrites
                    .iter()
                    .any(|rule| rule.flag == RewriteFlag::Last)
                || !route.try_files.is_empty()
                || nginx_directory_index)
        {
            reasons.insert((Unknown, "internal_route_transition"));
        }
        if (requirements.require_path_masking || requirements.require_verified_https)
            && (!route.wasm_plugins.is_empty() || self.custom_handler)
        {
            reasons.insert((Unknown, "programmable_request_handling"));
        }
    }

    fn verified_upstreams(&self, route: &RouteConfig, reasons: &mut BTreeSet<Reason>) {
        use FindingKind::{Unknown, Violation};
        match &route.action {
            RouteAction::Proxy { upstream, cache } => {
                self.verified_upstream(upstream, reasons);
                if let Some(shield) = cache
                    .as_ref()
                    .and_then(|id| self.config.caches.get(id))
                    .and_then(|cache| cache.origin_shield_upstream.as_deref())
                {
                    self.verified_upstream(shield, reasons);
                }
            }
            RouteAction::FastCgi { .. }
            | RouteAction::Uwsgi { .. }
            | RouteAction::Scgi { .. }
            | RouteAction::Memcached { .. } => {
                reasons.insert((Violation, "upstream_https_required"));
            }
            _ => {}
        }
        for id in [
            route
                .auth_request
                .as_ref()
                .map(|auth| auth.upstream.as_str()),
            route
                .auth_jwt
                .as_ref()
                .and_then(|auth| auth.jwks_upstream.as_deref()),
            route.mirror.as_ref().map(|mirror| mirror.upstream.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            self.verified_upstream(id, reasons);
        }
        if let Some(inference) = &self.config.server.inference
            && let Some(profile) = route.id.as_ref().and_then(|id| inference.routes.get(id))
        {
            // Worker choice stays inside the route's configured upstream and shares its TLS
            // settings. The control services use their own named upstreams.
            for service in [
                &inference.quota_service,
                &profile.tokenizer,
                &profile.cancel,
            ]
            .into_iter()
            .flatten()
            {
                self.verified_upstream(&service.upstream, reasons);
            }
        }
        if route.upstream_var.is_some() {
            reasons.insert((Unknown, "dynamic_upstream_selection"));
        }
    }

    fn verified_upstream(&self, id: &str, reasons: &mut BTreeSet<Reason>) {
        use FindingKind::{Unknown, Violation};
        match self
            .config
            .upstreams
            .iter()
            .find(|upstream| upstream.id == id)
        {
            Some(upstream) if upstream.scheme != UpstreamScheme::Https => {
                reasons.insert((Violation, "upstream_https_required"));
            }
            // Normal config validation and TLS materialization also require valid roots and name verification.
            Some(upstream)
                if upstream.sni_server_name.is_some()
                    && (self.upstream_roots_override)(id)
                        .unwrap_or(upstream.trust_bundle.is_some()) => {}
            _ => {
                reasons.insert((Unknown, "upstream_verification_undetermined"));
            }
        }
    }
}

fn check_auth(route: &RouteConfig, auth: Authentication, reasons: &mut BTreeSet<Reason>) {
    use FindingKind::{Unknown, Violation};
    let basic = route.auth_basic.is_some();
    let jwt = route.auth_jwt.is_some();
    let external = route.auth_request.is_some();
    match auth {
        Authentication::Any if basic || jwt => {}
        Authentication::Basic if basic => {}
        Authentication::Jwt if jwt => {}
        Authentication::Any | Authentication::AuthRequest if external => {
            reasons.insert((Unknown, "external_authentication_undetermined"));
        }
        _ => {
            reasons.insert((Violation, "route_authentication_required"));
        }
    }
}

fn unmasked(log: Option<&AccessLogConfig>, global: Option<&AccessLogConfig>) -> bool {
    // The runtime inherits global redaction even when the global sink is disabled.
    log.is_some_and(|log| log.enabled && !log.redact_path)
        && !global.is_some_and(|log| log.redact_path)
}

/// Ordered ACLs and CIDR unions can only change at the start/end of a CIDR interval.
/// IPv4-mapped clients are canonicalized by the runtime, so the mapped IPv6 interval is excluded.
fn acl_within(
    networks: impl Iterator<Item = IpNet>,
    ceiling: &[IpNet],
    allowed: impl Fn(IpAddr) -> bool,
) -> Option<bool> {
    Some(
        acl_points(networks.chain(ceiling.iter().copied()))?
            .all(|ip| !allowed(ip) || ceiling.iter().any(|net| net.contains(ip))),
    )
}

fn acl_points(networks: impl Iterator<Item = IpNet>) -> Option<impl Iterator<Item = IpAddr>> {
    let mut v4 = BTreeSet::from([0]);
    let mapped = u128::from(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped());
    let mut v6 = BTreeSet::from([0, mapped, mapped + (1 << 32)]);
    for (index, net) in networks.enumerate() {
        if index == MAX_PROBES {
            return None;
        }
        match net {
            IpNet::V4 {
                network,
                prefix_len,
            } => bounds(&mut v4, u32::from(network), u32::BITS, prefix_len),
            IpNet::V6 {
                network,
                prefix_len,
            } => bounds(&mut v6, u128::from(network), u128::BITS, prefix_len),
        }
    }
    Some(
        v4.into_iter()
            .map(|ip| IpAddr::V4(Ipv4Addr::from(ip)))
            .chain(
                v6.into_iter()
                    .map(|ip| IpAddr::V6(Ipv6Addr::from(ip)))
                    .filter(|ip| *ip == ip.to_canonical()),
            ),
    )
}

fn bounds<T>(points: &mut BTreeSet<T>, start: T, size: u32, prefix: u8)
where
    T: Ord + Copy,
    u128: From<T>,
    T: TryFrom<u128>,
{
    points.insert(start);
    if let Some(end) = 1_u128
        .checked_shl(size - u32::from(prefix))
        .and_then(|span| u128::from(start).checked_add(span))
        .and_then(|end| T::try_from(end).ok())
    {
        points.insert(end);
    }
}

struct PathProbes {
    paths: BTreeSet<(String, bool)>,
    complete: bool,
}

struct RouteCandidate<'a> {
    index: usize,
    config: &'a RouteConfig,
    host_rank: u8,
    slash_redirect: Option<&'a str>,
}

fn route_hosts(
    scope: &Host,
    routes: &[(usize, &RouteConfig, Host)],
    nginx: bool,
    mixed_host_matching: bool,
) -> BTreeSet<String> {
    let mut hosts = scope.representatives(routes, mixed_host_matching);
    if nginx && *scope == Host::Any && routes.iter().any(|(_, _, host)| *host == Host::Any) {
        // An HTTP/1.0 request without a Host can select its own nginx server.
        hosts.insert(String::new());
    }
    hosts
}

fn route_candidates<'a>(
    config: &'a Config,
    router: &'a RouteTable,
    listener: &str,
    host: &str,
    listener_routes: &[(usize, &'a RouteConfig, Host)],
) -> Vec<RouteCandidate<'a>> {
    if router.is_nginx_listener(listener) {
        return router
            .nginx_host_routes(listener, host)
            .into_iter()
            .flatten()
            .map(|compiled| RouteCandidate {
                index: compiled.config_index,
                config: &config.routes[compiled.config_index],
                host_rank: 0,
                slash_redirect: compiled.nginx_slash_redirect_path(),
            })
            .collect();
    }
    listener_routes
        .iter()
        .filter_map(|(index, route, matcher)| {
            matcher.rank(host).map(|host_rank| RouteCandidate {
                index: *index,
                config: route,
                host_rank,
                slash_redirect: None,
            })
        })
        .collect()
}

fn path_representatives(
    scope: &Scope,
    routes: &[RouteCandidate<'_>],
    max_paths: usize,
) -> Result<PathProbes, ()> {
    if let Some(path) = &scope.path_exact {
        return (max_paths > 0)
            .then(|| PathProbes {
                paths: BTreeSet::from([(path.clone(), false)]),
                complete: true,
            })
            .ok_or(());
    }
    let prefix = scope.path_prefix.as_deref().unwrap_or("/");
    let mut roots = BTreeSet::from([descendant_prefix(prefix)]);
    let mut boundaries = BTreeSet::from([prefix.to_owned()]);
    let mut suffixes = BTreeSet::new();
    for candidate in routes {
        let route = candidate.config;
        if let Some(path) = &route.path_exact
            && path_prefix_matches(prefix, path)
        {
            boundaries.insert(path.clone());
        }
        if let Some(path) = route
            .path_prefix_priority
            .as_ref()
            .or(route.path_prefix.as_ref())
            && path_prefix_matches(prefix, path)
        {
            roots.insert(descendant_prefix(path));
            boundaries.insert(path.clone());
        }
        if let Some(path) = candidate.slash_redirect
            && path_prefix_matches(prefix, path)
        {
            boundaries.insert(path.to_owned());
        }
        if let Some(suffix) = route.path_suffix.as_deref().and_then(normalize_suffix) {
            suffixes.insert(suffix);
        }
    }
    roots.retain(|root| is_path(root));
    boundaries.extend(roots.iter().cloned());
    // Bound the cross-product before allocating or normalizing any of its paths.
    let count = boundaries
        .len()
        .saturating_add(roots.len().saturating_mul(suffixes.len() + 1));
    if count > max_paths {
        return Err(());
    }
    let mut paths: BTreeSet<_> = boundaries
        .iter()
        .filter(|path| is_path(path))
        .map(|path| (path.clone(), false))
        .collect();
    let (tails, mut complete) = suffix_representatives(&suffixes);
    for root in roots {
        // Put each tail in a fresh child segment of this prefix cell. Neither an exact
        // route nor a more-specific prefix can absorb its witnesses.
        let directory = (0..=boundaries.len()).find_map(|index| {
            let segment = format!("{root}aegis-{index}");
            let directory = format!("{segment}/");
            (!boundaries.contains(&segment) && !has_prefix(&boundaries, &directory))
                .then_some(directory)
        });
        if let Some(directory) = directory {
            paths.extend(
                tails
                    .iter()
                    .map(|tail| (format!("{directory}{tail}"), true)),
            );
        } else {
            complete = false;
        }
    }
    Ok(PathProbes { paths, complete })
}

fn normalize_suffix(suffix: &str) -> Option<String> {
    let normalized = validate_and_normalize_path(&format!("/a{suffix}")).ok()?;
    let tail = normalized.strip_prefix("/a")?;
    // The router matches suffixes case-insensitively against the already canonical path.
    // Normalization of an unreserved percent escape changes the literal and cannot match it.
    (tail.eq_ignore_ascii_case(suffix) && !tail.contains(['?', '#'])).then(|| tail.to_owned())
}

fn suffix_representatives(suffixes: &BTreeSet<String>) -> (Vec<String>, bool) {
    let reverse = |suffix: &str| {
        suffix
            .chars()
            .rev()
            .map(|ch| ch.to_ascii_lowercase())
            .collect::<String>()
    };
    let reversed: BTreeSet<_> = suffixes.iter().map(|suffix| reverse(suffix)).collect();
    let mut complete = true;
    let mut tails = Vec::with_capacity(suffixes.len() + 1);
    for suffix in std::iter::once("").chain(suffixes.iter().map(String::as_str)) {
        let reversed_suffix = reverse(suffix);
        // The preceding character disambiguates this suffix from every longer one
        // (and the empty suffix from every configured suffix).
        let guard = "abcdefghijklmnopqrstuvwxyz0123456789_~-!"
            .chars()
            .find(|ch| !has_prefix(&reversed, &format!("{reversed_suffix}{ch}")));
        complete &= guard.is_some();
        tails.push(format!("{}{suffix}", guard.unwrap_or('a')));
    }
    (tails, complete)
}

fn has_prefix(values: &BTreeSet<String>, prefix: &str) -> bool {
    values
        .range(prefix.to_owned()..)
        .next()
        .is_some_and(|value| value.starts_with(prefix))
}

fn descendant_prefix(path: &str) -> String {
    if path.ends_with('/') {
        path.to_owned()
    } else {
        format!("{path}/")
    }
}

fn regex_path_possible(routes: &[RouteCandidate<'_>], matched_index: Option<usize>) -> bool {
    let winner = routes
        .iter()
        .find(|candidate| Some(candidate.index) == matched_index);
    routes.iter().any(|candidate| {
        let route = candidate.config;
        (route.path_regex.is_some() || route.path_regex_ci.is_some())
            && winner.is_none_or(|selected| {
                candidate.host_rank > selected.host_rank
                    || (candidate.host_rank == selected.host_rank
                        && selected.config.path_prefix_priority.is_none())
            })
    })
}
