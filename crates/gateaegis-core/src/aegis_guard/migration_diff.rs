//! Compare the declarative HTTP protections of a trusted baseline and a migration candidate.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;

use gateaegis_tls::{MinTlsVersion, TlsPolicySpec, TlsProfileKind};
use serde::Serialize;

use super::{
    Host, MAX_MATCH_WORK, MAX_PROBES, RouteCandidate, Scope, acl_points, path_representatives,
    route_candidates, route_hosts, unmasked,
};
use crate::Error;
use crate::access_log::AccessLogConfig;
use crate::acl::{CompiledAccessList, ErrorPageTarget};
use crate::config::{Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig};
use crate::proxy::UpstreamScheme;
use crate::router::RouteTable;

const MAX_CHANGES: usize = MAX_PROBES * 4;

/// Direction of a change in a specific control or reachable surface.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A listener, route, or logging control appeared.
    Added,
    /// A listener, route, or logging control disappeared.
    Removed,
    /// A specific security control became less restrictive or protective.
    Weakened,
    /// A specific security control became more restrictive or protective.
    Improved,
    /// The effective behavior or direction of a change requires further evidence.
    Unknown,
}

/// Indexes in the two loaded configurations. Values and identifiers are withheld from reports.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ChangeLocation {
    /// Zero-based baseline listener index.
    pub before_listener: Option<usize>,
    /// Zero-based candidate listener index.
    pub after_listener: Option<usize>,
    /// Zero-based baseline winning route index.
    pub before_route: Option<usize>,
    /// Zero-based candidate winning route index.
    pub after_route: Option<usize>,
}

/// One security finding, containing only a fixed control code and indexes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct SecurityChange {
    /// Direction of the change.
    pub kind: ChangeKind,
    /// Stable control code.
    pub control: &'static str,
    /// Configuration indexes associated with the finding.
    #[serde(flatten)]
    pub location: ChangeLocation,
}

/// Security findings from the configured HTTP surfaces that could be compared.
#[derive(Debug, Serialize)]
pub struct MigrationSecurityDiff {
    /// Deduplicated findings. An empty set carries no assertion about nginx runtime behavior.
    pub changes: BTreeSet<SecurityChange>,
}

struct Snapshot<'a> {
    config: &'a Config,
    router: RouteTable,
    listeners: BTreeMap<SocketAddr, Vec<usize>>,
    routes: BTreeMap<&'a str, Vec<(usize, &'a RouteConfig, Host)>>,
    acl: CompiledAccessList,
}

impl<'a> Snapshot<'a> {
    fn new(config: &'a Config) -> Result<Self, Error> {
        let mut listeners: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (index, listener) in config.listeners.iter().enumerate() {
            listeners.entry(listener.bind).or_default().push(index);
        }
        let mut routes: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (index, route) in config.routes.iter().enumerate() {
            routes.entry(route.listener.as_str()).or_default().push((
                index,
                route,
                Host::new(&route.host),
            ));
        }
        Ok(Self {
            config,
            router: RouteTable::compile(&config.routes),
            listeners,
            routes,
            acl: CompiledAccessList::compile(&config.server.access_rules)?,
        })
    }

    fn listener_routes(
        &self,
        listener: Option<&ListenerConfig>,
    ) -> &[(usize, &'a RouteConfig, Host)] {
        listener
            .and_then(|listener| self.routes.get(listener.id.as_str()))
            .map_or(&[], Vec::as_slice)
    }

    fn candidates(&self, listener: Option<&ListenerConfig>, host: &str) -> Vec<RouteCandidate<'_>> {
        let Some(listener) = listener else {
            return Vec::new();
        };
        route_candidates(
            self.config,
            &self.router,
            &listener.id,
            host,
            self.listener_routes(Some(listener)),
        )
    }

    fn nginx(&self, listener: Option<&ListenerConfig>) -> bool {
        listener.is_some_and(|listener| self.router.is_nginx_listener(&listener.id))
    }

    fn winner(
        &self,
        listener: Option<&ListenerConfig>,
        host: &str,
        path: &str,
    ) -> Option<(usize, bool)> {
        self.router
            .match_compiled(&listener?.id, host, path)
            .map(|route| (route.config_index, route.nginx_slash_redirect(path)))
    }
}

struct Compare<'a> {
    before: Snapshot<'a>,
    after: Snapshot<'a>,
    changes: BTreeSet<SecurityChange>,
    budget: usize,
}

/// Compare two validated configurations with the runtime route table and ordered ACL engine.
///
/// TLS and logging comparisons cover configured controls. Referenced resources are not read.
/// Regex and other dynamic behavior can yield unknowns.
///
/// # Errors
///
/// Returns an error if a global ACL cannot be compiled.
pub fn compare(before: &Config, after: &Config) -> Result<MigrationSecurityDiff, Error> {
    let mut diff = Compare {
        before: Snapshot::new(before)?,
        after: Snapshot::new(after)?,
        changes: BTreeSet::new(),
        budget: MAX_MATCH_WORK,
    };
    diff.global();
    let binds: BTreeSet<_> = diff
        .before
        .listeners
        .keys()
        .chain(diff.after.listeners.keys())
        .copied()
        .collect();
    for bind in binds {
        if !diff.listener(bind) {
            diff.add(
                ChangeLocation::default(),
                "route_analysis_limit",
                ChangeKind::Unknown,
            );
            break;
        }
    }
    Ok(MigrationSecurityDiff {
        changes: diff.changes,
    })
}

impl Compare<'_> {
    fn add(&mut self, location: ChangeLocation, control: &'static str, kind: ChangeKind) {
        let change = SecurityChange {
            kind,
            control,
            location,
        };
        if self.changes.len() < MAX_CHANGES {
            self.changes.insert(change);
        } else if !self.changes.contains(&change) {
            self.changes.insert(SecurityChange {
                kind: ChangeKind::Unknown,
                control: "change_report_limit",
                location: ChangeLocation::default(),
            });
        }
    }

    fn stronger<T: Copy + Ord>(
        &mut self,
        location: ChangeLocation,
        control: &'static str,
        old: T,
        new: T,
    ) {
        match new.cmp(&old) {
            std::cmp::Ordering::Greater => self.add(location, control, ChangeKind::Improved),
            std::cmp::Ordering::Less => self.add(location, control, ChangeKind::Weakened),
            std::cmp::Ordering::Equal => {}
        }
    }

    fn presence(&mut self, location: ChangeLocation, control: &'static str, old: bool, new: bool) {
        match (old, new) {
            (false, true) => self.add(location, control, ChangeKind::Added),
            (true, false) => self.add(location, control, ChangeKind::Removed),
            _ => {}
        }
    }

    fn spend(&mut self, units: usize) -> bool {
        if let Some(remaining) = self.budget.checked_sub(units) {
            self.budget = remaining;
            true
        } else {
            false
        }
    }

    fn global(&mut self) {
        let location = ChangeLocation::default();
        let old = &self.before.config.server;
        let new = &self.after.config.server;
        self.presence(
            location,
            "audit_log",
            old.audit_log.is_some(),
            new.audit_log.is_some(),
        );
        self.presence(
            location,
            "security_log",
            old.security_log.is_some(),
            new.security_log.is_some(),
        );
        if old
            .audit_log
            .as_ref()
            .zip(new.audit_log.as_ref())
            .is_some_and(|(old, new)| old != new)
            || old
                .security_log
                .as_ref()
                .zip(new.security_log.as_ref())
                .is_some_and(|(old, new)| old != new)
        {
            self.add(
                location,
                "audit_or_security_log_settings",
                ChangeKind::Unknown,
            );
        }
        self.logging(
            location,
            (old.access_log.as_ref(), None),
            (new.access_log.as_ref(), None),
        );
        if old
            .error_pages
            .values()
            .chain(new.error_pages.values())
            .any(|target| matches!(target, ErrorPageTarget::InternalUri { .. }))
        {
            self.add(location, "dynamic_request_handling", ChangeKind::Unknown);
        }
        if old.trusted_proxies != new.trusted_proxies {
            // Changing the trusted peers can alter which client address the ACL sees.
            self.add(location, "trusted_proxy_identity", ChangeKind::Unknown);
        }
        if !self.before.config.stream_listeners.is_empty()
            || !self.after.config.stream_listeners.is_empty()
        {
            self.add(location, "stream_listener_coverage", ChangeKind::Unknown);
        }
    }

    fn listener(&mut self, bind: SocketAddr) -> bool {
        if !self.spend(1) {
            return false;
        }
        let old_indices = self
            .before
            .listeners
            .get(&bind)
            .map_or(&[][..], Vec::as_slice);
        let new_indices = self
            .after
            .listeners
            .get(&bind)
            .map_or(&[][..], Vec::as_slice);
        if old_indices.len() > 1 || new_indices.len() > 1 {
            self.add(
                ChangeLocation::default(),
                "listener_pairing",
                ChangeKind::Unknown,
            );
            return true;
        }
        let location = ChangeLocation {
            before_listener: old_indices.first().copied(),
            after_listener: new_indices.first().copied(),
            ..ChangeLocation::default()
        };
        let old = location
            .before_listener
            .map(|i| &self.before.config.listeners[i]);
        let new = location
            .after_listener
            .map(|i| &self.after.config.listeners[i]);
        self.presence(location, "http_listener", old.is_some(), new.is_some());
        if let (Some(old), Some(new)) = (old, new) {
            self.ingress(location, old, new);
        }
        if old.is_some_and(auxiliary_listener) || new.is_some_and(auxiliary_listener) {
            self.add(location, "auxiliary_listener_coverage", ChangeKind::Unknown);
        }
        self.routes(location, old, new)
    }

    fn ingress(&mut self, location: ChangeLocation, old: &ListenerConfig, new: &ListenerConfig) {
        let old_tls = old.protocol == ListenerProtocol::Https;
        let new_tls = new.protocol == ListenerProtocol::Https;
        self.stronger(location, "listener_tls", old_tls, new_tls);
        self.stronger(
            location,
            "listener_mtls",
            old_tls && old.client_auth_trust_bundle.is_some(),
            new_tls && new.client_auth_trust_bundle.is_some(),
        );
        if old.proxy_protocol != new.proxy_protocol {
            self.add(location, "listener_client_identity", ChangeKind::Unknown);
        }
        if old_tls && new_tls {
            self.stronger(
                location,
                "listener_strict_sni",
                old.strict_sni,
                new.strict_sni,
            );
            self.stronger(
                location,
                "listener_client_revocation",
                !old.client_auth_crl_files.is_empty(),
                !new.client_auth_crl_files.is_empty(),
            );
            if old.certificates != new.certificates
                || self.before.config.certificates != self.after.config.certificates
                || old
                    .client_auth_trust_bundle
                    .as_ref()
                    .zip(new.client_auth_trust_bundle.as_ref())
                    .is_some_and(|(old, new)| old != new)
                || (!old.client_auth_crl_files.is_empty()
                    && !new.client_auth_crl_files.is_empty()
                    && old.client_auth_crl_files != new.client_auth_crl_files)
            {
                self.add(location, "listener_tls_material", ChangeKind::Unknown);
            }
            self.tls_profile(
                location,
                "listener_tls_profile",
                profile(self.before.config, old.tls_profile.as_deref()),
                profile(self.after.config, new.tls_profile.as_deref()),
            );
        }
    }

    fn routes(
        &mut self,
        location: ChangeLocation,
        old: Option<&ListenerConfig>,
        new: Option<&ListenerConfig>,
    ) -> bool {
        let old_routes = self.before.listener_routes(old);
        let new_routes = self.after.listener_routes(new);
        let count = old_routes.len() + new_routes.len();
        if count == 0 {
            return true;
        }
        if count > MAX_PROBES {
            self.add(location, "route_analysis_limit", ChangeKind::Unknown);
            return true;
        }
        let union: Vec<_> = old_routes
            .iter()
            .chain(new_routes)
            .map(|(i, r, h)| (*i, *r, h.clone()))
            .collect();
        let old_nginx = self.before.nginx(old);
        let new_nginx = self.after.nginx(new);
        let hosts = route_hosts(
            &Host::Any,
            &union,
            old_nginx || new_nginx,
            old.is_some() && new.is_some() && old_nginx != new_nginx,
        );
        let scope = all_paths();
        let mut pairs = HashSet::new();
        for host in hosts {
            if !self.spend(count) {
                return false;
            }
            let mut applicable = self.before.candidates(old, &host);
            applicable.extend(self.after.candidates(new, &host));
            let has_regex = applicable
                .iter()
                .any(|r| r.config.path_regex.is_some() || r.config.path_regex_ci.is_some());
            let cost = applicable.len().max(1);
            let Ok(probes) =
                path_representatives(&scope, &applicable, (self.budget / cost).min(MAX_PROBES))
            else {
                self.add(location, "route_analysis_limit", ChangeKind::Unknown);
                return true;
            };
            if !self.spend(cost * probes.paths.len()) {
                return false;
            }
            if !probes.complete {
                self.add(location, "path_partition", ChangeKind::Unknown);
            }
            if has_regex {
                // Concrete witnesses remain valid. The probes do not cover arbitrary regex intersections.
                self.add(location, "regex_route_coverage", ChangeKind::Unknown);
            }
            for (path, _) in probes.paths {
                let before_route = self.before.winner(old, &host, &path);
                let after_route = self.after.winner(new, &host, &path);
                let at = ChangeLocation {
                    before_route: before_route.map(|(index, _)| index),
                    after_route: after_route.map(|(index, _)| index),
                    ..location
                };
                if before_route.is_some_and(|(_, redirect)| redirect)
                    != after_route.is_some_and(|(_, redirect)| redirect)
                {
                    self.add(at, "nginx_slash_redirect", ChangeKind::Unknown);
                }
                if pairs.insert((at.before_route, at.after_route)) {
                    self.route_pair(at);
                }
            }
        }
        true
    }

    fn route_pair(&mut self, location: ChangeLocation) {
        let old = location.before_route.map(|i| &self.before.config.routes[i]);
        let new = location.after_route.map(|i| &self.after.config.routes[i]);
        self.presence(location, "route_reachability", old.is_some(), new.is_some());
        if old.is_some_and(dynamic_route) || new.is_some_and(dynamic_route) {
            self.add(location, "dynamic_request_handling", ChangeKind::Unknown);
        }
        let (Some(old), Some(new)) = (old, new) else {
            return;
        };
        if !same_matcher(old, new) {
            self.add(location, "winning_route_matcher", ChangeKind::Unknown);
        }
        if std::mem::discriminant(&old.action) != std::mem::discriminant(&new.action) {
            self.add(location, "route_action", ChangeKind::Unknown);
        }
        self.authentication(location, old, new);
        self.client_acl(location, old, new);
        self.methods(location, &old.allowed_methods, &new.allowed_methods);
        let old_global = self.before.config.server.access_log.as_ref();
        let new_global = self.after.config.server.access_log.as_ref();
        self.logging(
            location,
            (old.access_log.as_ref().or(old_global), old_global),
            (new.access_log.as_ref().or(new_global), new_global),
        );
        self.upstream_tls(location, old, new);
    }

    fn authentication(&mut self, location: ChangeLocation, old: &RouteConfig, new: &RouteConfig) {
        let old_methods = local_auth(old);
        let new_methods = local_auth(new);
        let removed = old_methods & !new_methods != 0;
        let added = new_methods & !old_methods != 0;
        match (removed, added) {
            (true, true) => self.add(location, "local_authentication", ChangeKind::Unknown),
            (true, false) => self.add(location, "local_authentication", ChangeKind::Weakened),
            (false, true) => self.add(location, "local_authentication", ChangeKind::Improved),
            _ => {}
        }
        if changed_control(old.auth_basic.as_ref(), new.auth_basic.as_ref())
            || changed_control(old.auth_jwt.as_ref(), new.auth_jwt.as_ref())
            || changed_control(old.secure_link.as_ref(), new.secure_link.as_ref())
            || changed_control(old.signed_cookie.as_ref(), new.signed_cookie.as_ref())
        {
            self.add(location, "authentication_settings", ChangeKind::Unknown);
        }
        if old.auth_request.is_some() || new.auth_request.is_some() {
            self.presence(
                location,
                "external_authentication",
                old.auth_request.is_some(),
                new.auth_request.is_some(),
            );
            self.add(location, "external_authentication", ChangeKind::Unknown);
        }
    }

    fn client_acl(&mut self, location: ChangeLocation, old: &RouteConfig, new: &RouteConfig) {
        let old_global = &self.before.config.server.access_rules;
        let new_global = &self.after.config.server.access_rules;
        if old_global == new_global && old.access_rules == new.access_rules {
            return;
        }
        let count =
            old_global.len() + new_global.len() + old.access_rules.len() + new.access_rules.len();
        // Each CIDR interval representative may have to traverse both ordered lists.
        if count > MAX_PROBES || !self.spend(count.saturating_mul(2 * count + 4)) {
            self.add(location, "acl_analysis_limit", ChangeKind::Unknown);
            return;
        }
        let (Ok(old), Ok(new)) = (
            CompiledAccessList::compile(&old.access_rules),
            CompiledAccessList::compile(&new.access_rules),
        ) else {
            self.add(location, "client_acl", ChangeKind::Unknown);
            return;
        };
        let Some(points) = acl_points(
            self.before
                .acl
                .networks()
                .chain(self.after.acl.networks())
                .chain(old.networks())
                .chain(new.networks()),
        ) else {
            self.add(location, "acl_analysis_limit", ChangeKind::Unknown);
            return;
        };
        let (mut narrowed, mut broadened) = (false, false);
        for ip in points {
            let old = self.before.acl.is_allowed(ip) && old.is_allowed(ip);
            let new = self.after.acl.is_allowed(ip) && new.is_allowed(ip);
            narrowed |= old && !new;
            broadened |= new && !old;
        }
        if narrowed {
            self.add(location, "client_acl", ChangeKind::Improved);
        }
        if broadened {
            self.add(location, "client_acl", ChangeKind::Weakened);
        }
    }

    fn methods(&mut self, location: ChangeLocation, old: &[String], new: &[String]) {
        if old == new {
            return;
        }
        // Match the runtime's interpretation of validated methods. An empty list allows all.
        let old: HashSet<_> = old.iter().map(|method| method.trim()).collect();
        let new: HashSet<_> = new.iter().map(|method| method.trim()).collect();
        if !old.is_empty() && (new.is_empty() || !new.is_subset(&old)) {
            self.add(location, "route_allowed_methods", ChangeKind::Weakened);
        }
        if !new.is_empty() && (old.is_empty() || !old.is_subset(&new)) {
            self.add(location, "route_allowed_methods", ChangeKind::Improved);
        }
    }

    fn logging(
        &mut self,
        location: ChangeLocation,
        (old, old_global): (Option<&AccessLogConfig>, Option<&AccessLogConfig>),
        (new, new_global): (Option<&AccessLogConfig>, Option<&AccessLogConfig>),
    ) {
        let old = old.filter(|l| l.enabled);
        let new = new.filter(|l| l.enabled);
        self.presence(location, "access_log", old.is_some(), new.is_some());
        // Report exposure independently of logging availability. Turning off raw logging
        // removes an exposure and loses logging coverage at the same time.
        self.stronger(
            location,
            "access_path_masking",
            !unmasked(old, old_global),
            !unmasked(new, new_global),
        );
        if old.zip(new).is_some_and(|(old, new)| {
            old.min_status != new.min_status
                || old.exclude_paths != new.exclude_paths
                || old.format != new.format
                || old.sink != new.sink
        }) {
            self.add(location, "access_log_settings", ChangeKind::Unknown);
        }
    }

    fn upstream_tls(&mut self, location: ChangeLocation, old: &RouteConfig, new: &RouteConfig) {
        let old_slots = upstream_slots(self.before.config, old);
        let new_slots = upstream_slots(self.after.config, new);
        for ((control, old), (_, new)) in old_slots.into_iter().zip(new_slots) {
            match (old, new) {
                (Some(old), Some(new)) => {
                    if old.endpoints != new.endpoints
                        || old.srv_service != new.srv_service
                        || old.dns_server != new.dns_server
                    {
                        self.add(location, "upstream_destination", ChangeKind::Unknown);
                    }
                    let old_tls = old.scheme == UpstreamScheme::Https;
                    let new_tls = new.scheme == UpstreamScheme::Https;
                    if (old_tls && old.trust_bundle.is_none())
                        || (new_tls && new.trust_bundle.is_none())
                    {
                        self.add(location, control, ChangeKind::Unknown);
                    } else {
                        self.stronger(location, control, old_tls, new_tls);
                    }
                    if old_tls && new_tls {
                        self.presence(
                            location,
                            "upstream_trust_bundle",
                            old.trust_bundle.is_some(),
                            new.trust_bundle.is_some(),
                        );
                        self.tls_profile(
                            location,
                            "upstream_tls_profile",
                            profile(self.before.config, old.tls_profile.as_deref()),
                            profile(self.after.config, new.tls_profile.as_deref()),
                        );
                        self.stronger(
                            location,
                            "upstream_client_identity",
                            old.client_certificate.is_some(),
                            new.client_certificate.is_some(),
                        );
                        if old.trust_bundle != new.trust_bundle
                            || old.sni_server_name != new.sni_server_name
                            || changed_control(
                                old.client_certificate.as_ref(),
                                new.client_certificate.as_ref(),
                            )
                            || changed_control(
                                old.client_private_key.as_ref(),
                                new.client_private_key.as_ref(),
                            )
                        {
                            self.add(location, "upstream_tls_material", ChangeKind::Unknown);
                        }
                    }
                }
                (Some(_), None) | (None, Some(_)) => {
                    self.add(location, control, ChangeKind::Unknown);
                }
                (None, None) => {}
            }
        }
        if gateway_action(&old.action) || gateway_action(&new.action) {
            self.add(location, "gateway_transport_coverage", ChangeKind::Unknown);
        }
    }

    fn tls_profile(
        &mut self,
        location: ChangeLocation,
        control: &'static str,
        old: Option<&TlsPolicySpec>,
        new: Option<&TlsPolicySpec>,
    ) {
        let (Some(old), Some(new)) = (old, new) else {
            self.add(location, control, ChangeKind::Unknown);
            return;
        };
        self.stronger(
            location,
            control,
            old.min_version == MinTlsVersion::Tls13,
            new.min_version == MinTlsVersion::Tls13,
        );
        self.stronger(
            location,
            control,
            tls_rank(old.policy),
            tls_rank(new.policy),
        );
        if old.allow_rsa_signing != new.allow_rsa_signing {
            self.add(location, control, ChangeKind::Unknown);
        }
    }
}

fn all_paths() -> Scope {
    Scope {
        listener: None,
        host: "*".to_owned(),
        path_exact: None,
        path_prefix: None,
        required_auth: None,
        min_tls_version: None,
        require_mtls: false,
        require_verified_https: false,
        require_path_masking: false,
        allowed_client_cidrs: None,
        trusted_proxy_cidrs: Vec::new(),
    }
}

fn auxiliary_listener(listener: &ListenerConfig) -> bool {
    listener.unix_bind.is_some() || listener.enable_http3 || listener.bind.port() == 0
}

fn dynamic_route(route: &RouteConfig) -> bool {
    !route.rewrites.is_empty()
        || !route.try_files.is_empty()
        || !route.error_pages.is_empty()
        || !route.wasm_plugins.is_empty()
        || route.upstream_var.is_some()
        || (route.nginx.is_some() && matches!(route.action, RouteAction::StaticFiles { .. }))
}

fn same_matcher(old: &RouteConfig, new: &RouteConfig) -> bool {
    Host::new(&old.host) == Host::new(&new.host)
        && old.path_exact == new.path_exact
        && old.path_prefix_priority == new.path_prefix_priority
        && old.path_prefix.as_deref().unwrap_or("/") == new.path_prefix.as_deref().unwrap_or("/")
        && old.path_suffix == new.path_suffix
        && old.path_regex == new.path_regex
        && old.path_regex_ci == new.path_regex_ci
}

fn local_auth(route: &RouteConfig) -> u8 {
    u8::from(route.auth_basic.is_some())
        | u8::from(route.auth_jwt.is_some()) << 1
        | u8::from(route.secure_link.is_some()) << 2
        | u8::from(route.signed_cookie.is_some()) << 3
}

fn changed_control<T: Eq>(old: Option<&T>, new: Option<&T>) -> bool {
    old.zip(new).is_some_and(|(old, new)| old != new)
}

fn profile<'a>(config: &'a Config, id: Option<&str>) -> Option<&'a TlsPolicySpec> {
    config.tls_profiles.get(id?)
}

fn tls_rank(kind: TlsProfileKind) -> u8 {
    match kind {
        TlsProfileKind::Compatible => 0,
        TlsProfileKind::HybridRequired => 1,
        TlsProfileKind::PqcStrict => 2,
    }
}

fn gateway_action(action: &RouteAction) -> bool {
    matches!(
        action,
        RouteAction::FastCgi { .. }
            | RouteAction::Uwsgi { .. }
            | RouteAction::Scgi { .. }
            | RouteAction::Memcached { .. }
    )
}

fn upstream_slots<'a>(
    config: &'a Config,
    route: &'a RouteConfig,
) -> [(&'static str, Option<&'a crate::config::UpstreamConfig>); 8] {
    let (origin, shield) = match &route.action {
        RouteAction::Proxy { upstream, cache } => (
            Some(upstream.as_str()),
            cache
                .as_ref()
                .and_then(|id| config.caches.get(id))
                .and_then(|cache| cache.origin_shield_upstream.as_deref()),
        ),
        _ => (None, None),
    };
    let inference = config.server.inference.as_ref().and_then(|settings| {
        let profile = settings.routes.get(route.id.as_ref()?)?;
        Some((settings, profile))
    });
    [
        ("upstream_tls", origin),
        ("cache_shield_tls", shield),
        (
            "external_auth_tls",
            route
                .auth_request
                .as_ref()
                .map(|auth| auth.upstream.as_str()),
        ),
        (
            "jwks_tls",
            route
                .auth_jwt
                .as_ref()
                .and_then(|auth| auth.jwks_upstream.as_deref()),
        ),
        (
            "mirror_tls",
            route.mirror.as_ref().map(|mirror| mirror.upstream.as_str()),
        ),
        (
            "quota_service_tls",
            inference
                .and_then(|(settings, _)| settings.quota_service.as_ref())
                .map(|service| service.upstream.as_str()),
        ),
        (
            "tokenizer_service_tls",
            inference
                .and_then(|(_, profile)| profile.tokenizer.as_ref())
                .map(|service| service.upstream.as_str()),
        ),
        (
            "cancel_service_tls",
            inference
                .and_then(|(_, profile)| profile.cancel.as_ref())
                .map(|service| service.upstream.as_str()),
        ),
    ]
    .map(|(control, id)| {
        (
            control,
            id.and_then(|id| config.upstreams.iter().find(|upstream| upstream.id == id)),
        )
    })
}
