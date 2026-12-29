//! Aegis Guard checks at the router, control plane, and journal boundaries.

#![allow(clippy::expect_used)]

use std::{fs, net::SocketAddr};

use gateaegis_core::aegis_guard::{AegisPolicy, FindingKind};
use gateaegis_core::config::{Config, RouteAction, UpstreamConfig};
use gateaegis_core::proxy::UpstreamScheme;
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::{Error, admin::AdminClient, admin::config_digest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const EDGE: &str = r#"
[[listeners]]
id = "edge"
bind = "127.0.0.1:0"
protocol = "http"

[[routes]]
id = "original"
listener = "edge"
host = "*"
path_prefix = "/private"
auth_basic = {users = {alice = "plain:aegis-secret-marker"}}
action = {type = "fixed_response", status = 200, body = "original body"}
"#;

fn policy(mode: &str, selector: &str, controls: &str) -> AegisPolicy {
    AegisPolicy::from_toml_str(&format!(
        "version = 1\nmode = '{mode}'\n[[scopes]]\n{selector}\n{controls}"
    ))
    .expect("policy")
}

fn config(text: &str) -> Config {
    Config::from_toml_str(text).expect("valid candidate")
}

fn nginx_guard_config(routes: &str) -> Config {
    config(&format!(
        r#"
[[listeners]]
id = "edge"
bind = "127.0.0.1:0"
protocol = "http"
{routes}
"#
    ))
}

const PREFIX: &str = "host = 'api.example.test'\npath_prefix = '/private'";
const AUTH: &str = "required_auth = 'basic'";
const VERIFIED: &str = "require_verified_https = true";

fn require_https(upstream: &mut UpstreamConfig) {
    upstream.scheme = UpstreamScheme::Https;
    upstream.tls_profile = Some("origin".into());
    upstream.sni_server_name = Some("backend.example.test".into());
    upstream.trust_bundle = Some("test-root.pem".into());
}

fn proxy_config() -> Config {
    config(&format!(
        r#"
[tls_profiles.origin]
[[upstreams]]
id = "backend"
endpoints = [{{addr = "192.0.2.1:443"}}]
{EDGE}
"#
    ))
}

#[test]
fn verified_https_checks_cache_shield_and_each_inference_service() {
    let mut cache_config = proxy_config();
    require_https(&mut cache_config.upstreams[0]);
    let mut shield = cache_config.upstreams[0].clone();
    shield.id = "shield".into();
    shield.scheme = UpstreamScheme::Http;
    shield.tls_profile = None;
    shield.sni_server_name = None;
    shield.trust_bundle = None;
    cache_config.upstreams.push(shield);
    cache_config.caches.insert(
        "fixture".into(),
        toml::from_str("origin_shield_upstream = 'shield'").expect("cache"),
    );
    cache_config.routes[0].action = RouteAction::Proxy {
        upstream: "backend".into(),
        cache: Some("fixture".into()),
    };
    cache_config.validate().expect("valid cache candidate");
    for mode in ["enforce", "strict"] {
        let result = policy(mode, PREFIX, VERIFIED).evaluate(&cache_config);
        assert!(!result.allowed);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.code == "upstream_https_required")
        );
    }
    require_https(&mut cache_config.upstreams[1]);
    assert!(
        policy("strict", PREFIX, VERIFIED)
            .evaluate(&cache_config)
            .allowed
    );

    let mut inference = config(include_str!(
        "../../../examples/gateaegis.inference-routing.toml"
    ));
    inference
        .tls_profiles
        .insert("origin".into(), gateaegis_tls::TlsPolicySpec::default());
    for upstream in &mut inference.upstreams {
        require_https(upstream);
    }
    let selector = "host = '*'\npath_exact = '/v1/chat/completions'";
    for service in ["quota", "tokenizer", "cancel"] {
        let mut candidate = inference.clone();
        let mut auxiliary = proxy_config().upstreams.remove(0);
        auxiliary.id = "control".into();
        candidate.upstreams.push(auxiliary);
        let service_config =
            Some(toml::from_str("upstream = 'control'\npath = '/control'").expect("service"));
        let settings = candidate.server.inference.as_mut().expect("inference");
        let profile = settings.routes.get_mut("chat").expect("profile");
        match service {
            "quota" => settings.quota_service = service_config,
            "tokenizer" => profile.tokenizer = service_config,
            _ => profile.cancel = service_config,
        }
        candidate.validate().expect("valid inference candidate");
        let result = policy("enforce", selector, VERIFIED).evaluate(&candidate);
        assert!(!result.allowed, "{service}");
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.code == "upstream_https_required"),
            "{service}"
        );
        require_https(candidate.upstreams.last_mut().expect("auxiliary"));
        assert!(
            policy("strict", selector, VERIFIED)
                .evaluate(&candidate)
                .allowed,
            "worker selection inside the same HTTPS upstream preserves verification: {service}"
        );
    }
}

#[tokio::test]
async fn strict_accepts_in_memory_upstream_roots_at_startup_and_reload() {
    use gateaegis_core::acme::local::{Authority, Purpose};

    let mut candidate = proxy_config();
    require_https(&mut candidate.upstreams[0]);
    candidate.upstreams[0].trust_bundle = None;
    candidate.routes[0].action = RouteAction::Proxy {
        upstream: "backend".into(),
        cache: None,
    };
    let strict = || policy("strict", PREFIX, VERIFIED);
    assert!(!strict().evaluate(&candidate).allowed);
    let root = Authority::create(Purpose::Server).expect("test CA");
    let handle = ServerBuilder::new(candidate.clone())
        .with_in_memory_upstream_roots("backend", vec![root.certificate.into()])
        .with_aegis_policy(strict())
        .build()
        .expect("strict build with embedded CA")
        .start()
        .await
        .expect("start");
    assert_eq!(
        handle
            .reload_config(candidate.clone(), false)
            .await
            .expect("strict reload")
            .generation,
        2
    );
    handle.shutdown_gracefully().await.expect("shutdown");

    candidate.upstreams[0].trust_bundle = Some("unused-root.pem".into());
    let empty_override = ServerBuilder::new(candidate)
        .with_in_memory_upstream_roots("backend", Vec::new())
        .with_aegis_policy(strict())
        .build();
    assert!(matches!(empty_override, Err(Error::AegisPolicy(_))));
}

#[test]
fn suffixes_cover_nested_prefix_cells_and_canonical_request_paths() {
    let outer = EDGE.replace("path_prefix =", "path_prefix_priority =");
    let nested = outer
        .replace("id = \"original\"", "id = \"nested\"")
        .replace(
            "path_prefix_priority = \"/private\"",
            "path_prefix = \"/private/app\"",
        );
    let scoped = policy("enforce", PREFIX, AUTH);
    for suffix in [".PhP", ".pHp%3a", "/index.php"] {
        let mut candidate = config(&outer);
        candidate.routes.push(config(&nested).routes.remove(0));
        let mut exact = candidate.routes[0].clone();
        exact.id = Some("known-paths".into());
        exact.path_prefix_priority = None;
        exact.path_exact = Some(format!("/private/app/aegis-0/a{suffix}").replace("%3a", "%3A"));
        candidate.routes.push(exact);
        let mut route = candidate.routes[0].clone();
        route.id = Some("suffix".into());
        route.path_prefix_priority = None;
        route.path_suffix = Some(suffix.into());
        route.auth_basic = None;
        candidate.routes.push(route);
        let result = scoped.evaluate(&candidate);
        assert!(!result.allowed, "{suffix}");
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.code == "route_authentication_required")
        );
        candidate.routes.remove(1);
        assert!(
            policy("strict", PREFIX, AUTH).evaluate(&candidate).allowed,
            "{suffix}"
        );
    }

    let mut candidate = config(EDGE);
    let mut never_matches = candidate.routes[0].clone();
    never_matches.id = Some("noncanonical-escape".into());
    never_matches.path_prefix = None;
    never_matches.path_suffix = Some("%41".into());
    never_matches.auth_basic = None;
    candidate.routes.push(never_matches);
    assert!(policy("strict", PREFIX, AUTH).evaluate(&candidate).allowed);
}

#[test]
fn policy_scope_and_network_limits_reject_the_next_entry() {
    let scope = "[[scopes]]\nhost = '*'\npath_exact = '/private'\nrequired_auth = 'basic'\n";
    let document = |count| format!("version = 1\nmode = 'enforce'\n{}", scope.repeat(count));
    assert!(AegisPolicy::from_toml_str(&document(64)).is_ok());
    assert!(matches!(
        AegisPolicy::from_toml_str(&document(65)),
        Err(error) if error.code == "policy_too_many_scopes"
    ));
    for field in ["allowed_client_cidrs", "trusted_proxy_cidrs"] {
        let document = |count| {
            let cidrs = vec!["'192.0.2.0/24'"; count].join(", ");
            let prerequisite = if field == "trusted_proxy_cidrs" {
                "allowed_client_cidrs = []\n"
            } else {
                ""
            };
            format!("version = 1\nmode = 'enforce'\n{scope}{prerequisite}{field} = [{cidrs}]")
        };
        assert!(AegisPolicy::from_toml_str(&document(128)).is_ok());
        assert!(matches!(
            AegisPolicy::from_toml_str(&document(129)),
            Err(error) if error.code == "policy_too_many_networks"
        ));
    }
}

#[test]
fn route_and_acl_analysis_limits_are_violations() {
    use gateaegis_core::acl::{AccessAction, IpAccessRule};

    let exact = "host = 'api.example.test'\npath_exact = '/private'";
    let base = config(EDGE);
    let enforce = policy("enforce", exact, AUTH);
    let duplicates = |count| {
        let mut candidate = base.clone();
        let mut route = base.routes[0].clone();
        route.id = None;
        candidate.routes = vec![route; count];
        candidate.validate().expect("valid declarations");
        candidate
    };
    assert!(enforce.evaluate(&duplicates(4096)).allowed);
    let too_many = duplicates(4097);
    let result = enforce.evaluate(&too_many);
    assert!(!result.allowed);
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.code == "route_analysis_limit" && f.kind == FindingKind::Violation)
    );
    assert!(policy("observe", exact, AUTH).evaluate(&too_many).allowed);

    // 1,024 routes and 1,024 probes in one host bucket spend exactly the match-work budget.
    let mut work = duplicates(1024);
    for (index, route) in work.routes.iter_mut().enumerate().skip(1) {
        route.path_prefix = None;
        route.path_exact = Some(format!("/private/case-{index}"));
    }
    // The prefix root contributes its own boundary, descendant root, and open-cell probe.
    // Remove two extra boundaries without changing the route count.
    work.routes[1022].path_exact = work.routes[1].path_exact.clone();
    work.routes[1023].path_exact = work.routes[2].path_exact.clone();
    let prefix_policy = policy("enforce", PREFIX, AUTH);
    assert!(prefix_policy.evaluate(&work).allowed);
    work.routes[1023].path_exact = Some("/private/new-boundary".into());
    assert!(
        prefix_policy
            .evaluate(&work)
            .findings
            .iter()
            .any(|f| f.code == "route_analysis_limit")
    );

    let acl = policy(
        "enforce",
        exact,
        "allowed_client_cidrs = ['192.0.2.0/24']\ntrusted_proxy_cidrs = ['192.0.2.0/24']",
    );
    let mut candidate = base;
    let rule = IpAccessRule {
        action: AccessAction::Deny,
        cidr: "0.0.0.0/0".into(),
    };
    candidate.server.access_rules = vec![rule; 4095];
    candidate.server.access_rules.insert(
        0,
        IpAccessRule {
            action: AccessAction::Deny,
            cidr: "all".into(),
        },
    );
    candidate.server.trusted_proxies = vec!["192.0.2.1".into(); 4095];
    assert!(acl.evaluate(&candidate).allowed);
    candidate.routes[0].access_rules.push(IpAccessRule {
        action: AccessAction::Deny,
        cidr: "::/0".into(),
    });
    candidate.server.trusted_proxies.push("192.0.2.1".into());
    let result = acl.evaluate(&candidate);
    assert!(!result.allowed);
    for code in ["client_acl_analysis_limit", "trusted_proxy_analysis_limit"] {
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.code == code && f.kind == FindingKind::Violation)
        );
    }
}

#[test]
fn startup_policy_modes_and_unknown_routing() {
    let old = config(EDGE);
    let mut unauthenticated = old.clone();
    unauthenticated.routes[0].auth_basic = None;
    for (mode, allowed) in [("observe", true), ("enforce", false), ("strict", false)] {
        let policy = policy(mode, PREFIX, AUTH);
        assert!(policy.evaluate(&old).allowed);
        let result = policy.evaluate(&unauthenticated);
        assert_eq!(result.allowed, allowed);
        assert!(
            result
                .findings
                .iter()
                .any(|reason| reason.code == "route_authentication_required")
        );
        let server = ServerBuilder::new(unauthenticated.clone())
            .with_aegis_policy(policy)
            .build();
        assert_eq!(server.is_ok(), allowed);
    }
    assert!(ServerBuilder::new(unauthenticated).build().is_ok());

    let mut dynamic = old.clone();
    dynamic.routes[0].rewrites = vec![gateaegis_core::acl::RewriteRuleConfig {
        pattern: "^/private(.*)$".into(),
        replacement: "/somewhere$1".into(),
        flag: gateaegis_core::acl::RewriteFlag::Last,
    }];
    for (mode, allowed) in [("observe", true), ("enforce", true), ("strict", false)] {
        let report = policy(mode, PREFIX, AUTH).evaluate(&dynamic);
        assert_eq!(report.allowed, allowed);
        assert!(
            report
                .findings
                .iter()
                .any(|reason| reason.kind == FindingKind::Unknown
                    && reason.code == "internal_route_transition")
        );
    }
}

#[test]
fn precedence_exact_longer_prefix_wildcard_reorder_and_fallthrough() {
    let scope = policy(
        "enforce",
        "host = '*.example.test'\npath_prefix = '/private'",
        AUTH,
    );
    let old = config(EDGE);
    assert!(scope.evaluate(&old).allowed);
    for matcher in [
        "path_exact = '/private/admin'",
        "path_prefix_priority = '/private/admin'",
        "path_regex = '^/private$'",
        "path_suffix = '.php'",
    ] {
        let next = config(&format!(
            "{EDGE}\n[[routes]]\nid = 'another-name'\nlistener = 'edge'\nhost = 'api.example.test'\n{matcher}\naction = {{type = 'fixed_response', status = 200}}"
        ));
        let change = scope.diff(&old, &next);
        assert!(change.before.allowed);
        assert!(!change.after.allowed, "{matcher}");
        assert!(
            change
                .introduced
                .iter()
                .any(|reason| reason.code == "route_authentication_required")
        );
    }
    let mut duplicate = old.routes[0].clone();
    duplicate.id = Some("new-declaration".into());
    duplicate.auth_basic = None;
    let mut reordered = old.clone();
    reordered.routes.push(duplicate);
    assert!(scope.evaluate(&reordered).allowed);
    reordered.routes.swap(0, 1);
    assert!(!scope.evaluate(&reordered).allowed);
    reordered.routes.clear();
    assert!(
        scope
            .evaluate(&reordered)
            .findings
            .iter()
            .any(|reason| reason.code == "protected_route_missing")
    );
}

#[test]
fn guard_checks_the_migrated_default_server_for_an_unmatched_host() {
    let migration = gateaegis_core::migrate_nginx_conf(
        r"
        server { listen 8080; server_name named.test; return 200 named; }
        server { listen 8080 default_server; server_name default.test; return 200 fallback; }
        ",
    )
    .expect("migrate virtual hosts");
    assert!(
        !migration.has_manual_actions(),
        "{:?}",
        migration.diagnostics
    );
    let mut migrated = config(&migration.toml);
    let scope = policy(
        "enforce",
        "host = 'api.example.test'\npath_exact = '/private'",
        AUTH,
    );
    let auth = config(EDGE).routes.remove(0).auth_basic;
    for route in &mut migrated.routes {
        if route.host == "named.test" {
            route.auth_basic.clone_from(&auth);
        }
    }

    let routes = gateaegis_core::router::RouteTable::compile(&migrated.routes);
    let selected = routes
        .match_request(&migrated.listeners[0].id, "api.example.test", "/private")
        .expect("select migrated default route");
    assert!(
        matches!(selected.action, RouteAction::FixedResponse { body, .. } if body == "fallback")
    );
    let report = scope.evaluate(&migrated);
    assert!(!report.allowed);
    assert!(
        report
            .findings
            .iter()
            .any(|reason| reason.code == "route_authentication_required")
    );

    migrated
        .routes
        .iter_mut()
        .find(|route| route.host == "default.test")
        .expect("migrated default server route")
        .auth_basic = auth;
    assert!(scope.evaluate(&migrated).allowed);
}

#[test]
fn guard_checks_location_boundaries_in_the_selected_nginx_server() {
    let migration = gateaegis_core::migrate_nginx_conf(
        r"
        server { listen 8080; server_name named.test; return 200 named; }
        server {
            listen 8080 default_server;
            server_name default.test;
            root /synthetic;
            location /private { return 200 fallback; }
            location = /private/special { return 200 exact; }
        }
        ",
    )
    .expect("migrate virtual hosts");
    assert!(
        !migration.has_manual_actions(),
        "{:?}",
        migration.diagnostics
    );
    let mut migrated = config(&migration.toml);
    let auth = config(EDGE).routes.remove(0).auth_basic;
    for route in &mut migrated.routes {
        if route.path_exact.as_deref() != Some("/private/special") {
            route.auth_basic.clone_from(&auth);
        }
    }
    let routes = gateaegis_core::router::RouteTable::compile(&migrated.routes);
    for (host, body) in [
        ("named.test", "named"),
        ("default.test", "exact"),
        ("unmatched.test", "exact"),
    ] {
        let selected = routes
            .match_request(&migrated.listeners[0].id, host, "/private/special")
            .expect("select migrated route");
        assert!(
            matches!(selected.action, RouteAction::FixedResponse { body: actual, .. } if actual == body)
        );
        let selector = format!("host = '{host}'\npath_prefix = '/private'");
        for mode in ["observe", "enforce", "strict"] {
            let report = policy(mode, &selector, AUTH).evaluate(&migrated);
            assert_eq!(
                report.allowed,
                body == "named" || mode == "observe",
                "{host}/{mode}"
            );
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|reason| reason.code == "route_authentication_required"),
                body == "exact",
                "{host}/{mode}"
            );
        }
    }
}

#[test]
fn guard_marks_nginx_directory_index_selection_unknown() {
    let mut candidate = nginx_guard_config(
        r#"
[[routes]]
listener = "edge"
host = "app.test"
path_prefix = "/private"
action = {type = "static_files", root = "/synthetic", index = "index.html"}
[routes.nginx]
server = "main"
"#,
    );
    let directory = "host = 'app.test'\npath_exact = '/private/'";
    let file = "host = 'app.test'\npath_exact = '/private'";
    for (mode, allowed) in [("observe", true), ("enforce", true), ("strict", false)] {
        let report = policy(mode, directory, VERIFIED).evaluate(&candidate);
        assert_eq!(report.allowed, allowed, "{mode}: {:?}", report.findings);
        assert_eq!(report.findings.len(), 1, "{mode}: {:?}", report.findings);
        let finding = report.findings.first().expect("index transition finding");
        assert_eq!(finding.kind, FindingKind::Unknown);
        assert_eq!(finding.code, "internal_route_transition");
    }
    let check =
        |selector, candidate: &Config| policy("strict", selector, VERIFIED).evaluate(candidate);
    assert!(check(file, &candidate).findings.is_empty());
    candidate.routes[0].strip_prefix = Some("/private".into());
    let report = check(file, &candidate);
    assert!(!report.allowed);
    assert_eq!(
        report
            .findings
            .first()
            .expect("index transition finding")
            .code,
        "internal_route_transition"
    );

    candidate.routes[0].nginx = None;
    let report = check(directory, &candidate);
    assert!(report.allowed);
    assert!(report.findings.is_empty());
}

#[test]
fn duplicate_nginx_contexts_use_normalized_hosts() {
    let mut candidate = nginx_guard_config(
        r#"
[[routes]]
listener = "edge"
host = "app.test"
path_prefix = "/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "main"
server_return = true
"#,
    );
    let mut fallback = candidate.routes[0].clone();
    let nginx = fallback.nginx.as_mut().expect("nginx config");
    nginx.server_return = false;
    nginx.fallback = true;
    candidate.routes.push(fallback);
    for (first, second) in [("App.Test.", "app.test"), ("  *  ", "*")] {
        candidate.routes[0].host = first.into();
        candidate.routes[1].host = second.into();
        assert!(
            matches!(candidate.validate(), Err(Error::ConfigValidation(message))
            if message.contains("conflicting nginx server context"))
        );
    }
    candidate.routes[1].host = "alias.test".into();
    assert!(candidate.validate().is_ok());
}

#[test]
fn guard_checks_nginx_slash_redirect_boundaries() {
    let mut candidate = nginx_guard_config(
        r#"
[[upstreams]]
id = "dummy"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{addr = "127.0.0.1:9000"}]
[[routes]]
id = "fallback"
listener = "edge"
host = "app.test"
path_prefix = "/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "main"
[[routes]]
id = "slash"
listener = "edge"
host = "app.test"
path_prefix = "/private/child/"
action = {type = "proxy", upstream = "dummy"}
[routes.nginx]
server = "main"
[[routes]]
id = "regex"
listener = "edge"
host = "app.test"
path_regex = "^/private/child/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "main"
"#,
    );
    let auth = config(EDGE).routes.remove(0).auth_basic;
    candidate.routes[0].auth_basic.clone_from(&auth);
    candidate.routes[2].auth_basic.clone_from(&auth);
    let routes = gateaegis_core::router::RouteTable::compile(&candidate.routes);
    for (path, id) in [("/private/child", "slash"), ("/private/child/", "regex")] {
        let selected = routes
            .match_request("edge", "app.test", path)
            .expect("nginx route");
        assert_eq!(selected.id, id);
    }
    let scope = policy(
        "enforce",
        "host = 'app.test'\npath_prefix = '/private'",
        AUTH,
    );
    let report = scope.evaluate(&candidate);
    assert!(!report.allowed);
    assert!(
        report
            .findings
            .iter()
            .any(|reason| reason.code == "route_authentication_required")
    );

    candidate.routes[1].auth_basic = auth;
    assert!(scope.evaluate(&candidate).allowed);
}

#[test]
fn guard_checks_nginx_server_selected_without_a_host() {
    let mut candidate = nginx_guard_config(
        r#"
[[routes]]
id = "fallback"
listener = "edge"
host = "app.test"
path_prefix = "/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "main"
default_server = true
server_return = true
[[routes]]
id = "hostless"
listener = "edge"
host = "*"
path_prefix = "/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "unnamed"
server_return = true
"#,
    );
    let auth = config(EDGE).routes.remove(0).auth_basic;
    candidate.routes[0].auth_basic.clone_from(&auth);
    let routes = gateaegis_core::router::RouteTable::compile(&candidate.routes);
    for (host, id) in [("unmatched.test", "fallback"), ("", "hostless")] {
        let selected = routes
            .match_request("edge", host, "/private")
            .expect("nginx route");
        assert_eq!(selected.id, id);
    }
    let scope = policy("strict", "host = '*'\npath_exact = '/private'", AUTH);
    let report = scope.evaluate(&candidate);
    assert!(!report.allowed);
    assert!(
        report
            .findings
            .iter()
            .any(|reason| reason.code == "route_authentication_required")
    );

    candidate.routes[1].auth_basic = auth;
    assert!(scope.evaluate(&candidate).allowed);
}

#[test]
fn guard_limits_nginx_regex_analysis_to_reachable_locations() {
    let mut candidate = nginx_guard_config(
        r#"
[[routes]]
listener = "edge"
host = "app.test"
path_prefix = "/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "main"
default_server = true
[[routes]]
listener = "edge"
host = "app.test"
path_regex = "^/private/dynamic"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "main"
[[routes]]
id = "server-return"
listener = "edge"
host = "return.test"
path_prefix = "/"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "return"
server_return = true
[[routes]]
listener = "edge"
host = "return.test"
path_regex = "^/private"
action = {type = "fixed_response", status = 200}
[routes.nginx]
server = "return"
"#,
    );
    let auth = config(EDGE).routes.remove(0).auth_basic;
    for route in &mut candidate.routes[..3] {
        route.auth_basic.clone_from(&auth);
    }
    let scope = "host = 'unmatched.test'\npath_prefix = '/private'";
    for (mode, allowed) in [("enforce", true), ("strict", false)] {
        let report = policy(mode, scope, AUTH).evaluate(&candidate);
        assert_eq!(report.allowed, allowed);
        assert_eq!(report.findings.len(), 1);
        let finding = report.findings.first().expect("regex location finding");
        assert_eq!(finding.kind, FindingKind::Unknown);
        assert_eq!(finding.code, "dynamic_path_selection");
    }
    let routes = gateaegis_core::router::RouteTable::compile(&candidate.routes);
    let selected = routes
        .match_request("edge", "return.test", "/private/dynamic")
        .expect("nginx route");
    assert_eq!(selected.id, "server-return");
    let report = policy(
        "strict",
        "host = 'return.test'\npath_prefix = '/private'",
        AUTH,
    )
    .evaluate(&candidate);
    assert!(report.allowed);
    assert!(report.findings.is_empty());
}

#[test]
fn acl_uses_ordered_intersection_defaults_and_both_address_families() {
    let scope = policy(
        "strict",
        PREFIX,
        "allowed_client_cidrs = ['10.0.0.0/8', '2001:db8::/32']\ntrusted_proxy_cidrs = ['127.0.0.1']",
    );
    let mut candidate = config(&format!(
        r#"
[server]
trusted_proxies = ["127.0.0.1"]
access_rules = [
  {{action = "allow", cidr = "::ffff:10.0.0.0/104"}},
  {{action = "allow", cidr = "2001:db8::/32"}},
  {{action = "deny", cidr = "all"}},
]
{EDGE}
"#
    ));
    assert!(scope.evaluate(&candidate).allowed);
    candidate.routes[0].access_rules = candidate.server.access_rules.clone();
    candidate.server.access_rules.pop();
    assert!(scope.evaluate(&candidate).allowed);
    candidate.routes[0].access_rules.pop();
    assert!(
        scope
            .evaluate(&candidate)
            .findings
            .iter()
            .any(|reason| reason.code == "client_acl_ceiling_exceeded")
    );
    candidate.routes[0].access_rules.insert(
        0,
        gateaegis_core::acl::IpAccessRule {
            action: gateaegis_core::acl::AccessAction::Deny,
            cidr: "all".into(),
        },
    );
    assert!(scope.evaluate(&candidate).allowed);
    candidate.server.trusted_proxies.push("127.0.0.0/8".into());
    assert!(
        scope
            .evaluate(&candidate)
            .findings
            .iter()
            .any(|reason| reason.code == "trusted_proxy_ceiling_exceeded")
    );
}

#[test]
fn transport_logs_and_masking_have_independent_requirements() {
    let secure = config(
        r#"
[server.audit_log]
path = "admin.jsonl"
key_file = "audit.key"
[server.security_log]
path = "security.jsonl"
[server.access_log]
redact_path = true
[tls_profiles.safe]
min_version = "1.3"
[[certificates]]
id = "edge-cert"
server_names = ["api.example.test"]
source = {type = "files", certificate = "cert.pem", private_key = "key.pem"}
[[listeners]]
id = "edge"
bind = "127.0.0.1:443"
protocol = "https"
tls_profile = "safe"
client_auth_trust_bundle = "client-ca.pem"
[[upstreams]]
id = "backend"
scheme = "https"
tls_profile = "safe"
sni_server_name = "origin.example.test"
trust_bundle = "upstream-ca.pem"
endpoints = [{addr = "192.0.2.5:443"}]
[[routes]]
listener = "edge"
host = "api.example.test"
path_prefix = "/private"
action = {type = "proxy", upstream = "backend"}
"#,
    );
    let policy = AegisPolicy::from_toml_str(&format!(
        r#"
version = 1
mode = "strict"
require_audit_log = true
require_security_log = true
[[scopes]]
{PREFIX}
min_tls_version = "1.3"
require_mtls = true
require_verified_https = true
require_path_masking = true
"#
    ))
    .expect("policy");
    assert!(policy.evaluate(&secure).allowed);
    let mut masked_by_server = secure.clone();
    masked_by_server.routes[0].access_log = Some(gateaegis_core::access_log::AccessLogConfig {
        enabled: true,
        ..gateaegis_core::access_log::AccessLogConfig::default()
    });
    assert!(policy.evaluate(&masked_by_server).allowed);
    let mut weakened = secure.clone();
    weakened.server.audit_log = None;
    weakened.server.security_log = None;
    weakened
        .server
        .access_log
        .as_mut()
        .expect("access log")
        .redact_path = false;
    weakened.routes[0].access_log = weakened.server.access_log.clone();
    weakened.listeners[0].client_auth_trust_bundle = None;
    weakened
        .tls_profiles
        .get_mut("safe")
        .expect("profile")
        .min_version = gateaegis_tls::MinTlsVersion::Tls12;
    weakened.upstreams[0].scheme = gateaegis_core::proxy::UpstreamScheme::Http;
    weakened.upstreams[0].tls_profile = None;
    weakened.upstreams[0].sni_server_name = None;
    weakened.upstreams[0].trust_bundle = None;
    weakened.validate().expect("otherwise valid weakening");
    let report = policy.evaluate(&weakened);
    assert!(!report.allowed);
    for code in [
        "audit_log_required",
        "security_log_required",
        "global_access_path_unmasked",
        "route_access_path_unmasked",
        "ingress_mtls_required",
        "ingress_tls_version_below_minimum",
        "upstream_https_required",
    ] {
        assert!(
            report.findings.iter().any(|reason| reason.code == code),
            "{code}"
        );
    }
}

#[test]
fn policy_input_is_bounded_sanitized_and_distinct_from_config() {
    for text in [
        "version = 2\nmode = 'strict'\nrequire_audit_log = true",
        "version = 1\nmode = 'strict'\nignored = 'aegis-secret-marker'",
        "version = 1\nmode = 'strict'",
        "version = 1\nmode = 'observe'\n[[scopes]]\nhost = '*'\npath_exact = '/%41'\nrequired_auth = 'basic'",
    ] {
        match AegisPolicy::from_toml_str(text) {
            Err(error) => assert!(!format!("{error:?} {error}").contains("aegis-secret-marker")),
            Ok(_) => unreachable!("invalid policy accepted"),
        }
    }
    let directory = tempfile::tempdir().expect("directory");
    assert!(AegisPolicy::load_file(&directory.path().join("missing-aegis-secret-marker")).is_err());
    let large = directory.path().join("large.toml");
    fs::write(&large, " ".repeat(65_537)).expect("write");
    assert!(
        matches!(AegisPolicy::load_file(&large), Err(error) if error.code == "policy_too_large")
    );
    assert!(Config::from_toml_str(&format!("aegis_policy = 'off'\n{EDGE}")).is_err());
}

async fn get(addr: SocketAddr) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /private HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("request");
    let mut output = String::new();
    stream.read_to_string(&mut output).await.expect("response");
    output
}

#[tokio::test]
async fn enforcement_keeps_state_after_programmatic_admin_signal_and_conditional_rejection() {
    let dir = tempfile::tempdir().expect("directory");
    let file = dir.path().join("gateaegis.toml");
    let key = dir.path().join("audit.key");
    let audit = dir.path().join("audit.jsonl");
    let security = dir.path().join("security.jsonl");
    fs::write(&key, [37_u8; 32]).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("key permissions");
    }
    let text = format!(
        r#"
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = '{}'
[server.audit_log]
path = '{}'
key_file = '{}'
[server.security_log]
path = '{}'
{EDGE}
"#,
        dir.path().join("token").display(),
        audit.display(),
        key.display(),
        security.display()
    );
    fs::write(&file, &text).expect("config");
    let guarded = policy("enforce", PREFIX, AUTH);
    let handle = ServerBuilder::new(config(&text))
        .with_config_path(&file)
        .with_aegis_policy(guarded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let admin = handle.bound_admin().expect("admin");
    let client = AdminClient::new(gateaegis_platform::AdminEndpoint::LoopbackToken {
        bind: admin.local_addr.expect("admin address"),
        token_file: admin.token_file.clone().expect("token path"),
    })
    .expect("client");
    let addr = handle.bound_listeners()[0].local_addr;
    let generation = handle.current_generation();
    let weak = text
        .lines()
        .filter(|line| !line.starts_with("auth_basic"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("original body", "aegis-secret-marker");
    fs::write(&file, &weak).expect("candidate");
    let error = handle
        .reload_config_detailed(config(&weak), false)
        .await
        .expect_err("programmatic rejection");
    assert!(!error.published);
    assert_eq!(error.active_generation, generation);
    assert!(matches!(error.error, Error::AegisPolicy(_)));
    assert!(matches!(
        handle.reload_from_signal(&file).await,
        Err(Error::AegisPolicy(_))
    ));
    assert!(
        matches!(client.reload(false).await, Err(Error::AdminPolicyRejected {active_generation}) if active_generation == generation)
    );
    assert!(
        matches!(client.reload_if_current(generation, config_digest(weak.as_bytes())).await,
        Err(Error::AdminPolicyRejected {active_generation}) if active_generation == generation)
    );
    assert_eq!(handle.current_generation(), generation);
    assert!(get(addr).await.starts_with("HTTP/1.1 401"));

    let accepted = text.replace("original body", "permitted update");
    fs::write(&file, &accepted).expect("valid candidate");
    assert_eq!(
        client
            .reload_if_current(generation, config_digest(accepted.as_bytes()))
            .await
            .expect("allowed reload")
            .generation,
        generation + 1
    );
    handle.shutdown_gracefully().await.expect("shutdown");
    let audit_log = fs::read_to_string(&audit).expect("audit");
    let security_log = fs::read_to_string(&security).expect("security");
    for log in [&audit_log, &security_log] {
        assert!(log.contains("aegis_policy_passed"));
        assert!(log.contains("aegis_policy_rejected"));
        assert!(!log.contains("aegis-secret-marker"));
        assert!(!log.contains("/private"));
    }
    assert!(security_log.contains("route_authentication_required"));
    assert!(audit_log.contains("conditional_reload"));
    assert!(audit_log.contains("signal_reload"));
}

#[tokio::test]
async fn observe_applies_violations_and_strict_keeps_the_previous_generation_on_unknown() {
    let old = config(EDGE);
    let mut weakened = old.clone();
    weakened.routes[0].auth_basic = None;
    let handle = ServerBuilder::new(old.clone())
        .with_aegis_policy(policy("observe", PREFIX, AUTH))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    assert_eq!(
        handle
            .reload_config(weakened, false)
            .await
            .expect("observe applies")
            .generation,
        2
    );
    assert!(
        get(handle.bound_listeners()[0].local_addr)
            .await
            .starts_with("HTTP/1.1 200")
    );
    handle.shutdown_gracefully().await.expect("shutdown");

    let handle = ServerBuilder::new(old.clone())
        .with_aegis_policy(policy("strict", PREFIX, AUTH))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let dynamic = config(&EDGE.replace(
        "action = ",
        "rewrites = [{pattern = 'x', replacement = '/any', flag = 'last'}]\naction = ",
    ));
    assert!(matches!(
        handle.reload_config(dynamic, false).await,
        Err(Error::AegisPolicy(_))
    ));
    assert_eq!(handle.current_generation(), 1);
    handle.shutdown_gracefully().await.expect("shutdown");
}
