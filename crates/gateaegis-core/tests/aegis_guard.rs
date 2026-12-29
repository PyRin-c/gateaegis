//! Aegis Guard checks at the router, control plane, and journal boundaries.

#![allow(clippy::expect_used)]

use std::{fs, net::SocketAddr};

use gateaegis_core::aegis_guard::{AegisPolicy, FindingKind};
use gateaegis_core::config::Config;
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

const PREFIX: &str = "host = 'api.example.test'\npath_prefix = '/private'";
const AUTH: &str = "required_auth = 'basic'";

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
