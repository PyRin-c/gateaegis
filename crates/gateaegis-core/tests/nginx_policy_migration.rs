//! Compare migration assessments with the HTTP router and publication gate on loopback.

#![allow(clippy::expect_used)]

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use gateaegis_core::Error;
use gateaegis_core::access_log::{AccessLogConfig, AccessLogSink};
use gateaegis_core::acl::ErrorPageTarget;
use gateaegis_core::acme::local::{Authority, Purpose};
use gateaegis_core::aegis_guard::migration_diff::{ChangeKind, compare};
use gateaegis_core::aegis_guard::{AegisPolicy, FindingKind};
use gateaegis_core::config::{Config, RouteAction};
use gateaegis_core::migrate_nginx::{migrate_nginx_conf, migrate_nginx_with_security_coverage};
use gateaegis_core::router::RouteTable;
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{build_tcp_client_config, load_client_identity_from_der};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

const ROUTES: &str = r#"
http {
    server {
        listen 127.0.0.1:0;
        server_name *.example.test;
        location /private { return 200 wildcard; }
    }
    server {
        listen 127.0.0.1:0;
        server_name api.example.test;
        auth_basic fixture;
        auth_basic_user_file "AUTH_FILE";
        allow 127.0.0.1; deny all;
        location /private { return 200 original; }
        location /private/deep { return 200 deep; }
        location = /private/health { return 200 exact; }
        location = /denied { deny all; allow 127.0.0.1; return 200 unreachable; }
    }
    server {
        listen 127.0.0.1:0;
        server_name public.example.test;
        location /private { return 200 public; }
    }
}
"#;

fn converted(source: &str) -> Config {
    let migration = migrate_nginx_conf(source).expect("convert nginx");
    Config::from_toml_str(&migration.toml).expect("validate resulting TOML")
}

fn policy(mode: &str, scope: &str) -> AegisPolicy {
    AegisPolicy::from_toml_str(&format!(
        "version = 1\nmode = '{mode}'\n[[scopes]]\nhost = 'api.example.test'\n{scope}"
    ))
    .expect("independent policy")
}

async fn request(addr: SocketAddr, host: &str, path: &str, authenticate: bool) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let authorization = if authenticate {
        "Authorization: Basic Zml4dHVyZTpmaXh0dXJl\r\n"
    } else {
        ""
    };
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\n{authorization}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("request");
    let mut output = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut output))
        .await
        .expect("response deadline")
        .expect("response");
    output
}

async fn check_initial_traffic(addr: SocketAddr) {
    for (host, path, expected) in [
        ("api.example.test", "/private/health", "exact"),
        ("api.example.test", "/private/deep/child", "deep"),
        ("public.example.test", "/private", "public"),
        ("other.example.test", "/private", "wildcard"),
    ] {
        let response = request(addr, host, path, true).await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with(expected), "{response}");
    }
    assert!(
        request(addr, "api.example.test", "/private/health", false)
            .await
            .starts_with("HTTP/1.1 401 ")
    );
    assert!(
        request(addr, "api.example.test", "/denied", true)
            .await
            .starts_with("HTTP/1.1 403 ")
    );
}

#[tokio::test]
async fn nginx_policy_matches_router_and_preserves_generation_until_recovery() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let auth = dir.path().join("users");
    fs::write(&auth, "fixture:plain:fixture\n").expect("fixture user");
    let source = ROUTES.replace("AUTH_FILE", &auth.to_string_lossy().replace('\\', "/"));
    let initial = converted(&source);
    let scope =
        "path_prefix = '/private'\nrequired_auth = 'basic'\nallowed_client_cidrs = ['127.0.0.1']";
    let guard = policy("strict", scope);
    assert!(guard.evaluate(&initial).allowed);
    let router = RouteTable::compile(&initial.routes);
    let listener = &initial.listeners[0].id;
    let exact = router
        .match_request(listener, "api.example.test", "/private/health")
        .expect("matched exact route");
    assert!(matches!(exact.action, RouteAction::FixedResponse { body, .. } if body == "exact"));
    let wildcard = router
        .match_request(listener, "other.example.test", "/private/health")
        .expect("matched wildcard");
    assert!(
        matches!(wildcard.action, RouteAction::FixedResponse { body, .. } if body == "wildcard")
    );
    let server = ServerBuilder::new(initial.clone())
        .with_aegis_policy(guard)
        .build()
        .expect("accepted startup")
        .start()
        .await
        .expect("start loopback");
    let addr = server.bound_listeners()[0].local_addr;
    check_initial_traffic(addr).await;

    let missing =
        converted(&source.replace("return 200 exact;", "auth_basic off; return 200 exact;"));
    let broad = converted(&source.replace("allow 127.0.0.1; deny all;", "allow all; deny all;"));
    let regex = converted(&source.replace(
        "location /private/deep",
        "location ~ ^/private/[0-9]+$ { return 200 regex; } location /private/deep",
    ));
    let difference = compare(&initial, &missing).expect("security comparison");
    assert!(
        difference
            .changes
            .iter()
            .any(|change| change.kind == ChangeKind::Weakened
                && change.control == "local_authentication")
    );
    for (candidate, code, kind) in [
        (
            missing,
            "route_authentication_required",
            FindingKind::Violation,
        ),
        (broad, "client_acl_ceiling_exceeded", FindingKind::Violation),
        (regex, "dynamic_path_selection", FindingKind::Unknown),
    ] {
        let expected = policy("strict", scope).evaluate(&candidate);
        assert!(
            expected
                .findings
                .iter()
                .any(|finding| finding.code == code && finding.kind == kind)
        );
        let rejected = server.reload_config(candidate, false).await;
        assert!(matches!(rejected, Err(Error::AegisPolicy(report)) if *report == expected));
        assert_eq!(server.current_generation(), 1);
        assert!(
            request(addr, "api.example.test", "/private", true)
                .await
                .ends_with("original")
        );
    }

    let recovered = converted(&source.replace("return 200 original;", "return 200 recovered;"));
    assert_eq!(
        server
            .reload_config(recovered, false)
            .await
            .expect("accepted recovery")
            .generation,
        2
    );
    assert!(
        request(addr, "api.example.test", "/private", true)
            .await
            .ends_with("recovered")
    );
    assert!(
        request(addr, "api.example.test", "/private", false)
            .await
            .starts_with("HTTP/1.1 401 ")
    );
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn nginx_route_access_log_override_inherits_global_masking() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let log_path = dir.path().join("access.jsonl");
    let mut before = converted(
        r"
        http { server { listen 127.0.0.1:0; server_name api.example.test;
            location / { return 200 ok; } } }
    ",
    );
    before.server.access_log = Some(AccessLogConfig {
        redact_path: true,
        ..AccessLogConfig::default()
    });
    let mut inherited = before.clone();
    inherited.routes[0].access_log = Some(AccessLogConfig {
        enabled: true,
        sink: AccessLogSink::File {
            path: log_path.clone(),
            max_bytes: None,
            max_backups: 0,
        },
        ..AccessLogConfig::default()
    });
    let guard = policy("enforce", "path_prefix = '/'\nrequire_path_masking = true");
    assert!(guard.evaluate(&before).allowed);
    assert!(guard.evaluate(&inherited).allowed);
    let diff = compare(&before, &inherited).expect("security comparison");
    assert!(
        diff.changes
            .iter()
            .all(|change| change.control != "access_path_masking")
    );
    assert!(
        diff.changes
            .iter()
            .any(|change| change.control == "access_log"
                && change.kind == ChangeKind::Added
                && change.location.after_route == Some(0))
    );

    let mut exposed = inherited.clone();
    exposed
        .server
        .access_log
        .as_mut()
        .expect("global logger")
        .redact_path = false;
    assert!(
        guard
            .evaluate(&exposed)
            .findings
            .iter()
            .any(|finding| finding.code == "route_access_path_unmasked")
    );
    for (old, new, direction) in [
        (&inherited, &exposed, ChangeKind::Weakened),
        (&exposed, &inherited, ChangeKind::Improved),
    ] {
        let diff = compare(old, new).expect("security comparison");
        assert!(
            diff.changes
                .iter()
                .any(|change| change.control == "access_path_masking"
                    && change.kind == direction
                    && change.location.after_route == Some(0))
        );
    }
    exposed.routes[0]
        .access_log
        .as_mut()
        .expect("route logger")
        .redact_path = true;
    assert!(guard.evaluate(&exposed).allowed);
    assert!(
        compare(&inherited, &exposed)
            .expect("security comparison")
            .changes
            .iter()
            .all(|change| change.control != "access_path_masking")
    );

    check_inherited_access_log(inherited, guard, &log_path).await;
}

async fn check_inherited_access_log(config: Config, guard: AegisPolicy, log_path: &Path) {
    let server = ServerBuilder::new(config)
        .with_aegis_policy(guard)
        .build()
        .expect("guard permits inherited masking")
        .start()
        .await
        .expect("start loopback");
    let address = server.bound_listeners()[0].local_addr;
    assert!(
        request(address, "api.example.test", "/fixture-mask-probe", false)
            .await
            .starts_with("HTTP/1.1 200 ")
    );
    server.shutdown_gracefully().await.expect("shutdown");
    let log: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(log_path).expect("route access log"))
            .expect("one JSON log record");
    assert_eq!(log["uri"], "-");
    assert_eq!(log["request_uri"], "-");
}

#[test]
fn nginx_security_diff_flags_global_error_page_transitions() {
    let before =
        converted("http { server { listen 127.0.0.1:18443; location / { return 200 ok; } } }");
    let mut after = before.clone();
    after.server.error_pages.insert(
        "404".into(),
        ErrorPageTarget::InternalUri {
            uri: "/fixture-error".into(),
            status_override: None,
        },
    );
    for (old, new) in [(&before, &after), (&after, &before), (&after, &after)] {
        let diff = compare(old, new).expect("security comparison");
        assert!(
            diff.changes
                .iter()
                .any(|change| change.control == "dynamic_request_handling"
                    && change.kind == ChangeKind::Unknown
                    && change.location.after_route.is_none())
        );
    }
}

#[test]
fn nginx_security_diff_flags_the_winning_directory_index_transition() {
    let config = converted(
        "server { listen 127.0.0.1:18443 default_server; server_name fallback.test; location /docs/ { root /synthetic; index index.html; } }",
    );
    let selected = config
        .routes
        .iter()
        .position(|route| route.path_prefix.as_deref() == Some("/docs/"))
        .expect("directory route");
    let guard = AegisPolicy::from_toml_str(
        "version = 1\nmode = 'strict'\n[[scopes]]\nhost = 'unlisted.test'\npath_exact = '/docs/'\nrequire_path_masking = true",
    ).expect("directory policy");
    let decision = guard.evaluate(&config);
    assert!(!decision.allowed);
    assert!(decision.findings.iter().any(|finding| {
        finding.code == "internal_route_transition" && finding.kind == FindingKind::Unknown
    }));
    let diff = compare(&config, &config).expect("security comparison");
    assert!(diff.changes.iter().any(|change| {
        change.control == "dynamic_request_handling"
            && change.kind == ChangeKind::Unknown
            && change.location.before_route == Some(selected)
            && change.location.after_route == Some(selected)
    }));
}

#[test]
fn nginx_security_diff_compares_effective_method_sets_and_root_matchers() {
    let source = "http { server { listen 127.0.0.1:18443; location / { limit_except GET { deny all; } return 200 ok; } } }";
    let restricted = converted(source);
    assert_eq!(restricted.routes[0].allowed_methods, ["GET", "HEAD"]);
    let mut open = converted(&source.replace("limit_except GET { deny all; }", ""));
    open.routes[0].path_prefix = None;
    let mut mixed = restricted.clone();
    mixed.routes[0].allowed_methods = vec!["GET".into(), "POST".into()];
    for (old, new, expected) in [
        (&restricted, &open, &[ChangeKind::Weakened][..]),
        (&open, &restricted, &[ChangeKind::Improved]),
        (
            &restricted,
            &mixed,
            &[ChangeKind::Weakened, ChangeKind::Improved],
        ),
    ] {
        let diff = compare(old, new).expect("security comparison");
        assert!(
            diff.changes
                .iter()
                .all(|change| change.control != "winning_route_matcher")
        );
        let changes: Vec<_> = diff
            .changes
            .iter()
            .filter(|change| change.control == "route_allowed_methods")
            .map(|change| change.kind)
            .collect();
        assert_eq!(changes, expected);
    }
    mixed.routes[0].allowed_methods = vec![" HEAD ".into(), "GET".into(), "GET".into()];
    let diff = compare(&restricted, &mixed).expect("security comparison");
    assert!(
        diff.changes
            .iter()
            .all(|change| change.control != "route_allowed_methods")
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn nginx_default_server_slash_redirect_agrees_with_guard_and_security_diff() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let auth = dir.path().join("users");
    fs::write(&auth, "fixture:plain:fixture\n").expect("fixture user");
    let source = r"
        http {
            server {
                listen 127.0.0.1:0;
                server_name first.test;
                location = /private { return 200 first; }
            }
            server {
                listen 127.0.0.1:0 default_server;
                server_name fallback.test;
                location / { return 200 fallback; }
                EXTRA_LOCATION
            }
        }
    ";
    let before = converted(&source.replace("EXTRA_LOCATION", ""));
    let location = format!(
        r#"location /private/ {{
            auth_basic fixture;
            auth_basic_user_file "{}";
            proxy_pass http://127.0.0.1:9;
        }}"#,
        auth.to_string_lossy().replace('\\', "/")
    );
    let after = converted(&source.replace("EXTRA_LOCATION", &location));
    let guard = || {
        AegisPolicy::from_toml_str(
            "version=1\nmode='strict'\n[[scopes]]\nhost='unlisted.test'\npath_exact='/private'\nrequired_auth='basic'",
        )
        .expect("independent policy")
    };
    assert!(
        guard()
            .evaluate(&before)
            .findings
            .iter()
            .any(|finding| finding.code == "route_authentication_required")
    );
    assert!(guard().evaluate(&after).allowed);

    let original = before
        .routes
        .iter()
        .position(|route| {
            route.host == "fallback.test" && route.path_prefix.as_deref() == Some("/")
        })
        .expect("old default location");
    let redirect = after
        .routes
        .iter()
        .position(|route| route.path_prefix.as_deref() == Some("/private/"))
        .expect("new slash redirect location");
    let diff = compare(&before, &after).expect("security comparison");
    for (control, kind) in [
        ("local_authentication", ChangeKind::Improved),
        ("nginx_slash_redirect", ChangeKind::Unknown),
    ] {
        assert!(diff.changes.iter().any(|change| {
            change.control == control
                && change.kind == kind
                && change.location.before_route == Some(original)
                && change.location.after_route == Some(redirect)
        }));
    }
    assert!(matches!(
        ServerBuilder::new(before.clone())
            .with_aegis_policy(guard())
            .build(),
        Err(Error::AegisPolicy(_))
    ));
    let old = ServerBuilder::new(before)
        .build()
        .expect("build baseline")
        .start()
        .await
        .expect("start baseline");
    assert!(
        request(
            old.bound_listeners()[0].local_addr,
            "unlisted.test",
            "/private",
            false
        )
        .await
        .ends_with("fallback")
    );
    old.shutdown_gracefully().await.expect("stop baseline");
    let new = ServerBuilder::new(after)
        .with_aegis_policy(guard())
        .build()
        .expect("build guarded candidate")
        .start()
        .await
        .expect("start candidate");
    let address = new.bound_listeners()[0].local_addr;
    assert!(
        request(address, "first.test", "/private", false)
            .await
            .ends_with("first")
    );
    assert!(
        request(address, "unlisted.test", "/private", false)
            .await
            .starts_with("HTTP/1.1 401 ")
    );
    let response = request(address, "unlisted.test", "/private?keep=1", true).await;
    assert!(response.starts_with("HTTP/1.1 301 "), "{response}");
    assert!(
        response.contains(&format!(
            "location: http://unlisted.test:{}/private/?keep=1\r\n",
            address.port()
        )),
        "{response}"
    );
    new.shutdown_gracefully().await.expect("stop candidate");
}

#[test]
fn nginx_security_diff_covers_multi_label_wildcard_against_native_baseline() {
    let mut after = converted(
        r"
        server { listen 127.0.0.1:18443 default_server; server_name fallback.test;
            return 200 fallback; }
        server { listen 127.0.0.1:18443; server_name *.example.test;
            return 200 wildcard; }
        ",
    );
    let wildcard = after
        .routes
        .iter()
        .position(|route| route.host == "*.example.test")
        .expect("nginx wildcard route");
    after.routes[wildcard].auth_basic =
        Some(toml::from_str("users = {fixture = 'plain:fixture'}").expect("fixture auth"));
    let mut before = after.clone();
    for route in &mut before.routes {
        route.nginx = None;
        if route.host == "fallback.test" {
            route.host = "*".into();
        }
    }
    let diff = compare(&before, &after).expect("security comparison");
    assert!(diff.changes.iter().any(|change| {
        change.control == "local_authentication"
            && change.kind == ChangeKind::Improved
            && change.location.before_route == Some(0)
            && change.location.after_route == Some(wildcard)
    }));
}

#[test]
fn nginx_security_coverage_flags_log_destinations_and_location_boundaries() {
    let source = r"http {
        access_log /var/log/fixture-$host.log combined if=$enabled;
        server { listen 127.0.0.1:18443;
            access_log syslog:server=127.0.0.1 combined;
            location /private { return 200 ok; }
            location ^~ /protected { return 200 ok; }
            location = /exact { return 200 ok; }
            location /prefix/ { return 200 ok; }
        }
    }";
    let (_, unknowns) = migrate_nginx_with_security_coverage(source).expect("nginx coverage");
    let lines = |code| {
        unknowns
            .iter()
            .filter(|item| item.code == code)
            .map(|item| item.line)
            .collect::<Vec<_>>()
    };
    assert_eq!(lines("nginx_access_log_destination"), [2, 4]);
    assert_eq!(lines("nginx_access_log_conditions"), [2]);
    assert_eq!(lines("nginx_location_prefix_boundary"), [5, 6]);
}

#[test]
fn nginx_security_diff_flags_incomplete_upstream_verification_and_analysis_limits() {
    let incomplete = converted(
        r"
        http { server { listen 127.0.0.1:18443 ssl; server_name api.example.test;
            ssl_certificate fixture-cert.pem; ssl_certificate_key fixture-key.pem;
            ssl_protocols TLSv1.2 TLSv1.3;
            location / { proxy_pass https://origin.example.test; } } }
    ",
    );
    let mut baseline = incomplete.clone();
    baseline.upstreams[0].trust_bundle = Some("fixture-upstream-ca.pem".into());
    baseline
        .tls_profiles
        .get_mut("nginx_compat_tls12")
        .expect("TLS profile")
        .min_version = gateaegis_tls::MinTlsVersion::Tls13;
    let expected = policy(
        "strict",
        "path_exact = '/'\nmin_tls_version = '1.3'\nrequire_verified_https = true",
    );
    assert!(expected.evaluate(&baseline).allowed);
    let rejected = expected.evaluate(&incomplete);
    assert!(rejected.findings.iter().any(|finding| finding.code
        == "upstream_verification_undetermined"
        && finding.kind == FindingKind::Unknown));
    assert!(rejected.findings.iter().any(|finding| finding.code
        == "ingress_tls_version_below_minimum"
        && finding.kind == FindingKind::Violation));
    let diff = compare(&baseline, &incomplete).expect("security comparison");
    for (kind, control) in [
        (ChangeKind::Removed, "upstream_trust_bundle"),
        (ChangeKind::Unknown, "upstream_tls"),
        (ChangeKind::Weakened, "listener_tls_profile"),
    ] {
        assert!(
            diff.changes
                .iter()
                .any(|change| change.kind == kind && change.control == control)
        );
    }

    let template = baseline.routes[0].clone();
    baseline.routes = (0..4096)
        .map(|index| {
            let mut route = template.clone();
            route.path_prefix = None;
            route.path_exact = Some(format!("/fixture-{index}"));
            route
        })
        .collect();
    baseline
        .validate()
        .expect("large baseline is semantically valid");
    let diff = compare(&baseline, &incomplete).expect("bounded comparison");
    assert!(diff.changes.iter().any(
        |change| change.control == "route_analysis_limit" && change.kind == ChangeKind::Unknown
    ));
}

async fn check_tls_traffic(addr: SocketAddr, connector: tokio_rustls::TlsConnector) {
    let socket = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut tls = connector
        .connect("api.example.test".try_into().expect("server name"), socket)
        .await
        .expect("TLS handshake");
    tls.write_all(b"GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("TLS request");
    let mut status = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        BufReader::new(tls).read_line(&mut status),
    )
    .await
    .expect("TLS response deadline")
    .expect("TLS status");
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
}

#[tokio::test]
async fn nginx_policy_distinguishes_nonempty_and_empty_carbon_listener_client_ca() {
    let dir = tempfile::tempdir().expect("synthetic TLS fixture directory");
    let edge_path = dir.path().join("edge.pem");
    let root_path = dir.path().join("clients.pem");
    let source = r#"
        http { server { listen 127.0.0.1:0 ssl; server_name api.example.test;
            ssl_certificate "EDGE"; ssl_certificate_key "EDGE";
            ssl_client_certificate "CLIENT_ROOT"; ssl_verify_client on;
            location / { return 200 ok; } } }
    "#;
    let candidate = converted(
        &source
            .replace("EDGE", &edge_path.to_string_lossy().replace('\\', "/"))
            .replace(
                "CLIENT_ROOT",
                &root_path.to_string_lossy().replace('\\', "/"),
            ),
    );
    let scope = "path_exact = '/'\nmin_tls_version = '1.3'\nrequire_mtls = true";
    assert!(policy("strict", scope).evaluate(&candidate).allowed);
    let listener = &candidate.listeners[0];
    let spec = &candidate.tls_profiles[listener.tls_profile.as_ref().expect("TLS profile")];
    let edge_root = Authority::create(Purpose::Server).expect("test server root");
    let edge_ca = Authority::open(Purpose::Server, &edge_root.certificate, edge_root.key)
        .expect("test server issuer");
    let hosts = vec!["api.example.test".to_owned()];
    let edge = edge_ca
        .server(&hosts)
        .expect("test server certificate")
        .bundle();
    fs::write(&edge_path, edge.as_bytes()).expect("write ephemeral test identity");
    let root = Authority::create(Purpose::Device).expect("synthetic client root");
    fs::write(&root_path, Authority::trust_pem(&root.certificate)).expect("write test public root");
    let client_ca =
        Authority::open(Purpose::Device, &root.certificate, root.key).expect("test client issuer");
    let client = client_ca
        .device("fixture")
        .expect("test client certificate");
    let identity = load_client_identity_from_der(
        vec![client.certificate.into()],
        PrivatePkcs8KeyDer::from(client.key.to_vec()).into(),
        spec,
    )
    .expect("load client identity");
    let (client, _) = build_tcp_client_config(
        spec,
        &[edge_root.certificate.into()],
        Some(&identity),
        vec![b"http/1.1".to_vec()],
    )
    .expect("build test client");
    let builder = || ServerBuilder::new(candidate.clone());
    assert!(builder().build().is_ok());

    let server = builder()
        .with_aegis_policy(policy("strict", scope))
        .with_in_memory_listener_client_ca(&listener.id, vec![root.certificate.into()])
        .build()
        .expect("nonempty override satisfies strict mTLS")
        .start()
        .await
        .expect("start TLS listener");
    assert!(server.bound_listeners()[0].tls_enabled);
    check_tls_traffic(
        server.bound_listeners()[0].local_addr,
        tokio_rustls::TlsConnector::from(Arc::new(client)),
    )
    .await;
    assert_eq!(
        server
            .reload_config(candidate.clone(), false)
            .await
            .expect("reload mTLS")
            .generation,
        2
    );
    server.shutdown_gracefully().await.expect("shutdown");

    let empty = || builder().with_in_memory_listener_client_ca(&listener.id, Vec::new());
    assert!(
        matches!(empty().with_aegis_policy(policy("strict", scope)).build(),
        Err(Error::AegisPolicy(report)) if report.findings.iter().any(|finding| finding.kind == FindingKind::Unknown && finding.code == "ingress_mtls_verification_undetermined"))
    );
    for mode in ["observe", "enforce"] {
        assert!(matches!(
            empty().with_aegis_policy(policy(mode, scope)).build(),
            Err(Error::Tls(_))
        ));
    }
    assert!(matches!(empty().build(), Err(Error::Tls(_))));
}
