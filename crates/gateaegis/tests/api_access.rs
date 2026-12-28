//! End-to-end API role authorization and local `OpenAPI` inspection.

use std::{
    error::Error,
    fs, io,
    net::SocketAddr,
    process::{Command, Output},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use gateaegis_core::{
    AccessAction, AddHeaderConfig, Config, Error as ConfigError, ExplainRequest, IpAccessRule,
    ServerBuilder,
    auth::{base64url_encode, hmac_sha256},
    diff_configurations, explain_request,
};
use http::{Request, Response, StatusCode, header, response::Parts};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[path = "api_access/combined.rs"]
mod combined;

type TestResult = Result<(), Box<dyn Error>>;

const LISTENER: &str = r#"
[[listeners]]
id = "edge"
bind = "127.0.0.1:0"
protocol = "http"
"#;
const FIXED_ROUTE: &str = r#"
[[routes]]
id = "orders"
listener = "edge"
host = "api.example.test"
path_exact = "/orders"
allowed_methods = ["GET", "POST", "DELETE", "HEAD", "OPTIONS"]
add_headers = [
    { name = "Allow", value = "OPTIONS", always = true },
    { name = "Cache-Control", value = "public, max-age=600", always = true },
    { name = "Expires", value = "Thu, 01 Jan 2099 00:00:00 GMT", always = true },
    { name = "CDN-Cache-Control", value = "public, max-age=600", always = true },
    { name = "Surrogate-Control", value = "max-age=600", always = true },
]
[routes.action]
type = "fixed_response"
status = 200
body = "confidential-test-value"
"#;
const POLICY: &str = r#"
[server.api_access.orders.GET]
role_header = "X-Verified-Role"
roles = ["reader", "admin"]
[server.api_access.orders.POST]
role_header = "x-verified-role"
roles = ["admin"]
"#;
const JWT_SECRET: &[u8] = b"local test signing key only - 32 bytes or more";
const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "urn:example:orders";
const SHARED_CACHE_OVERRIDES: [&str; 3] = ["expires", "cdn-cache-control", "surrogate-control"];
const CORS_ORIGIN: &str = "https://client.example.test";
const CORS_SETTINGS: &str = r#"
allow_origins = ["https://client.example.test"]
allow_credentials = true
allow_methods = ["GET"]
"#;
const REQUEST_METHOD: &str = "access-control-request-method";
const ALLOW_ORIGIN: &str = "access-control-allow-origin";
const ALLOW_METHODS: &str = "access-control-allow-methods";

fn jwks() -> String {
    json!({"keys": [{
        "kty": "oct", "kid": "test", "alg": "HS256", "k": base64url_encode(JWT_SECRET)
    }]})
    .to_string()
}

fn jwt_config() -> String {
    format!(
        "{LISTENER}{FIXED_ROUTE}{}{}",
        format_args!(
            r#"
[routes.auth_jwt]
allowed_algorithms = ["HS256"]
jwks_json = '{}'
issuer = "{ISSUER}"
audience = "{AUDIENCE}"
leeway_secs = 0
[routes.auth_jwt.forward_claims]
role = "x-verified-role"
"#,
            jwks()
        ),
        POLICY
    )
}

fn signed_token(claims: &str, signing_key: &[u8]) -> String {
    let header = base64url_encode(br#"{"alg":"HS256","kid":"test","typ":"at+jwt"}"#);
    let payload = base64url_encode(claims.as_bytes());
    let input = format!("{header}.{payload}");
    format!(
        "{input}.{}",
        base64url_encode(&hmac_sha256(signing_key, input.as_bytes()))
    )
}

async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(Parts, Bytes), Box<dyn Error>> {
    timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(addr).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(conn);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "api.example.test");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let (parts, body) = sender
            .send_request(request.body(Full::new(Bytes::new()))?)
            .await?
            .into_parts();
        Ok((parts, body.collect().await?.to_bytes()))
    })
    .await?
}

fn assert_private_response(parts: &Parts) {
    assert_eq!(parts.headers[header::CACHE_CONTROL], "private, no-store");
    for header in SHARED_CACHE_OVERRIDES {
        assert!(
            !parts.headers.contains_key(header),
            "{header} on {}",
            parts.status
        );
    }
}

#[test]
fn validates_methods_roles_and_sources_on_named_routes_only() -> TestResult {
    let original = jwt_config();
    let cfg = Config::from_toml_str(&original)?;
    assert_eq!(
        cfg.server.api_access["orders"]["GET"].roles,
        ["reader", "admin"]
    );
    for invalid in [
        original.replace("api_access.orders", "api_access.route_0"),
        original.replace("api_access.orders.POST", "api_access.orders.post"),
        original.replace("api_access.orders.POST", "api_access.orders.CONNECT"),
        original.replace("api_access.orders.POST", "api_access.orders.PATCH"),
        original.replace("roles = [\"admin\"]", "roles = []"),
        original.replace("roles = [\"admin\"]", "roles = [\"reader,admin\"]"),
        original.replace("roles = [\"admin\"]", "roles = [\"reader admin\"]"),
        original.replace("roles = [\"admin\"]", "roles = [\"reader;admin\"]"),
        original.replace("roles = [\"admin\"]", "roles = [\"reader|admin\"]"),
        original.replace("roles = [\"admin\"]", "roles = [\"admin\"]\nextra = true"),
        original.replace("role = \"x-verified-role\"", "role = \"x-other-header\""),
        original.replace(
            "role = \"x-verified-role\"",
            "role = \"x-verified-role\"\nextra = \"X-Verified-Role\"",
        ),
        original.replace("leeway_secs = 0", "allow_no_exp = true"),
        original.replace(&format!("issuer = \"{ISSUER}\""), "issuer = \" \""),
        original.replace(&format!("audience = \"{AUDIENCE}\""), ""),
        original.replace("type = \"fixed_response\"", "type = \"default\""),
    ] {
        assert!(Config::from_toml_str(&invalid).is_err(), "{invalid}");
    }
    let duplicate = format!("{original}{FIXED_ROUTE}");
    assert!(Config::from_toml_str(&duplicate).is_err());
    let legacy = original
        .replace(POLICY, "")
        .replace("leeway_secs = 0", "allow_no_exp = true");
    let legacy = Config::from_toml_str(&legacy)?;
    assert!(!toml::to_string(&legacy)?.contains("api_access"));
    Ok(())
}

#[tokio::test]
async fn jwt_checks_claims_and_roles_and_reloads_atomically() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("gateaegis.toml");
    fs::write(&path, jwt_config())?;
    let handle = ServerBuilder::new(Config::load_file(&path)?)
        .build()?
        .start()
        .await?;
    let addr = handle.bound_listeners()[0].local_addr;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let base = json!({"iss": ISSUER, "aud": AUDIENCE, "exp": now + 120});
    let mut claims = base.clone();
    claims["role"] = json!("reader");
    let reader = format!("Bearer {}", signed_token(&claims.to_string(), JWT_SECRET));

    for (method, expected) in [
        ("GET", StatusCode::OK),
        ("POST", StatusCode::FORBIDDEN),
        ("DELETE", StatusCode::METHOD_NOT_ALLOWED),
        ("HEAD", StatusCode::METHOD_NOT_ALLOWED),
        ("OPTIONS", StatusCode::METHOD_NOT_ALLOWED),
        ("PATCH", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let (parts, body) = send(
            addr,
            method,
            "/orders",
            &[("authorization", &reader), ("x-verified-role", "admin")],
        )
        .await?;
        assert_eq!(parts.status, expected);
        assert_private_response(&parts);
        if expected == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(parts.headers.get_all(header::ALLOW).iter().count(), 1);
            assert_eq!(parts.headers[header::ALLOW], "GET, POST");
        }
        if expected == StatusCode::OK {
            assert_eq!(body, Bytes::from_static(b"confidential-test-value"));
        }
    }
    let (unauthorized, _) = send(addr, "GET", "/orders", &[("x-verified-role", "admin")]).await?;
    assert_eq!(unauthorized.status, StatusCode::UNAUTHORIZED);
    assert_private_response(&unauthorized);
    assert!(unauthorized.headers.contains_key(header::WWW_AUTHENTICATE));
    for (role, expected) in [
        (json!("admin"), StatusCode::OK),
        (json!("Admin"), StatusCode::FORBIDDEN),
        (json!("admin,reader"), StatusCode::FORBIDDEN),
        (json!("admin;reader"), StatusCode::FORBIDDEN),
        (json!(["admin"]), StatusCode::FORBIDDEN),
        (json!(true), StatusCode::FORBIDDEN),
        (Value::Null, StatusCode::FORBIDDEN),
    ] {
        let mut claims = base.clone();
        if !role.is_null() {
            claims["role"] = role;
        }
        let bearer = format!("Bearer {}", signed_token(&claims.to_string(), JWT_SECRET));
        let (parts, _) = send(
            addr,
            "POST",
            "/orders",
            &[("authorization", &bearer), ("x-verified-role", "admin")],
        )
        .await?;
        assert_eq!(parts.status, expected, "{claims}");
    }
    assert_jwt_validation_failures(addr, &claims, now).await?;

    let changed = format!(
        "{}{}",
        jwt_config().replace("roles = [\"reader\", \"admin\"]", "roles = [\"admin\"]"),
        r#"
[server.api_access.orders.HEAD]
role_header = "x-verified-role"
roles = ["reader"]
[server.api_access.orders.OPTIONS]
role_header = "x-verified-role"
roles = ["reader"]
"#
    );
    fs::write(&path, &changed)?;
    handle.reload_from_file(&path, false).await?;
    let (parts, _) = send(addr, "GET", "/orders", &[("authorization", &reader)]).await?;
    assert_eq!(parts.status, StatusCode::FORBIDDEN);
    for method in ["HEAD", "OPTIONS"] {
        let (parts, _) = send(addr, method, "/orders", &[("authorization", &reader)]).await?;
        assert_eq!(parts.status, StatusCode::OK);
    }
    fs::write(&path, changed.replace("roles = [\"admin\"]", "roles = []"))?;
    assert!(handle.reload_from_file(&path, false).await.is_err());
    let (parts, _) = send(addr, "GET", "/orders", &[("authorization", &reader)]).await?;
    assert_eq!(parts.status, StatusCode::FORBIDDEN);
    handle.shutdown_gracefully().await?;
    Ok(())
}

async fn assert_jwt_validation_failures(addr: SocketAddr, valid: &Value, now: u64) -> TestResult {
    let valid = valid.to_string();
    let duplicate = valid.replacen('{', "{\"role\":\"admin\",", 1);
    let mut rejected = vec![
        signed_token(&duplicate, JWT_SECRET),
        signed_token(&valid, b"different fixture key"),
    ];
    rejected.extend([
        json!({"iss": ISSUER, "aud": AUDIENCE, "exp": now, "role": "admin"}),
        json!({"iss": ISSUER, "aud": AUDIENCE, "role": "admin"}),
        json!({"iss": "https://other.example.test", "aud": AUDIENCE, "exp": now + 120, "role": "admin"}),
        json!({"iss": ISSUER, "aud": "urn:example:other", "exp": now + 120, "role": "admin"}),
    ].into_iter().map(|claims| signed_token(&claims.to_string(), JWT_SECRET)));
    for token in rejected {
        let bearer = format!("Bearer {token}");
        let (parts, _) = send(addr, "GET", "/orders", &[("authorization", &bearer)]).await?;
        assert_eq!(parts.status, StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

#[tokio::test]
async fn unlisted_operation_keeps_strict_jwt_validation() -> TestResult {
    let source = jwt_config();
    let legacy_route = source
        .strip_prefix(LISTENER)
        .and_then(|source| source.strip_suffix(POLICY))
        .ok_or("expected route fixture")?
        .replace("id = \"orders\"", "id = \"legacy\"")
        .replace("path_exact = \"/orders\"", "path_exact = \"/legacy\"");
    let config = Config::from_toml_str(&format!("{source}{legacy_route}"))?;
    let handle = ServerBuilder::new(config).build()?.start().await?;
    let addr = handle.bound_listeners()[0].local_addr;
    let expiry = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 120;
    let claims = format!(
        r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{expiry},"role":"admin","role":"reader"}}"#
    );
    let bearer = format!("Bearer {}", signed_token(&claims, JWT_SECRET));
    for (method, path, status) in [
        ("GET", "/orders", StatusCode::UNAUTHORIZED),
        ("DELETE", "/orders", StatusCode::UNAUTHORIZED),
        ("PATCH", "/orders", StatusCode::METHOD_NOT_ALLOWED),
        ("GET", "/legacy", StatusCode::OK),
    ] {
        let (response, _) = send(addr, method, path, &[("authorization", &bearer)]).await?;
        assert_eq!(response.status, status, "{method} {path}");
        if status == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(response.headers[header::ALLOW], "GET, POST");
            assert!(!response.headers.contains_key(header::WWW_AUTHENTICATE));
        }
    }
    handle.shutdown_gracefully().await?;
    Ok(())
}

async fn local_origin() -> io::Result<(SocketAddr, Arc<AtomicUsize>)> {
    let socket = TcpListener::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let forwarded = Arc::new(AtomicUsize::new(0));
    let forwarded_requests = Arc::clone(&forwarded);
    tokio::spawn(async move {
        while let Ok((stream, _)) = socket.accept().await {
            let forwarded_requests = Arc::clone(&forwarded_requests);
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(
                TokioIo::new(stream),
                service_fn(move |req: Request<Incoming>| {
                    if req.uri().path() != "/verify" {
                        forwarded_requests.fetch_add(1, Ordering::Relaxed);
                    }
                    async move { Ok::<_, std::convert::Infallible>(origin_response(&req)) }
                }),
            ));
        }
    });
    Ok((addr, forwarded))
}

fn origin_response(req: &Request<Incoming>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    let headers = response.headers_mut();
    if req.uri().path() == "/verify" {
        assert!(!req.headers().contains_key("x-verified-role"));
        match req
            .headers()
            .get("x-session")
            .and_then(|value| value.to_str().ok())
        {
            Some("reader") => {
                headers.insert("x-verified-role", http::HeaderValue::from_static("reader"));
            }
            Some("multiple") => {
                headers.append("x-verified-role", http::HeaderValue::from_static("reader"));
                headers.append("x-verified-role", http::HeaderValue::from_static("reader"));
            }
            Some("joined") => {
                headers.insert(
                    "x-verified-role",
                    http::HeaderValue::from_static("reader, admin"),
                );
            }
            Some("missing") => {}
            _ => {
                headers.insert(
                    header::WWW_AUTHENTICATE,
                    http::HeaderValue::from_static("Bearer realm=\"session\""),
                );
                *response.status_mut() = StatusCode::UNAUTHORIZED;
            }
        }
    } else {
        headers.insert(
            header::CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=600"),
        );
        headers.insert(
            header::EXPIRES,
            http::HeaderValue::from_static("Thu, 01 Jan 2099 00:00:00 GMT"),
        );
        for name in ["cdn-cache-control", "surrogate-control"] {
            headers.insert(name, http::HeaderValue::from_static("max-age=600"));
        }
        let verified_role = req
            .headers()
            .get("x-verified-role")
            .map(http::HeaderValue::as_bytes);
        assert_eq!(verified_role, Some(b"reader".as_slice()));
        *response.body_mut() = Full::new(Bytes::from_static(b"origin"));
        if req.headers().contains_key("x-origin-error") {
            *response.status_mut() = StatusCode::NOT_FOUND;
        }
    }
    response
}

fn subrequest_config(origin: SocketAddr, root: &str) -> String {
    format!(
        r#"
{LISTENER}
[[upstreams]]
id = "loopback"
scheme = "http"
endpoints = [{{ addr = "{origin}" }}]
allowed_cidrs = ["127.0.0.0/8"]

[[routes]]
id = "origin"
listener = "edge"
host = "api.example.test"
path_exact = "/proxy"
[routes.action]
type = "proxy"
upstream = "loopback"
[routes.auth_request]
upstream = "loopback"
uri = "/verify"
copy_headers = ["X-Verified-Role"]

[[routes]]
id = "files"
listener = "edge"
host = "api.example.test"
path_exact = "/index.html"
[routes.action]
type = "static_files"
root = {root}
[routes.auth_request]
upstream = "loopback"
uri = "/verify"
copy_headers = ["X-Verified-Role"]

[[routes]]
listener = "edge"
host = "api.example.test"
path_exact = "/error"
[routes.action]
type = "fixed_response"
status = 404
[routes.error_pages.404]
type = "internal_uri"
uri = "/proxy"

[[routes]]
listener = "edge"
host = "api.example.test"
path_exact = "/rewrite"
rewrites = [{{ pattern = "^/rewrite$", replacement = "/proxy", flag = "last" }}]

[server.api_access.origin.GET]
role_header = "x-verified-role"
roles = ["reader"]
[server.api_access.files.GET]
role_header = "x-verified-role"
roles = ["reader"]
"#
    )
}

#[tokio::test]
async fn subrequest_output_is_single_and_only_authorized_requests_reach_origin() -> TestResult {
    let (origin, forwarded) = local_origin().await?;
    let directory = TempDir::new()?;
    fs::write(directory.path().join("index.html"), "static content")?;
    let root = serde_json::to_string(directory.path().to_str().ok_or("temp dir path")?)?;
    let config = subrequest_config(origin, &root);
    let validated = Config::from_toml_str(&config)?;
    let duplicate = config.replace(
        "copy_headers = [\"X-Verified-Role\"]",
        "copy_headers = [\"X-Verified-Role\", \"x-verified-role\"]",
    );
    assert!(Config::from_toml_str(&duplicate).is_err());
    let overlapping = config.replace(
        "[routes.auth_request]",
        &format!(
            "[routes.auth_jwt]\nissuer = \"{ISSUER}\"\naudience = \"{AUDIENCE}\"\njwks_json = '{}'\n[routes.auth_jwt.forward_claims]\nrole = \"x-verified-role\"\n[routes.auth_request]",
            jwks()
        ),
    );
    assert!(Config::from_toml_str(&overlapping).is_err());
    let cached = config.replace(
        "upstream = \"loopback\"\n[routes.auth_request]",
        "upstream = \"loopback\"\ncache = \"shared\"\n[routes.auth_request]",
    );
    let cached = format!("{cached}\n[caches.shared]\n");
    assert!(Config::from_toml_str(&cached).is_err());
    let mut legacy = toml::from_str::<Config>(&cached)?;
    legacy.server.api_access.clear();
    legacy.validate()?;
    let handle = ServerBuilder::new(validated).build()?.start().await?;
    let addr = handle.bound_listeners()[0].local_addr;
    for target in ["/proxy", "/index.html"] {
        let (accepted, body) = send(addr, "GET", target, &[("x-session", "reader")]).await?;
        assert_eq!(accepted.status, StatusCode::OK);
        assert_private_response(&accepted);
        assert_eq!(
            body.as_ref(),
            if target == "/proxy" {
                b"origin".as_slice()
            } else {
                b"static content".as_slice()
            }
        );
        for session in ["missing", "multiple", "joined"] {
            let (denied, _) = send(
                addr,
                "GET",
                target,
                &[("x-session", session), ("x-verified-role", "reader")],
            )
            .await?;
            assert_eq!(denied.status, StatusCode::FORBIDDEN, "{session}");
        }
    }
    let (upstream_error, body) = send(
        addr,
        "GET",
        "/proxy",
        &[("x-session", "reader"), ("x-origin-error", "1")],
    )
    .await?;
    assert_eq!(upstream_error.status, StatusCode::NOT_FOUND);
    assert_eq!(body, Bytes::from_static(b"origin"));
    assert_private_response(&upstream_error);
    let (unauthenticated, _) =
        send(addr, "GET", "/proxy", &[("x-verified-role", "reader")]).await?;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauthenticated.headers[header::WWW_AUTHENTICATE],
        "Bearer realm=\"session\""
    );
    for internal_redirect in ["/error", "/rewrite"] {
        let (response, _) =
            send(addr, "GET", internal_redirect, &[("x-session", "reader")]).await?;
        assert_eq!(response.status, StatusCode::FORBIDDEN);
    }
    let (upgrade, _) = send(
        addr,
        "GET",
        "/proxy",
        &[
            ("x-session", "reader"),
            ("upgrade", "websocket"),
            ("connection", "upgrade"),
        ],
    )
    .await?;
    assert_eq!(upgrade.status, StatusCode::BAD_REQUEST);
    assert_eq!(forwarded.load(Ordering::Relaxed), 2);
    handle.shutdown_gracefully().await?;
    Ok(())
}

fn inspect(dir: &TempDir, args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(dir.path())
        .args([
            "site",
            "inspect-api",
            "--input",
            "api.json",
            "--config",
            "gateaegis.toml",
        ])
        .args(args)
        .output()
}

#[test]
fn openapi_comparison_is_read_only_stable_and_strict() -> TestResult {
    let dir = TempDir::new()?;
    let config = format!(
        "{}{}",
        jwt_config(),
        FIXED_ROUTE.replace("orders", "health")
    );
    let config_path = dir.path().join("gateaegis.toml");
    let json_path = dir.path().join("api.json");
    fs::write(&config_path, &config)?;
    let document = json!({
        "openapi": "3.1.0",
        "info": {"title":"Local API", "version": "1", "description": "confidential-test-value"},
        "paths": {
            "/orders": {
                "get": {"operationId":"listOrders", "responses": {"200":{"$ref":"#/components/responses/Ok"}}},
                "delete": {"operationId":"deleteOrder"},
                "options": {"operationId":"optionsOrders","servers":[{"url":"/"},{"url":"https://another.example.test"}]},
            },
            "/health": {"get": {"operationId":"health"}},
            "/missing": {"get": {}},
            "/orders/{id}": {"get": {"operationId":"detailOrder"}},
            "/remote": {"$ref": "https://example.test/confidential-test-value"},
        },
        "components": {"responses": {"Ok": {"description": "confidential-test-value"}}}
    });
    let input = document.to_string();
    fs::write(&json_path, &input)?;
    let normal = inspect(&dir, &[])?;
    let strict = inspect(
        &dir,
        &[
            "--strict",
            "--host",
            "api.example.test",
            "--listener",
            "edge",
        ],
    )?;
    assert!(normal.status.success(), "{normal:?}");
    assert!(!strict.status.success());
    assert_eq!(normal.stdout, strict.stdout);
    assert!(!String::from_utf8(normal.stdout.clone())?.contains("confidential-test-value"));
    let report: Value = serde_json::from_slice(&normal.stdout)?;
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["matches"], false);
    let rows = report["operations"]
        .as_array()
        .ok_or("no operation results")?;
    for (path, method, status) in [
        ("/orders", "GET", "protected"),
        ("/orders", "DELETE", "missing_policy"),
        ("/orders", "OPTIONS", "ambiguous"),
        ("/health", "GET", "unprotected"),
        ("/missing", "GET", "unprotected"),
        ("/orders/{id}", "GET", "unsupported"),
    ] {
        assert!(
            rows.iter().any(|row| row["path"] == path
                && row["method"] == method
                && row["status"] == status),
            "{path} {method}: {report}"
        );
    }
    assert!(
        rows.iter()
            .any(|row| { row["operation_id"] == "listOrders" && row["route_id"] == "orders" })
    );
    assert_eq!(
        report["extra_policies"],
        json!([{"route_id":"orders","method":"POST"}])
    );
    assert_eq!(fs::read_to_string(&config_path)?, config);
    assert_eq!(fs::read_to_string(&json_path)?, input);
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);

    fs::write(
        &json_path,
        input.replace("\"get\":{}", "\"get\":{},\"get\":{}"),
    )?;
    assert!(!inspect(&dir, &[])?.status.success());
    fs::File::create(&json_path)?.set_len(4 * 1024 * 1024 + 1)?;
    let oversized = inspect(&dir, &[])?;
    assert!(!oversized.status.success());
    assert!(String::from_utf8(oversized.stderr)?.contains("exceeds 4 MiB"));
    Ok(())
}

#[test]
fn openapi_requires_unambiguous_host_and_listener_scope() -> TestResult {
    let dir = TempDir::new()?;
    let config = jwt_config();
    let config_path = dir.path().join("gateaegis.toml");
    let json_path = dir.path().join("api.json");
    fs::write(&config_path, &config)?;
    let matched = r#"{"openapi":"3.0.3","paths":{"/orders":{"get":{},"post":{}}}}"#;
    fs::write(&json_path, matched)?;
    let clean = inspect(&dir, &["--strict"])?;
    assert!(clean.status.success(), "{clean:?}");
    let multi_host = FIXED_ROUTE
        .replace("orders", "other")
        .replace("api.example.test", "other.example.test");
    fs::write(&config_path, format!("{config}{multi_host}"))?;
    let ambiguous = inspect(&dir, &["--strict"])?;
    assert!(!ambiguous.status.success());
    let ambiguous_report: Value = serde_json::from_slice(&ambiguous.stdout)?;
    assert_eq!(ambiguous_report["issues"], json!(["ambiguous_host"]));
    assert!(
        inspect(&dir, &["--strict", "--host", "api.example.test"])?
            .status
            .success()
    );
    fs::write(
        &config_path,
        format!(
            "{config}{}",
            LISTENER.replace("edge", "other").replace(":0", ":9090")
        ),
    )?;
    let ambiguous = inspect(&dir, &["--strict"])?;
    assert!(!ambiguous.status.success());
    let ambiguous_report: Value = serde_json::from_slice(&ambiguous.stdout)?;
    assert_eq!(ambiguous_report["issues"], json!(["ambiguous_listener"]));
    assert!(
        inspect(&dir, &["--strict", "--listener", "edge"])?
            .status
            .success()
    );

    Ok(())
}

#[test]
fn openapi_accepts_spaces_and_preserves_duplicate_id_classifications() -> TestResult {
    let dir = TempDir::new()?;
    fs::write(
        dir.path().join("gateaegis.toml"),
        format!(
            "{}{}",
            jwt_config(),
            FIXED_ROUTE.replace("orders", "health")
        ),
    )?;
    fs::write(
        dir.path().join("api.json"),
        json!({
            "openapi": "3.1.0",
            "paths": {
                "/orders": {
                    "get": {"operationId": "List orders"},
                    "post": {"operationId": "Shared label"},
                    "delete": {"operationId": "Shared label"},
                    "options": {"operationId": "Line\ncontrol-marker"}
                },
                "/health": {"get": {"operationId": "Shared label"}},
                "/missing": {"get": {"operationId": "https://service.example.test/?token=secret-marker"}}
            }
        }).to_string(),
    )?;
    let output = inspect(&dir, &["--strict"])?;
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let text = String::from_utf8(output.stdout)?;
    assert!(!text.contains("secret-marker"));
    assert!(!text.contains("control-marker"));
    assert_eq!(report["matches"], false);
    let rows = report["operations"]
        .as_array()
        .ok_or("expected operations")?;
    let row = |path: &str, method: &str| {
        rows.iter()
            .find(|row| row["path"] == path && row["method"] == method)
            .ok_or("operation missing")
    };
    let listed = row("/orders", "GET")?;
    assert_eq!(listed["status"], "protected");
    assert_eq!(listed["operation_id"], "List orders");
    let duplicated = row("/orders", "POST")?;
    assert_eq!(duplicated["status"], "ambiguous");
    assert_eq!(duplicated["reason"], "duplicate_operation_id");
    let missing = row("/orders", "DELETE")?;
    assert_eq!(missing["status"], "missing_policy");
    assert_eq!(missing["reason"], "method_has_no_policy");
    let unprotected = row("/health", "GET")?;
    assert_eq!(unprotected["status"], "unprotected");
    assert_eq!(unprotected["reason"], "route_has_no_policy");
    for (path, method) in [("/orders", "OPTIONS"), ("/missing", "GET")] {
        let invalid = row(path, method)?;
        assert!(invalid["operation_id"].is_null());
        assert_eq!(invalid["reason"], "invalid_operation");
    }

    // Duplicate IDs alone make strict comparison fail even when every method has a policy.
    fs::write(
        dir.path().join("api.json"),
        json!({
            "openapi": "3.1.0",
            "paths": {"/orders": {
                "get": {"operationId": "Shared label"},
                "post": {"operationId": "Shared label"}
            }}
        })
        .to_string(),
    )?;
    let duplicate = inspect(&dir, &["--strict"])?;
    assert!(!duplicate.status.success());
    let report: Value = serde_json::from_slice(&duplicate.stdout)?;
    assert_eq!(report["matches"], false);
    assert_eq!(report["extra_policies"], json!([]));
    Ok(())
}

#[test]
fn openapi_checks_a_single_server_against_the_selected_scope() -> TestResult {
    let dir = TempDir::new()?;
    fs::write(
        dir.path().join("gateaegis.toml"),
        jwt_config().replace("127.0.0.1:0", "127.0.0.1:18080"),
    )?;
    for (url, status, reason) in [
        ("/", "protected", "explicit_policy"),
        (
            "http://api.example.test:18080",
            "protected",
            "explicit_policy",
        ),
        (
            "http://api.example.test:18080/base",
            "unsupported",
            "unsupported_server_url",
        ),
        ("/base", "unsupported", "unsupported_server_url"),
        (
            "http://other.example.test:18080/",
            "ambiguous",
            "server_outside_scope",
        ),
        (
            "http://api.example.test:18081/",
            "ambiguous",
            "server_outside_scope",
        ),
        (
            "https://api.example.test:18080/",
            "ambiguous",
            "server_outside_scope",
        ),
    ] {
        fs::write(
            dir.path().join("api.json"),
            json!({
                "openapi": "3.0.3",
                "servers": [{"url": url}],
                "paths": {"/orders": {"get": {}, "post": {}}}
            })
            .to_string(),
        )?;
        let output = inspect(&dir, &["--strict"])?;
        assert_eq!(output.status.success(), status == "protected", "{url}");
        let report: Value = serde_json::from_slice(&output.stdout)?;
        let rows = report["operations"]
            .as_array()
            .ok_or("expected operations")?;
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row["status"], status, "{url}");
            assert_eq!(row["reason"], reason, "{url}");
        }
    }
    Ok(())
}

#[test]
fn config_inspection_reports_method_policy_without_disclosing_roles() -> TestResult {
    let legacy = Config::from_toml_str(&jwt_config().replace(POLICY, ""))?;
    let protected = jwt_config().replace("\"reader\"", "\"private-role-fixture\"");
    let config = Config::from_toml_str(&protected)?;
    let request = |method: &str| ExplainRequest {
        listener: Some("edge".into()),
        host: "api.example.test".into(),
        path: "/orders".into(),
        method: method.into(),
        client_ip: None,
    };

    let legacy_request = explain_request(&legacy, request("DELETE"))?;
    assert_eq!(legacy_request.method_allowed, Some(true));
    assert!(
        !legacy_request
            .warnings
            .iter()
            .any(|warning| warning.contains("server.api_access"))
    );
    let unregistered = explain_request(&config, request("DELETE"))?;
    assert_eq!(unregistered.method_allowed, Some(false));
    assert!(
        unregistered
            .warnings
            .iter()
            .any(|warning| warning.contains("server.api_access"))
    );
    assert!(
        !unregistered
            .warnings
            .iter()
            .any(|warning| warning.contains("allowed_methods"))
    );
    let blocked = explain_request(&config, request("PATCH"))?;
    assert!(
        blocked
            .warnings
            .iter()
            .any(|warning| warning.contains("allowed_methods"))
    );
    let registered = explain_request(&config, request("GET"))?;
    assert_eq!(registered.method_allowed, Some(true));
    assert!(
        registered
            .route
            .as_ref()
            .ok_or("expected route")?
            .dynamic
            .iter()
            .any(|condition| { condition.contains("allowed role from verified authentication") })
    );
    assert!(!serde_json::to_string(&registered)?.contains("private-role-fixture"));

    let change = diff_configurations(&legacy, &config, &[])?;
    assert!(
        change
            .changes
            .iter()
            .any(|field| field.path.starts_with("server.api_access") && field.redacted)
    );
    assert!(!serde_json::to_string(&change)?.contains("private-role-fixture"));
    let mut no_auth = legacy;
    no_auth.routes[0].auth_jwt = None;
    let authentication_change = diff_configurations(&no_auth, &config, &[])?;
    let authentication = authentication_change
        .changes
        .iter()
        .find(|field| field.path.ends_with(".auth_jwt"))
        .ok_or("expected authentication change")?;
    assert_eq!(authentication.new["jwks_json"], "[REDACTED]");
    assert!(authentication.redacted);
    assert!(
        !serde_json::to_string(&authentication_change)?.contains(&base64url_encode(JWT_SECRET))
    );
    let next =
        Config::from_toml_str(&protected.replace("private-role-fixture", "updated-role-fixture"))?;
    let role_change = diff_configurations(&config, &next, &[])?;
    assert_eq!(role_change.changes.len(), 1);
    assert_eq!(
        role_change.changes[0].path,
        "server.api_access.orders.GET.roles[0]"
    );
    assert!(role_change.changes[0].redacted);
    assert_eq!(role_change.changes[0].old, "[REDACTED]");
    assert_eq!(role_change.changes[0].new, "[REDACTED]");
    Ok(())
}

fn cors_jwt_config(cors: &str) -> String {
    jwt_config().replace(POLICY, &format!("[routes.cors]\n{cors}{POLICY}"))
}

#[test]
fn protected_cors_requires_explicit_policy_methods() -> TestResult {
    let valid = cors_jwt_config(CORS_SETTINGS);
    Config::from_toml_str(&valid)?;
    for replacement in [
        "",
        "allow_methods = [\"HEAD\"]",
        "allow_methods = [\"get\"]",
        "allow_methods = [\" GET\"]",
        "allow_methods = [\"GET, POST\"]",
        "allow_methods = [\"*\"]",
    ] {
        let source = valid.replace("allow_methods = [\"GET\"]", replacement);
        assert!(
            matches!(
                Config::from_toml_str(&source),
                Err(ConfigError::ConfigValidation(message)) if message.contains("cors.allow_methods")
            ),
            "{replacement}"
        );
    }
    let protected_options = format!(
        "{valid}\n[server.api_access.orders.OPTIONS]\nrole_header = \"x-verified-role\"\nroles = [\"reader\"]\n"
    );
    assert!(matches!(
        Config::from_toml_str(&protected_options),
        Err(ConfigError::ConfigValidation(message)) if message.contains("protected OPTIONS")
    ));
    let legacy = valid
        .replace(POLICY, "")
        .replace("allow_methods = [\"GET\"]", "");
    Config::from_toml_str(&legacy)?;
    Ok(())
}

fn response_header(name: &str, value: &str) -> AddHeaderConfig {
    AddHeaderConfig {
        name: name.into(),
        value: value.into(),
        always: true,
        overwrite: true,
    }
}

fn assert_preflight_denied(response: &Parts) {
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_private_response(response);
    assert!(!response.headers.contains_key(header::WWW_AUTHENTICATE));
    assert!(!response.headers.keys().any(|name| {
        name.as_str().starts_with("access-control-") || name.as_str() == "timing-allow-origin"
    }));
}

#[tokio::test]
async fn protected_cors_preflight_is_local_and_actual_requests_require_auth() -> TestResult {
    let (origin, forwarded) = local_origin().await?;
    let mut config = Config::from_toml_str(&subrequest_config(origin, "\".\""))?;
    config
        .routes
        .retain(|route| route.id.as_deref() == Some("origin"));
    config.server.api_access.retain(|id, _| id == "origin");
    let methods = config
        .server
        .api_access
        .get_mut("origin")
        .ok_or("missing policy")?;
    let get = methods.get("GET").ok_or("missing GET policy")?.clone();
    methods.insert("POST".into(), get);
    config.routes[0].cors = Some(toml::from_str(CORS_SETTINGS)?);
    config.routes[0].add_headers.extend([
        response_header("Access-Control-Allow-Origin", "*"),
        response_header("Access-Control-Allow-Methods", "GET, POST"),
    ]);

    let handle = ServerBuilder::new(config).build()?.start().await?;
    let addr = handle.bound_listeners()[0].local_addr;
    let (allowed, body) = send(
        addr,
        "OPTIONS",
        "/proxy",
        &[
            ("origin", CORS_ORIGIN),
            (REQUEST_METHOD, "GET"),
            ("access-control-request-headers", "authorization"),
        ],
    )
    .await?;
    assert_eq!(allowed.status, StatusCode::NO_CONTENT);
    assert!(body.is_empty());
    assert_eq!(allowed.headers[ALLOW_ORIGIN], CORS_ORIGIN);
    assert_eq!(allowed.headers[ALLOW_METHODS], "GET");
    assert_eq!(allowed.headers["access-control-allow-credentials"], "true");
    assert_private_response(&allowed);

    let invalid: &[&[(&str, &str)]] = &[
        &[("origin", CORS_ORIGIN), (REQUEST_METHOD, "POST")],
        &[("origin", CORS_ORIGIN), (REQUEST_METHOD, "DELETE")],
        &[("origin", CORS_ORIGIN), (REQUEST_METHOD, "get")],
        &[("origin", CORS_ORIGIN), (REQUEST_METHOD, "GET, POST")],
        &[
            ("origin", CORS_ORIGIN),
            (REQUEST_METHOD, "GET"),
            (REQUEST_METHOD, "GET"),
        ],
        &[
            ("origin", CORS_ORIGIN),
            ("origin", CORS_ORIGIN),
            (REQUEST_METHOD, "GET"),
        ],
        &[
            ("origin", "https://another.example.test"),
            (REQUEST_METHOD, "GET"),
        ],
        &[(REQUEST_METHOD, "GET")],
    ];
    for headers in invalid {
        let (denied, _) = send(addr, "OPTIONS", "/proxy", headers).await?;
        assert_preflight_denied(&denied);
    }
    assert_eq!(forwarded.load(Ordering::Relaxed), 0);

    for (method, session, status) in [
        ("OPTIONS", "", StatusCode::UNAUTHORIZED),
        ("OPTIONS", "reader", StatusCode::METHOD_NOT_ALLOWED),
        ("GET", "", StatusCode::UNAUTHORIZED),
        ("GET", "missing", StatusCode::FORBIDDEN),
        ("GET", "reader", StatusCode::OK),
    ] {
        let (response, _) = send(
            addr,
            method,
            "/proxy",
            &[("origin", CORS_ORIGIN), ("x-session", session)],
        )
        .await?;
        assert_eq!(response.status, status, "{method} with session {session:?}");
        assert_private_response(&response);
    }
    assert_eq!(forwarded.load(Ordering::Relaxed), 1);
    handle.shutdown_gracefully().await?;
    Ok(())
}

#[tokio::test]
async fn preflight_observes_protected_route_and_server_acls() -> TestResult {
    let mut route_acl = Config::from_toml_str(&cors_jwt_config(CORS_SETTINGS))?;
    let deny = IpAccessRule {
        action: AccessAction::Deny,
        cidr: "all".into(),
    };
    route_acl.routes[0].access_rules.push(deny.clone());
    let mut legacy = route_acl.routes[0].clone();
    legacy.id = Some("legacy".into());
    legacy.path_exact = Some("/legacy".into());
    route_acl.routes.push(legacy);
    route_acl.routes[0]
        .add_headers
        .push(response_header(ALLOW_ORIGIN, "*"));

    let mut server_acl = Config::from_toml_str(&cors_jwt_config(CORS_SETTINGS))?;
    server_acl.server.access_rules.push(deny);
    server_acl
        .server
        .add_headers
        .push(response_header(ALLOW_ORIGIN, "*"));

    let headers = [("origin", CORS_ORIGIN), (REQUEST_METHOD, "GET")];
    for (config, has_legacy) in [(route_acl, true), (server_acl, false)] {
        let handle = ServerBuilder::new(config).build()?.start().await?;
        let addr = handle.bound_listeners()[0].local_addr;
        let (denied, _) = send(addr, "OPTIONS", "/orders", &headers).await?;
        assert_preflight_denied(&denied);
        if has_legacy {
            let (allowed, _) = send(addr, "OPTIONS", "/legacy", &headers).await?;
            assert_eq!(allowed.status, StatusCode::NO_CONTENT);
            assert_eq!(allowed.headers[ALLOW_ORIGIN], CORS_ORIGIN);
        }
        handle.shutdown_gracefully().await?;
    }
    Ok(())
}

#[tokio::test]
async fn global_acl_denials_are_private_for_protected_api_operations() -> TestResult {
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = Config::from_toml_str(&subrequest_config(upstream.local_addr()?, "\".\""))?;
    config
        .routes
        .retain(|route| route.id.as_deref() == Some("origin"));
    config.server.api_access.retain(|id, _| id == "origin");
    let mut legacy = config.routes[0].clone();
    legacy.id = Some("legacy".into());
    legacy.path_exact = Some("/legacy".into());
    config.routes.push(legacy);
    config.server.access_rules.push(IpAccessRule {
        action: AccessAction::Deny,
        cidr: "all".into(),
    });
    let overrides = [
        ("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
        ("cdn-cache-control", "public, max-age=600"),
        ("surrogate-control", "max-age=600"),
    ];
    config.server.add_headers.extend([
        response_header("Cache-Control", "public, max-age=600"),
        AddHeaderConfig {
            overwrite: false,
            ..response_header("Cache-Control", "s-maxage=900")
        },
    ]);
    config
        .server
        .add_headers
        .extend(overrides.map(|(name, value)| response_header(name, value)));

    let handle = ServerBuilder::new(config).build()?.start().await?;
    let addr = handle.bound_listeners()[0].local_addr;
    for method in ["GET", "POST", "OPTIONS"] {
        let (response, _) = send(addr, method, "/proxy", &[]).await?;
        assert_eq!(response.status, StatusCode::FORBIDDEN, "{method}");
        assert_private_response(&response);
        assert_eq!(
            response
                .headers
                .get_all(header::CACHE_CONTROL)
                .iter()
                .count(),
            1
        );
        assert!(!response.headers.contains_key(header::WWW_AUTHENTICATE));

        let (legacy, _) = send(addr, method, "/legacy", &[]).await?;
        assert_eq!(legacy.status, StatusCode::FORBIDDEN, "{method}");
        let cache_control: Vec<_> = legacy
            .headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .map(http::HeaderValue::to_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(cache_control, ["public, max-age=600", "s-maxage=900"]);
        for (name, value) in overrides {
            assert_eq!(legacy.headers[name], value);
        }
    }
    // The same socket is configured for the auth subrequest and the API upstream.
    assert!(
        timeout(Duration::from_millis(25), upstream.accept())
            .await
            .is_err()
    );
    handle.shutdown_gracefully().await?;
    Ok(())
}

#[tokio::test]
async fn wildcard_cors_still_requires_a_valid_single_origin() -> TestResult {
    let source = cors_jwt_config("allow_origins = [\"*\"]\nallow_methods = [\"GET\"]\n").replace(
        "allowed_methods = [\"GET\", \"POST\", \"DELETE\", \"HEAD\", \"OPTIONS\"]",
        "allowed_methods = [\"GET\", \"POST\"]",
    );
    let handle = ServerBuilder::new(Config::from_toml_str(&source)?)
        .build()?
        .start()
        .await?;
    let addr = handle.bound_listeners()[0].local_addr;
    for invalid in [
        "*",
        "not-an-origin",
        "https://client.example.test/path",
        "https://client.example.test, https://other.example.test",
        "https://one@example.test",
    ] {
        let (denied, _) = send(
            addr,
            "OPTIONS",
            "/orders",
            &[("origin", invalid), (REQUEST_METHOD, "GET")],
        )
        .await?;
        assert_preflight_denied(&denied);
    }
    let (allowed, _) = send(
        addr,
        "OPTIONS",
        "/orders",
        &[
            ("origin", "https://other.example.test:8443"),
            (REQUEST_METHOD, "GET"),
        ],
    )
    .await?;
    assert_eq!(allowed.status, StatusCode::NO_CONTENT);
    assert_eq!(allowed.headers[ALLOW_ORIGIN], "*");
    assert_eq!(allowed.headers[ALLOW_METHODS], "GET");
    assert_private_response(&allowed);
    handle.shutdown_gracefully().await?;
    Ok(())
}

#[test]
fn inspection_distinguishes_preflight_from_an_options_operation() -> TestResult {
    let source = cors_jwt_config(CORS_SETTINGS);
    let config = Config::from_toml_str(&source)?;
    let explained = explain_request(
        &config,
        ExplainRequest {
            listener: Some("edge".into()),
            host: "api.example.test".into(),
            path: "/orders".into(),
            method: "OPTIONS".into(),
            client_ip: None,
        },
    )?;
    assert_eq!(explained.method_allowed, Some(false));
    assert!(
        explained
            .warnings
            .iter()
            .any(|warning| warning.contains("rejected by server.api_access"))
    );
    let route = explained.route.ok_or("expected matched route")?;
    assert!(route.dynamic.iter().any(|condition| {
        condition.contains("CORS preflight is a separate local response after the IP ACL")
    }));

    let directory = TempDir::new()?;
    fs::write(directory.path().join("gateaegis.toml"), source)?;
    let api = directory.path().join("api.json");
    let mut document = json!({"openapi":"3.1.0","paths":{"/orders":{"get":{},"post":{}}}});
    fs::write(&api, document.to_string())?;
    assert!(inspect(&directory, &["--strict"])?.status.success());
    document["paths"]["/orders"]["options"] = json!({});
    fs::write(&api, document.to_string())?;
    let mismatch = inspect(&directory, &["--strict"])?;
    assert!(!mismatch.status.success());
    let report: Value = serde_json::from_slice(&mismatch.stdout)?;
    let rows = report["operations"]
        .as_array()
        .ok_or("expected operations")?;
    assert!(
        rows.iter()
            .any(|row| row["method"] == "OPTIONS" && row["status"] == "missing_policy")
    );
    Ok(())
}
