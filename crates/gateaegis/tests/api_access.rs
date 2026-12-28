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
    Config, ServerBuilder,
    auth::{base64url_encode, hmac_sha256},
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
        assert_eq!(parts.headers[header::CACHE_CONTROL], "private, no-store");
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
        let verified_role = req
            .headers()
            .get("x-verified-role")
            .map(http::HeaderValue::as_bytes);
        assert_eq!(verified_role, Some(b"reader".as_slice()));
        *response.body_mut() = Full::new(Bytes::from_static(b"origin"));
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
        assert_eq!(accepted.headers[header::CACHE_CONTROL], "private, no-store");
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
    assert_eq!(forwarded.load(Ordering::Relaxed), 1);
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
