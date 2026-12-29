//! Publication windows through the production dispatcher and loopback upstreams.
#![allow(clippy::unwrap_used)]

use std::{fs, net::SocketAddr, path::Path, process::Command, time::Duration};

use base64ct::{Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use gateaegis_core::{
    Config, ServerBuilder, ServerHandle,
    acme::local::{Authority, Purpose},
};
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use sha2::Sha256;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const LISTENER: &str = r#"
[[listeners]]
id = "local"
bind = "127.0.0.1:0"
protocol = "http"
"#;

const FIXED: &str = r#"
[[routes]]
id = "notice"
listener = "local"
host = "site.test"
path_exact = "/notice"
allowed_methods = ["GET", "HEAD", "POST"]
action = { type = "fixed_response", status = 200, body = "announcement" }
add_headers = [{ name = "Cache-Control", value = "public, max-age=86400", always = true }]
"#;

const JWT: &str = r#"
[routes.auth_jwt]
allowed_algorithms = ["HS256"]
jwks_json = '{"keys":[{"kty":"oct","alg":"HS256","k":"cHVibGljYXRpb24tdGVzdC1vbmx5LXNpZ25pbmcta2V5"}]}'
issuer = "publication-test"
forward_claims = { role = "X-Role" }
"#;

fn token(role: &serde_json::Value) -> String {
    signed_token(
        &serde_json::json!({
            "iss": "publication-test",
            "exp": (OffsetDateTime::now_utc() + time::Duration::hours(1)).unix_timestamp(),
            "role": role,
        })
        .to_string(),
    )
}

fn signed_token(payload: &str) -> String {
    let signed = format!(
        "{}.{}",
        Base64UrlUnpadded::encode_string(br#"{"alg":"HS256"}"#),
        Base64UrlUnpadded::encode_string(payload.as_bytes()),
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(b"publication-test-only-signing-key").unwrap();
    mac.update(signed.as_bytes());
    format!(
        "Bearer {signed}.{}",
        Base64UrlUnpadded::encode_string(&mac.finalize().into_bytes())
    )
}

fn plain_addr(handle: &ServerHandle) -> SocketAddr {
    handle.bound_listeners()[0].local_addr
}

async fn start(config: Config) -> ServerHandle {
    ServerBuilder::new(config)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap()
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Bytes) {
    let mut sender = client(addr).await;
    send(&mut sender, method, path, headers).await
}

type Client = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;

async fn client(addr: SocketAddr) -> Client {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn.with_upgrades());
    sender
}

async fn send(
    sender: &mut Client,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Bytes) {
    timeout(Duration::from_secs(12), async {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "site.test");
        for &(name, value) in headers {
            req = req.header(name, value);
        }
        sender.ready().await.unwrap();
        let (parts, body) = sender
            .send_request(req.body(Empty::<Bytes>::new()).unwrap())
            .await
            .unwrap()
            .into_parts();
        (
            parts.status,
            parts.headers,
            body.collect().await.unwrap().to_bytes(),
        )
    })
    .await
    .unwrap()
}

fn assert_private(headers: &HeaderMap) {
    let mut values = headers.get_all(header::CACHE_CONTROL).iter();
    assert_eq!(values.next().unwrap(), "private, no-store");
    assert!(values.next().is_none());
    assert!(!headers.contains_key(header::EXPIRES));
    assert!(!headers.contains_key("surrogate-control"));
}

#[test]
fn configuration_is_strict_and_round_trips() {
    let site = format!("{LISTENER}{FIXED}");
    let base = Config::from_toml_str(&site).unwrap();
    assert!(!toml::to_string(&base).unwrap().contains("publication"));
    let unrestricted = site.replace("allowed_methods = [\"GET\", \"HEAD\", \"POST\"]", "");
    let error = Config::from_toml_str(&format!("{unrestricted}\n[server.publication.notice.get]"))
        .unwrap_err();
    assert!(error.to_string().contains("uppercase"));
    let anonymous = site.replace("id = \"notice\"\n", "");
    assert!(
        Config::from_toml_str(&format!("{anonymous}\n[server.publication.route_0.GET]")).is_err()
    );
    for policy in [
        "[server.publication.route_0.GET]",
        "[server.publication.missing.GET]",
        "[server.publication.notice]",
        "[server.publication.notice.GET]\nends_at = '2035-06-01X09:00:00Z'",
        "[server.publication.notice.GET]\nends_at = '2035-06-01T09:00:00'",
        "[server.publication.notice.GET]\nends_at = 2035-06-01T09:00:00Z",
        "[server.publication.notice.GET]\nend_at = '2035-06-01T09:00:00Z'",
        "[server.publication.notice.GET]\nstarts_at = '2035-06-01T09:00:00+09:00'\nretire_at = '2035-06-01T00:00:00Z'",
        "[server.publication.notice.POST]\nends_at = '2035-06-01T00:00:00Z'\nretire_at = '2035-05-31T23:59:59Z'",
        "[server.publication.notice.GET]\nstarts_at = '2035-06-01T09:00:00Z'\nrole_header = 'X-Role'\npreview_role = 'staff'",
        "[server.publication.notice.GET]\nrole_header = 'X-Role'",
        "[server.publication.notice.CONNECT]",
    ] {
        assert!(
            Config::from_toml_str(&format!("{site}\n{policy}")).is_err(),
            "{policy}"
        );
    }
    assert!(
        Config::from_toml_str(&format!("{site}{FIXED}[server.publication.notice.GET]")).is_err()
    );

    let valid = Config::from_toml_str(&format!(
        r#"
{site}
[server.publication.notice.GET]
[server.publication.notice.POST]
starts_at = "2025-06-01T00:00:00Z"
ends_at = "2025-06-01T09:00:01+09:00"
retire_at = "2025-06-01T00:00:02Z"
"#
    ))
    .unwrap();
    assert_eq!(
        Config::from_toml_str(&toml::to_string(&valid).unwrap()).unwrap(),
        valid
    );
}

#[test]
fn cli_explains_method_membership_and_redacts_roles() {
    let dir = tempfile::tempdir().unwrap();
    let base = format!("{LISTENER}{FIXED}{JWT}");
    let policy = r#"
[server.publication.notice.GET]
starts_at = "2099-01-01T00:00:00Z"
preview_role = "private-role-marker"
role_header = "x-role"
"#;
    fs::write(dir.path().join("old.toml"), &base).unwrap();
    fs::write(dir.path().join("active.toml"), format!("{base}{policy}")).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
            .current_dir(dir.path())
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-role-marker"));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let explain = |config, method| {
        run(&[
            "explain",
            "request",
            "--config",
            config,
            "--host",
            "site.test",
            "--path",
            "/notice",
            "--method",
            method,
        ])
    };
    assert_eq!(explain("old.toml", "POST")["method_allowed"], true);
    let post = explain("active.toml", "POST");
    assert_eq!(post["method_allowed"], false);
    let warnings = post["warnings"].to_string();
    assert!(warnings.contains("publication policy"));
    assert!(!warnings.contains("allowed_methods"));
    let get = explain("active.toml", "GET");
    assert_eq!(get["method_allowed"], true);
    assert!(
        get.to_string()
            .contains("publication preview requires a verified role")
    );
    let diff = run(&["config", "diff", "old.toml", "active.toml"]).to_string();
    assert!(diff.contains("publication"));
    assert!(diff.contains("[REDACTED]"));
}

#[tokio::test]
async fn global_acl_denial_keeps_publication_private() {
    let source = format!(
        r#"
{LISTENER}{FIXED}
[[routes]]
listener = "local"
host = "site.test"
path_exact = "/ordinary"
action = {{ type = "fixed_response", status = 200, body = "ordinary" }}
[server]
access_rules = [{{ action = "deny", cidr = "all" }}]
add_headers = [{{ name = "Cache-Control", value = "public, max-age=300", always = true }}]
[server.publication.notice.GET]
"#
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let addr = plain_addr(&gateway);
    let (status, headers, _) = request(addr, "GET", "/notice", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_private(&headers);
    let (status, headers, _) = request(addr, "GET", "/ordinary", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=300");
    gateway.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn closing_post_leaves_get_available_and_retirement_survives_reload() {
    let tmp = tempfile::tempdir().unwrap();
    let asset = tmp.path().join("asset.txt");
    fs::write(&asset, "release").unwrap();
    let config_text = format!(
        r#"
{LISTENER}{FIXED}
[[routes]]
id = "assets"
listener = "local"
host = "site.test"
path_prefix = "/files/"
strip_prefix = "/files"
action = {{ type = "static_files", root = '{}' }}
[[routes]]
listener = "local"
host = "site.test"
path_exact = "/ordinary"
action = {{ type = "fixed_response", status = 200, body = "ordinary" }}
[server.publication.notice.GET]
[server.publication.notice.POST]
ends_at = "2020-01-01T00:00:00Z"
retire_at = "2099-01-01T00:00:00Z"
[server.publication.assets.GET]
starts_at = "2020-01-01T00:00:00Z"
"#,
        tmp.path().display()
    );
    let handle = start(Config::from_toml_str(&config_text).unwrap()).await;
    let addr = plain_addr(&handle);
    let mut conn = client(addr).await;
    let (status, headers, body) = request(addr, "GET", "/notice", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "announcement");
    assert_private(&headers);
    let (status, headers, _) = send(&mut conn, "POST", "/notice", &[]).await;
    assert_eq!(status, StatusCode::GONE);
    assert_private(&headers);
    for method in ["HEAD", "OPTIONS", "DELETE"] {
        let (status, headers, _) = request(addr, method, "/notice", &[]).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers[header::ALLOW], "GET, POST");
        assert_private(&headers);
    }
    let (status, headers, body) = request(addr, "GET", "/files/asset.txt", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "release");
    assert_private(&headers);
    let (status, headers, _) = request(addr, "HEAD", "/ordinary", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(header::CACHE_CONTROL));

    let mut invalid = Config::from_toml_str(&config_text).unwrap();
    invalid
        .server
        .publication
        .get_mut("notice")
        .unwrap()
        .clear();
    assert!(handle.reload_config(invalid, false).await.is_err());
    assert_eq!(
        request(addr, "POST", "/notice", &[]).await.0,
        StatusCode::GONE
    );

    let retired = config_text.replace("2099-01-01", "2021-01-01").replace(
        "[server.publication.assets.GET]",
        "[server.publication.assets.GET]\nretire_at = '2021-01-01T00:00:00Z'",
    );
    let path = tmp.path().join("gateaegis.toml");
    fs::write(&path, retired).unwrap();
    handle.reload_from_file(&path, false).await.unwrap();
    assert_eq!(
        send(&mut conn, "POST", "/notice", &[]).await.0,
        StatusCode::NOT_FOUND
    );
    drop(conn);
    for (method, path) in [("POST", "/notice"), ("GET", "/files/asset.txt")] {
        let (status, headers, _) = request(addr, method, path, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_private(&headers);
    }
    assert_eq!(request(addr, "GET", "/notice", &[]).await.0, StatusCode::OK);
    assert_eq!(fs::read_to_string(&asset).unwrap(), "release");
    handle.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn jwt_preview_requires_the_exact_verified_claim_and_keeps_normal_auth() {
    let text = format!(
        r#"
{LISTENER}{FIXED}{JWT}
[server.publication.notice.GET]
starts_at = "2099-01-01T00:00:00Z"
preview_role = "staff"
role_header = "x-role"
"#
    );
    let handle = start(Config::from_toml_str(&text).unwrap()).await;
    let addr = plain_addr(&handle);
    let staff = token(&serde_json::json!("staff"));
    let member = token(&serde_json::json!("member"));
    for role in [
        serde_json::json!("Staff"),
        serde_json::json!("staff,member"),
        serde_json::json!(["staff"]),
        serde_json::Value::Null,
    ] {
        let credential = token(&role);
        let (status, headers, _) = request(
            addr,
            "GET",
            "/notice",
            &[("authorization", &credential), ("x-role", "staff")],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_private(&headers);
    }
    let (status, headers, body) = request(
        addr,
        "GET",
        "/notice",
        &[("authorization", &staff), ("x-role", "member")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "announcement");
    assert_private(&headers);
    let (status, headers, _) = request(addr, "HEAD", "/notice", &[("authorization", &staff)]).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers[header::ALLOW], "GET");
    assert_eq!(
        request(addr, "GET", "/notice", &[("x-role", "staff")])
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let expires = (OffsetDateTime::now_utc() + time::Duration::hours(1)).unix_timestamp();
    let duplicate = signed_token(&format!(
        r#"{{"iss":"publication-test","exp":{expires},"role":"other","role":"staff"}}"#
    ));
    assert_eq!(
        request(addr, "GET", "/notice", &[("authorization", &duplicate)])
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    handle
        .reload_config(
            Config::from_toml_str(
                &text.replace(r#"preview_role = "staff""#, r#"preview_role = "true""#),
            )
            .unwrap(),
            false,
        )
        .await
        .unwrap();
    let boolean = token(&serde_json::json!(true));
    assert_eq!(
        request(addr, "GET", "/notice", &[("authorization", &boolean)])
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    handle
        .reload_config(
            Config::from_toml_str(&text.replace("2099-01-01", "2020-01-01")).unwrap(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        request(addr, "GET", "/notice", &[("authorization", &member)])
            .await
            .0,
        StatusCode::OK
    );
    let (status, headers, _) = request(
        addr,
        "GET",
        "/notice",
        &[("authorization", "Bearer invalid"), ("x-role", "staff")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
    assert_private(&headers);
    handle.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn unsupported_combinations_cannot_reach_published_content() {
    let config = Config::from_toml_str(&format!(
        r#"
{LISTENER}{FIXED}
[[routes]]
listener = "local"
host = "site.test"
path_exact = "/rewrite"
rewrites = [{{ pattern = "^/rewrite$", replacement = "/notice", flag = "last" }}]
[[routes]]
listener = "local"
host = "site.test"
path_exact = "/error"
action = {{ type = "fixed_response", status = 404, body = "missing" }}
[routes.error_pages."404"]
type = "internal_uri"
uri = "/notice"
[server.publication.notice.GET]
"#
    ))
    .unwrap();
    let handle = start(config).await;
    let addr = plain_addr(&handle);
    assert_eq!(request(addr, "GET", "/notice", &[]).await.0, StatusCode::OK);
    for path in ["/rewrite", "/error"] {
        let (status, _, body) = request(addr, "GET", path, &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_ne!(body, "announcement");
    }
    let (status, headers, _) = request(
        addr,
        "GET",
        "/notice",
        &[("connection", "upgrade"), ("upgrade", "websocket")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_private(&headers);
    handle.shutdown_gracefully().await.unwrap();
}

async fn read_head(stream: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        let offset = head.len();
        if stream.read_line(&mut head).await.unwrap() == 0 || &head[offset..] == "\r\n" {
            return head;
        }
    }
}

fn subrequest_preview_config(addr: SocketAddr) -> String {
    format!(
        r#"
{LISTENER}
[[upstreams]]
id = "auth"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{addr}" }}]
{FIXED}
[routes.auth_request]
upstream = "auth"
uri = "/auth"
copy_headers = ["X-Role"]
[server.publication.notice.GET]
starts_at = "2099-01-01T00:00:00Z"
preview_role = "staff"
role_header = "x-role"
"#
    )
}

#[tokio::test]
async fn subrequest_preview_rejects_duplicate_missing_and_joined_role_values() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let text = subrequest_preview_config(origin.local_addr().unwrap());
    let auth_tests = [
        ("exact", "200 OK", "X-Role: staff\r\n", StatusCode::OK),
        (
            "duplicates",
            "200 OK",
            "X-Role: staff\r\nX-Role: staff\r\n",
            StatusCode::NOT_FOUND,
        ),
        (
            "joined",
            "200 OK",
            "X-Role: staff, member\r\n",
            StatusCode::NOT_FOUND,
        ),
        ("missing", "200 OK", "", StatusCode::NOT_FOUND),
        (
            "denied",
            "403 Forbidden",
            "X-Role: staff\r\n",
            StatusCode::FORBIDDEN,
        ),
    ];
    let after_open = [
        ("regular", "200 OK", "", StatusCode::OK),
        (
            "denied",
            "403 Forbidden",
            "X-Role: staff\r\n",
            StatusCode::FORBIDDEN,
        ),
    ];
    let stub = tokio::spawn(async move {
        for (mode, status, fields, _) in auth_tests.into_iter().chain(after_open) {
            let (stream, _) = origin.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let head = read_head(&mut stream).await.to_ascii_lowercase();
            assert!(head.starts_with("get /auth "));
            assert!(head.contains(&format!("x-test-auth: {mode}\r\n")));
            assert!(!head.contains("x-role:"));
            stream.write_all(format!("HTTP/1.1 {status}\r\n{fields}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        }
    });
    for invalid in [
        text.replace("\"X-Role\"]", "\"X-Role\", \"x-role\"]"),
        text.replace(
            "[routes.auth_request]",
            &format!("{JWT}\n[routes.auth_request]"),
        ),
        text.replace("notice.GET", "notice.HEAD"),
        text.replace(
            "preview_role = \"staff\"",
            "preview_role = \"staff,member\"",
        ),
    ] {
        assert!(Config::from_toml_str(&invalid).is_err(), "{invalid}");
    }
    let handle = start(Config::from_toml_str(&text).unwrap()).await;
    for (mode, _, _, expected) in auth_tests {
        let (status, headers, _) = request(
            plain_addr(&handle),
            "GET",
            "/notice",
            &[("x-test-auth", mode), ("x-role", "staff")],
        )
        .await;
        assert_eq!(status, expected, "{mode}");
        assert_private(&headers);
    }
    handle
        .reload_config(
            Config::from_toml_str(&text.replace("2099-01-01", "2020-01-01")).unwrap(),
            false,
        )
        .await
        .unwrap();
    for (mode, _, _, expected) in after_open {
        let (status, headers, _) = request(
            plain_addr(&handle),
            "GET",
            "/notice",
            &[("x-test-auth", mode)],
        )
        .await;
        assert_eq!(status, expected, "{mode}");
        assert_private(&headers);
    }
    stub.await.unwrap();
    handle.shutdown_gracefully().await.unwrap();
}

const TLS_PROFILE: &str = r#"
[tls_profiles.test]
policy = "compatible"
min_version = "1.3"
"#;

const UNARMED: &str = "2098-01-01T00:00:00Z";

async fn arm(handle: &ServerHandle, source: &str) -> OffsetDateTime {
    let deadline = OffsetDateTime::now_utc() + time::Duration::seconds(4);
    let source = source.replace(UNARMED, &deadline.format(&Rfc3339).unwrap());
    handle
        .reload_config(Config::from_toml_str(&source).unwrap(), false)
        .await
        .unwrap();
    deadline
}

async fn pass_deadline(deadline: OffsetDateTime) {
    let remaining = Duration::try_from(deadline - OffsetDateTime::now_utc()).unwrap_or_default();
    tokio::time::sleep(remaining + Duration::from_millis(50)).await;
}

async fn tls_origin(root: &Path, leaf: &Path) -> ServerHandle {
    let ca = Authority::create(Purpose::Server).unwrap();
    let signer = Authority::open(Purpose::Server, &ca.certificate, ca.key).unwrap();
    let identity = signer.server(&["site.test".into()]).unwrap();
    fs::write(root, Authority::trust_pem(&ca.certificate)).unwrap();
    fs::write(leaf, identity.bundle().as_bytes()).unwrap();
    start(
        Config::from_toml_str(&format!(
            r#"
{TLS_PROFILE}
[[listeners]]
id = "local"
bind = "127.0.0.1:0"
protocol = "https"
tls_profile = "test"
[[certificates]]
id = "leaf"
server_names = ["site.test"]
source = {{ type = "files", certificate = '{leaf}', private_key = '{leaf}' }}
{FIXED}
"#,
            leaf = leaf.display()
        ))
        .unwrap(),
    )
    .await
}

#[tokio::test]
async fn slow_tls_dial_cannot_send_after_close_or_preview_expiry() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root.pem");
    let origin = tls_origin(&root, &tmp.path().join("leaf.pem")).await;
    let origin_addr = plain_addr(&origin);
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let source = format!(
        r#"
{LISTENER}{TLS_PROFILE}
[[upstreams]]
id = "app"
scheme = "https"
sni_server_name = "site.test"
tls_profile = "test"
trust_bundle = '{root}'
http_version = "h1"
connect_timeout_ms = 8000
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{relay_addr}" }}]
[[routes]]
id = "proxy"
listener = "local"
host = "site.test"
path_exact = "/notice"
action = {{ type = "proxy", upstream = "app" }}
{JWT}
[server.publication.proxy.POST]
ends_at = "{UNARMED}"
[server.publication.proxy.GET]
starts_at = "{UNARMED}"
preview_role = "staff"
role_header = "x-role"
"#,
        root = root.display()
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let deadline = arm(&gateway, &source).await;

    let relay = tokio::spawn(async move {
        let mut sockets = Vec::new();
        for _ in 0..2 {
            sockets.push(
                timeout(Duration::from_secs(5), relay.accept())
                    .await
                    .unwrap()
                    .unwrap()
                    .0,
            );
            assert!(
                OffsetDateTime::now_utc() < deadline,
                "both requests must begin dialing within their windows"
            );
        }
        // Do not send anything to the TLS origin until both admitted requests have expired.
        pass_deadline(deadline).await;
        let mut relays = tokio::task::JoinSet::new();
        for mut client in sockets {
            relays.spawn(async move {
                let mut upstream = TcpStream::connect(origin_addr).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
        while let Some(task) = relays.join_next().await {
            task.unwrap();
        }
    });
    let addr = plain_addr(&gateway);
    let staff = token(&serde_json::json!("staff"));
    let auth = [("authorization", staff.as_str())];
    let (post, preview) = tokio::join!(
        request(addr, "POST", "/notice", &auth),
        request(addr, "GET", "/notice", &auth),
    );
    assert_eq!(post.0, StatusCode::GONE);
    assert_eq!(preview.0, StatusCode::NOT_FOUND);
    assert_private(&post.1);
    assert_private(&preview.1);
    timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
    let origin_metrics = origin.metrics().snapshot();
    assert_eq!(origin_metrics.handshakes_succeeded, 2);
    assert_eq!(origin_metrics.requests_total, 0);
    assert_eq!(gateway.metrics().snapshot().upstream_retries, 0);

    gateway.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn a_waiting_request_cannot_send_on_a_reused_connection_after_close() {
    queued_after_close(false, false).await;
}

#[tokio::test]
async fn queue_expiry_takes_precedence_over_a_dial_failure() {
    queued_after_close(true, false).await;
}

#[tokio::test]
async fn queue_expiry_takes_precedence_over_a_public_notice() {
    queued_after_close(true, true).await;
}

fn queue_proxy_config(origin_addr: SocketAddr, breaker: bool, continuity: bool) -> String {
    let continuity_policy = if continuity {
        r#"
[server.continuity.scheduled.GET]
notice = "temporarily unavailable"
notice_until = "2099-01-01T00:00:00Z"
"#
    } else {
        ""
    };
    let breaker_config = if breaker {
        "circuit_breaker = { min_requests = 1, open_duration_ms = 100, half_open_max_probes = 2 }"
    } else {
        ""
    };
    format!(
        r#"
{LISTENER}
[[upstreams]]
id = "app"
http_version = "h1"
connect_timeout_ms = 8000
max_connections_per_endpoint = 1
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{origin_addr}" }}]
{breaker_config}
[[routes]]
id = "scheduled"
listener = "local"
host = "site.test"
path_exact = "/scheduled"
action = {{ type = "proxy", upstream = "app" }}
[[routes]]
listener = "local"
host = "site.test"
path_exact = "/hold"
action = {{ type = "proxy", upstream = "app" }}
[server.publication.scheduled.GET]
ends_at = "{UNARMED}"
{continuity_policy}
"#
    )
}

async fn serve_queue_origin(
    origin: TcpListener,
    stop_origin: bool,
    breaker: bool,
    hold_started: tokio::sync::oneshot::Sender<()>,
    released: tokio::sync::oneshot::Receiver<()>,
) {
    let (socket, _) = origin.accept().await.unwrap();
    let mut socket = BufReader::new(socket);
    assert!(read_head(&mut socket).await.starts_with("GET /scheduled "));
    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: public, max-age=300\r\nExpires: Wed, 01 Jan 2031 00:00:00 GMT\r\nSurrogate-Control: max-age=900\r\n\r\nok").await.unwrap();
    if breaker {
        assert!(read_head(&mut socket).await.starts_with("GET /hold "));
        socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        let (probe, _) = origin.accept().await.unwrap();
        socket = BufReader::new(probe);
    }
    assert!(read_head(&mut socket).await.starts_with("GET /hold "));
    hold_started.send(()).unwrap();
    released.await.unwrap();
    if stop_origin {
        drop(origin);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        return;
    }
    socket
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .unwrap();
    tokio::select! {
        extra_request = read_head(&mut socket) => assert!(extra_request.is_empty(), "unexpected upstream request {extra_request}"),
        Ok(_) = origin.accept() => unreachable!("the gateway dialed an extra connection"),
    }
}

async fn queued_after_close(stop_origin: bool, continuity: bool) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let breaker = stop_origin && !continuity;
    let source = queue_proxy_config(origin.local_addr().unwrap(), breaker, continuity);
    let config = match Config::from_toml_str(&source) {
        Err(gateaegis_core::Error::ConfigParse(message))
            if continuity && message.contains("unknown field `continuity`") =>
        {
            return;
        }
        result => result.unwrap(),
    };
    let (hold_started, origin_waiting) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let stub = tokio::spawn(serve_queue_origin(
        origin,
        stop_origin,
        breaker,
        hold_started,
        released,
    ));
    let gateway = start(config).await;
    let deadline = arm(&gateway, &source).await;
    let addr = plain_addr(&gateway);
    let (status, headers, body) = request(addr, "GET", "/scheduled", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");
    assert_private(&headers);

    if breaker {
        assert_eq!(
            request(addr, "GET", "/hold", &[]).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        timeout(Duration::from_secs(3), async {
            while gateway.list_upstreams()[0].circuit_breaker_state
                != Some(gateaegis_core::lb::CircuitBreakerState::HalfOpen)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    let first_request = tokio::spawn(request(addr, "GET", "/hold", &[]));
    timeout(Duration::from_secs(2), origin_waiting)
        .await
        .unwrap()
        .unwrap();
    let waiting = tokio::spawn(request(addr, "GET", "/scheduled", &[]));
    let metrics = gateway.metrics();
    timeout(Duration::from_secs(2), async {
        while metrics.snapshot().upstream_requests < 3 + u64::from(breaker) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(OffsetDateTime::now_utc() < deadline);
    pass_deadline(deadline).await;
    release.send(()).unwrap();
    assert_eq!(first_request.await.unwrap().0, StatusCode::OK);
    let (status, headers, _) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::GONE);
    assert_private(&headers);
    assert_eq!(metrics.snapshot().upstream_retries, 0);
    if breaker {
        assert_eq!(
            gateway.list_upstreams()[0].circuit_breaker_state,
            Some(gateaegis_core::lb::CircuitBreakerState::HalfOpen)
        );
    }
    timeout(Duration::from_secs(2), stub)
        .await
        .unwrap()
        .unwrap();
    gateway.shutdown_gracefully().await.unwrap();
}

fn timed_proxy_config(endpoints: &str, version: &str, options: &str) -> String {
    format!(
        r#"
{LISTENER}
[[upstreams]]
id = "upstream"
http_version = "{version}"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{endpoints}]
{options}
[[routes]]
id = "release"
listener = "local"
host = "site.test"
path_exact = "/release"
action = {{ type = "proxy", upstream = "upstream" }}
[server.publication.release.GET]
ends_at = "{UNARMED}"
"#
    )
}

#[tokio::test]
async fn sent_request_can_finish_after_close() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = timed_proxy_config(
        &format!(r#"{{ addr = "{}" }}"#, origin.local_addr().unwrap()),
        "h1",
        "",
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let deadline = arm(&gateway, &source).await;
    let downstream = tokio::spawn(request(plain_addr(&gateway), "GET", "/release", &[]));
    let mut origin = BufReader::new(
        timeout(Duration::from_secs(3), origin.accept())
            .await
            .unwrap()
            .unwrap()
            .0,
    );
    assert!(read_head(&mut origin).await.starts_with("GET /release "));
    assert!(OffsetDateTime::now_utc() < deadline);
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nbefore")
        .await
        .unwrap();
    pass_deadline(deadline).await;
    origin.write_all(b"!!").await.unwrap();
    let (status, headers, body) = downstream.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_private(&headers);
    assert_eq!(body, "before!!");
    gateway.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn retry_wait_preserves_the_first_upstream_response() {
    preserve_retry_response(false).await;
}

#[tokio::test]
async fn closing_during_the_first_attempt_preserves_the_upstream_response() {
    preserve_retry_response(true).await;
}

async fn preserve_retry_response(late_response: bool) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoints = format!(
        r#"{{ addr = "{}" }}, {{ addr = "{}" }}"#,
        origin.local_addr().unwrap(),
        backup.local_addr().unwrap()
    );
    let source = timed_proxy_config(
        &endpoints,
        "h1",
        "retry = { max_retries = 1, retry_budget_percent = 100, backoff_base_ms = 9000 }",
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let deadline = arm(&gateway, &source).await;
    let response = tokio::spawn(request(plain_addr(&gateway), "GET", "/release", &[]));
    let ((first, _), unused) = timeout(Duration::from_secs(3), async {
        tokio::select! {
            conn = origin.accept() => (conn.unwrap(), backup),
            conn = backup.accept() => (conn.unwrap(), origin),
        }
    })
    .await
    .unwrap();
    let mut first = BufReader::new(first);
    assert!(read_head(&mut first).await.starts_with("GET /release "));
    assert!(OffsetDateTime::now_utc() < deadline);
    if late_response {
        pass_deadline(deadline).await;
    }
    first.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 17\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwait").await.unwrap();
    let (status, headers, body) = tokio::select! {
        result = response => result.unwrap(),
        result = unused.accept() => unreachable!("unexpected retry connection {result:?}"),
    };
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers[header::RETRY_AFTER], "17");
    assert_eq!(body, "wait");
    assert_private(&headers);
    assert_eq!(gateway.metrics().snapshot().upstream_retries, 0);
    gateway.shutdown_gracefully().await.unwrap();
}

async fn read_h2_frame(stream: &mut TcpStream) -> std::io::Result<(u8, u8)> {
    let mut header = [0u8; 9];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes([0, header[0], header[1], header[2]]);
    tokio::io::copy(&mut stream.take(u64::from(len)), &mut tokio::io::sink()).await?;
    Ok((header[3], header[4]))
}

#[tokio::test]
async fn http2_stream_capacity_granted_after_close_cannot_send_headers() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = timed_proxy_config(
        &format!(r#"{{ addr = "{}" }}"#, origin.local_addr().unwrap()),
        "h2",
        "",
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let deadline = arm(&gateway, &source).await;
    let response = tokio::spawn(request(plain_addr(&gateway), "GET", "/release", &[]));
    hold_h2_until_closed(origin, deadline).await;
    let (status, headers, _) = response.await.unwrap();
    assert_eq!(status, StatusCode::GONE);
    assert_private(&headers);
    gateway.shutdown_gracefully().await.unwrap();
}

async fn hold_h2_until_closed(origin: TcpListener, deadline: OffsetDateTime) {
    let (mut peer, _) = timeout(Duration::from_secs(3), origin.accept())
        .await
        .unwrap()
        .unwrap();
    // The peer advertises zero outbound stream slots during the initial SETTINGS exchange.
    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    timeout(Duration::from_secs(3), async {
        loop {
            let frame = read_h2_frame(&mut peer).await.unwrap();
            assert_ne!(frame.0, 1);
            if frame == (4, 1) {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(OffsetDateTime::now_utc() < deadline);
    pass_deadline(deadline).await;
    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
        .await
        .unwrap();
    timeout(Duration::from_secs(3), async {
        while let Ok((kind, _)) = read_h2_frame(&mut peer).await {
            assert_ne!(kind, 1, "the upstream received a request");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unpublished_inference_h2_request_keeps_decision_and_refunds_quota() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = timed_proxy_config(
        &format!(r#"{{ addr = "{}" }}"#, origin.local_addr().unwrap()),
        "h2",
        "retry = { max_retries = 0 }",
    )
    .replace(
        "[server.publication.release.GET]",
        &format!(
            r#"
allowed_methods = ["POST"]
{JWT}
[server.inference.routes.release]
api = "chat"
fixed_tenant = "team"
[server.inference.tenants.team]
models = ["mock"]
budget = {{ requests_per_minute = 1 }}
[server.publication.release.POST]"#
        ),
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let deadline = arm(&gateway, &source).await;
    let tcp = TcpStream::connect(plain_addr(&gateway)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::post("/release")
        .header("host", "site.test")
        .header("content-type", "application/json")
        .header("authorization", token(&serde_json::json!("staff")))
        .body(http_body_util::Full::new(Bytes::from_static(
            br#"{"model":"mock","messages":[{"role":"user","content":"test"}],"max_tokens":8}"#,
        )))
        .unwrap();
    let response = tokio::spawn(async move { sender.send_request(req).await.unwrap() });
    hold_h2_until_closed(origin, deadline).await;
    let response = timeout(Duration::from_secs(3), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::GONE);
    assert_private(response.headers());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "publication closed");
    assert!(
        gateway
            .metrics()
            .render_prometheus()
            .contains("gateaegis_inference_quota_unconfirmed_total 0")
    );
    gateway.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn http2_publication_can_send_when_the_peer_accepts_streams() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = timed_proxy_config(
        &format!(r#"{{ addr = "{}" }}"#, origin.local_addr().unwrap()),
        "h2",
        "",
    );
    let peer = tokio::spawn(async move {
        let (connection, _) = origin.accept().await.unwrap();
        hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(
                TokioIo::new(connection),
                hyper::service::service_fn(|request: Request<_>| async move {
                    assert_eq!(request.uri().path(), "/release");
                    Ok::<_, std::convert::Infallible>(http::Response::new(
                        http_body_util::Full::new(Bytes::from_static(b"ok")),
                    ))
                }),
            )
            .await
            .unwrap();
    });
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let (status, headers, body) = request(plain_addr(&gateway), "GET", "/release", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_private(&headers);
    assert_eq!(body, "ok");
    gateway.shutdown_gracefully().await.unwrap();
    timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn dedicated_http2_stream_wait_is_bounded_by_the_total_upstream_deadline() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = timed_proxy_config(
        &format!(r#"{{ addr = "{}" }}"#, origin.local_addr().unwrap()),
        "h2",
        "retry = { max_retries = 0, total_timeout_ms = 1500 }",
    );
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let response = tokio::spawn(request(plain_addr(&gateway), "GET", "/release", &[]));
    let (mut peer, _) = timeout(Duration::from_secs(3), origin.accept())
        .await
        .unwrap()
        .unwrap();
    // Keep the stream limit at zero, without terminating the connection.
    peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0])
        .await
        .unwrap();
    let (status, headers, _) = timeout(Duration::from_secs(4), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_private(&headers);
    assert_eq!(gateway.metrics().snapshot().upstream_retries, 0);
    gateway.shutdown_gracefully().await.unwrap();
}

struct StalledGrpcBody(Option<Bytes>);

impl hyper::body::Body for StalledGrpcBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0.take().map_or(std::task::Poll::Pending, |chunk| {
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
        })
    }
}

#[tokio::test]
async fn dedicated_http2_deadline_also_covers_a_started_grpc_body() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source = timed_proxy_config(
        &format!(r#"{{ addr = "{}" }}"#, origin.local_addr().unwrap()),
        "h2",
        "",
    );
    let peer = tokio::spawn(async move {
        let (connection, _) = origin.accept().await.unwrap();
        let service = hyper::service::service_fn(|request: Request<_>| async move {
            let remaining = gateaegis_core::proxy::parse_grpc_timeout(request.headers()).unwrap();
            assert!(remaining <= Duration::from_millis(1200));
            let response = http::Response::builder()
                .header("content-type", "application/grpc")
                .body(StalledGrpcBody(Some(Bytes::from_static(
                    b"\x00\x00\x00\x00\x01x",
                ))))
                .unwrap();
            Ok::<_, std::convert::Infallible>(response)
        });
        hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(TokioIo::new(connection), service)
            .await
            .unwrap();
    });
    let gateway = start(Config::from_toml_str(&source).unwrap()).await;
    let mut downstream = client(plain_addr(&gateway)).await;
    let request = Request::get("/release")
        .header("host", "site.test")
        .header("content-type", "application/grpc")
        .header("grpc-timeout", "1200m")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = timeout(Duration::from_secs(3), downstream.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_private(response.headers());
    let mut body = response.into_body();
    let first = timeout(Duration::from_secs(3), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.data_ref().unwrap().as_ref(), b"\x00\x00\x00\x00\x01x");
    assert!(
        timeout(Duration::from_secs(4), body.collect())
            .await
            .unwrap()
            .is_err()
    );
    drop(downstream);
    gateway.shutdown_gracefully().await.unwrap();
    timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
}
