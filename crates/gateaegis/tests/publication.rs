//! Publication windows through the production dispatcher and loopback upstreams.
#![allow(clippy::unwrap_used)]

use std::{fs, net::SocketAddr, path::Path, time::Duration};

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
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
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
    let signed = format!(
        "{}.{}",
        Base64UrlUnpadded::encode_string(br#"{"alg":"HS256"}"#),
        Base64UrlUnpadded::encode_string(
            &serde_json::to_vec(&serde_json::json!({
                "iss": "publication-test",
                "exp": (OffsetDateTime::now_utc() + time::Duration::hours(1)).unix_timestamp(),
                "role": role,
            }))
            .unwrap()
        ),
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
    timeout(Duration::from_secs(12), async {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(conn.with_upgrades());
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "site.test");
        for &(name, value) in headers {
            req = req.header(name, value);
        }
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
    let anonymous = site.replace("id = \"notice\"\n", "");
    assert!(
        Config::from_toml_str(&format!("{anonymous}\n[server.publication.route_0.GET]")).is_err()
    );
    for policy in [
        "[server.publication.route_0.GET]",
        "[server.publication.missing.GET]",
        "[server.publication.notice]",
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
    let (status, headers, body) = request(addr, "GET", "/notice", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "announcement");
    assert_private(&headers);
    let (status, headers, _) = request(addr, "POST", "/notice", &[]).await;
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

#[tokio::test]
async fn subrequest_preview_rejects_duplicate_missing_and_joined_role_values() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let text = format!(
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
    );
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
    let stub = tokio::spawn(async move {
        for (mode, status, fields, _) in auth_tests {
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
    stub.await.unwrap();
    handle.shutdown_gracefully().await.unwrap();
}

const TLS_PROFILE: &str = r#"
[tls_profiles.test]
policy = "compatible"
min_version = "1.3"
"#;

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
    let deadline = OffsetDateTime::now_utc() + time::Duration::seconds(3);
    let expires = deadline.format(&Rfc3339).unwrap();
    let gateway = start(
        Config::from_toml_str(&format!(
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
ends_at = "{expires}"
[server.publication.proxy.GET]
starts_at = "{expires}"
preview_role = "staff"
role_header = "x-role"
"#,
            root = root.display()
        ))
        .unwrap(),
    )
    .await;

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
        let remaining =
            Duration::try_from(deadline - OffsetDateTime::now_utc()).unwrap_or_default();
        tokio::time::sleep(remaining + Duration::from_millis(50)).await;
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
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (hold_started, origin_waiting) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let stub = tokio::spawn(async move {
        let (socket, _) = origin.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        assert!(read_head(&mut socket).await.starts_with("GET /scheduled "));
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: public, max-age=300\r\nExpires: Wed, 01 Jan 2031 00:00:00 GMT\r\nSurrogate-Control: max-age=900\r\n\r\nok").await.unwrap();
        assert!(read_head(&mut socket).await.starts_with("GET /hold "));
        hold_started.send(()).unwrap();
        released.await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        tokio::select! {
            extra_request = read_head(&mut socket) => assert!(extra_request.is_empty(), "unexpected upstream request {extra_request}"),
            Ok(_) = origin.accept() => unreachable!("the gateway dialed an extra connection"),
        }
    });
    let deadline = OffsetDateTime::now_utc() + time::Duration::seconds(3);
    let expires = deadline.format(&Rfc3339).unwrap();
    let gateway = start(
        Config::from_toml_str(&format!(
            r#"
{LISTENER}
[[upstreams]]
id = "app"
http_version = "h1"
connect_timeout_ms = 8000
max_connections_per_endpoint = 1
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{origin_addr}" }}]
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
ends_at = "{expires}"
"#
        ))
        .unwrap(),
    )
    .await;
    let addr = plain_addr(&gateway);
    let (status, headers, body) = request(addr, "GET", "/scheduled", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");
    assert_private(&headers);

    let first_request = tokio::spawn(request(addr, "GET", "/hold", &[]));
    timeout(Duration::from_secs(2), origin_waiting)
        .await
        .unwrap()
        .unwrap();
    let waiting = tokio::spawn(request(addr, "GET", "/scheduled", &[]));
    let metrics = gateway.metrics();
    timeout(Duration::from_secs(2), async {
        while metrics.snapshot().upstream_requests < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(OffsetDateTime::now_utc() < deadline);
    let remaining = Duration::try_from(deadline - OffsetDateTime::now_utc()).unwrap_or_default();
    tokio::time::sleep(remaining + Duration::from_millis(50)).await;
    release.send(()).unwrap();
    assert_eq!(first_request.await.unwrap().0, StatusCode::OK);
    let (status, headers, _) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::GONE);
    assert_private(&headers);
    assert_eq!(metrics.snapshot().upstream_retries, 0);
    timeout(Duration::from_secs(2), stub)
        .await
        .unwrap()
        .unwrap();
    gateway.shutdown_gracefully().await.unwrap();
}
