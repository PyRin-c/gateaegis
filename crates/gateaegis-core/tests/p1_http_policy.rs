//! Loopback regression coverage for migrated upload limits and ordinary HTTP buffering.

#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{BodyError, Config, GateBody, ServerBuilder, migrate_nginx_conf};
use http::{Request, Response};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn client(addr: SocketAddr, start: &str) -> TcpStream {
    let mut conn = TcpStream::connect(addr).await.expect("client connect");
    conn.write_all(start.as_bytes()).await.expect("request");
    conn
}

async fn receive(mut conn: TcpStream) -> String {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), conn.read_to_end(&mut bytes))
        .await
        .expect("response deadline")
        .expect("read response");
    String::from_utf8(bytes).expect("text response")
}

async fn receive_upload_response(conn: TcpStream, status: u16, case: &str) -> String {
    // An early rejection can close the socket while the upload is in progress.
    // Require the complete HTTP response, which is delimited by Content-Length.
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .expect("read upload status");
        assert!(
            line.starts_with(&format!("HTTP/1.1 {status} ")),
            "{case}: {line:?}"
        );

        let mut content_length = None;
        loop {
            line.clear();
            reader
                .read_line(&mut line)
                .await
                .expect("read upload headers");
            assert!(
                line.ends_with("\r\n"),
                "{case}: incomplete response headers"
            );
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').expect("response header");
            if name.eq_ignore_ascii_case("content-length") {
                assert!(content_length.is_none(), "{case}: duplicate Content-Length");
                content_length = Some(value.trim().parse().expect("valid Content-Length"));
            }
        }
        let mut body = vec![0; content_length.expect("upload response has Content-Length")];
        reader
            .read_exact(&mut body)
            .await
            .expect("read complete upload response body");
        String::from_utf8(body).expect("text response")
    })
    .await
    .expect("upload response deadline")
}

fn request(path: &str, method: &str, headers: &str, wire_body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n{headers}\r\n{wire_body}"
    )
}

struct SlowBody {
    delay: Pin<Box<tokio::time::Sleep>>,
    frames: u8,
}

impl Body for SlowBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let text = match self.frames {
            0 => "first",
            1 => {
                if self.delay.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                "last"
            }
            _ => return Poll::Ready(None),
        };
        self.frames += 1;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(text.as_bytes())))))
    }
}

async fn origin() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let address = listener.local_addr().expect("origin address");
    let calls = Arc::new(AtomicUsize::new(0));
    let shared = Arc::clone(&calls);
    let task = tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let calls = Arc::clone(&shared);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let calls = Arc::clone(&calls);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let reply = match request.uri().path() {
                            "/too-big" => Response::new(GateBody::full("abcdefghijklmnopq")),
                            path @ ("/slow" | "/events") => Response::builder()
                                .header(
                                    "content-type",
                                    if path == "/events" {
                                        "text/event-stream"
                                    } else {
                                        "text/plain"
                                    },
                                )
                                .body(GateBody::from_body(SlowBody {
                                    delay: Box::pin(tokio::time::sleep(Duration::from_millis(800))),
                                    frames: 0,
                                }))
                                .expect("streaming origin response"),
                            "/size" => {
                                let received = request.into_body().collect().await;
                                match received {
                                    Ok(body) => Response::new(GateBody::full(
                                        body.to_bytes().len().to_string(),
                                    )),
                                    Err(_) => Response::builder()
                                        .status(400)
                                        .body(GateBody::empty())
                                        .expect("incomplete upload"),
                                }
                            }
                            _ => Response::new(GateBody::full(
                                request
                                    .into_body()
                                    .collect()
                                    .await
                                    .expect("origin body")
                                    .to_bytes(),
                            )),
                        };
                        Ok::<_, Infallible>(reply)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(conn), service)
                    .await;
            });
        }
    });
    (address, calls, task)
}

async fn assert_static_policy(addr: SocketAddr, old: bool) {
    for (path, encoding, native_type, native_body) in [
        (
            "/note.txt",
            "identity",
            "text/plain; charset=utf-8",
            "identity",
        ),
        (
            "/unknown.fixture",
            "gzip, br",
            "application/octet-stream",
            "unknown",
        ),
        (
            "/note.txt",
            "gzip",
            "text/plain; charset=utf-8",
            "gzip sibling",
        ),
        (
            "/note.txt",
            "br",
            "text/plain; charset=utf-8",
            "brotli sibling",
        ),
        (
            "/note.txt",
            "zstd",
            "text/plain; charset=utf-8",
            "zstd sibling",
        ),
    ] {
        let headers = format!("Accept-Encoding: {encoding}\r\n");
        let response = receive(client(addr, &request(path, "GET", &headers, "")).await).await;
        let mime = if old { native_type } else { "text/plain" };
        let body = if old {
            native_body
        } else if path == "/note.txt" {
            "identity"
        } else {
            "unknown"
        };
        assert!(
            response.starts_with("HTTP/1.1 200") && response.ends_with(body),
            "{response}"
        );
        assert!(
            response.contains(&format!("content-type: {mime}\r\n")),
            "{response}"
        );
        assert_eq!(
            response.contains("vary: Accept-Encoding"),
            old,
            "{response}"
        );
    }
    let conditional = request("/note.txt", "GET", "If-Match: \"unrelated\"\r\n", "");
    assert!(
        receive(client(addr, &conditional).await)
            .await
            .starts_with("HTTP/1.1 412")
    );
}

async fn assert_upload_limit(addr: SocketAddr, cap: usize) {
    let headers = format!("Content-Length: {cap}\r\n");
    let mut upload = client(addr, &request("/size", "POST", &headers, "")).await;
    upload
        .write_all(&vec![b'x'; cap])
        .await
        .expect("upload at cap");
    let body = receive_upload_response(upload, 200, "declared upload at cap").await;
    assert_eq!(body, cap.to_string());

    let oversize = format!("Content-Length: {}\r\nExpect: 100-continue\r\n", cap + 1);
    let declared = client(addr, &request("/size", "POST", &oversize, "")).await;
    assert_eq!(
        receive_upload_response(declared, 413, "declared upload over cap").await,
        "request body exceeds configured max_body_bytes"
    );

    let mut chunked = client(
        addr,
        &request(
            "/size",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            &format!("{:x}\r\n", cap + 1),
        ),
    )
    .await;
    chunked
        .write_all(&vec![b'x'; cap + 1])
        .await
        .expect("chunked upload over cap");
    // The extra data byte must trigger rejection immediately. Sending the
    // terminator would race the server closing with unread request bytes.
    let body = receive_upload_response(chunked, 413, "chunked upload over cap").await;
    assert!(!body.is_empty(), "chunked rejection body");
}

#[tokio::test]
async fn existing_nginx_toml_keeps_static_representations_and_body_limits() {
    const MIB: usize = 1024 * 1024;
    let root = tempfile::tempdir().expect("root");
    for (path, body) in [
        ("note.txt", "identity"),
        ("unknown.fixture", "unknown"),
        ("note.txt.gz", "gzip sibling"),
        ("note.txt.br", "brotli sibling"),
        ("note.txt.zst", "zstd sibling"),
    ] {
        std::fs::write(root.path().join(path), body).expect("fixture");
    }
    let root = root.path().display().to_string().replace('\\', "/");
    let (peer, _, origin) = origin().await;
    // The P0 generator emitted these action values and nginx metadata. Its
    // serialized routes have no representation switch or location body cap.
    let legacy = Config::from_toml_str(&format!(
        r#"
        [[listeners]]
        id = "local"
        bind = "127.0.0.1:0"
        protocol = "http"
        [[upstreams]]
        id = "origin"
        allowed_cidrs = ["127.0.0.1/32"]
        endpoints = [{{addr = "{peer}"}}]
        [[routes]]
        listener = "local"
        host = "app.test"
        path_exact = "/size"
        action = {{type = "proxy", upstream = "origin"}}
        [routes.nginx]
        server = "nginx_server_1"
        server_name = "app.test"
        default_server = true
        [[routes]]
        listener = "local"
        host = "app.test"
        path_prefix = "/"
        action = {{type = "static_files", root = "{root}", index = "index.html", precompressed = true, dynamic_compression = true, mime_types = {{html = "text/html", htm = "text/html"}}}}
        [routes.nginx]
        server = "nginx_server_1"
        server_name = "app.test"
        default_server = true
        fallback = true
        "#
    )).expect("load existing migration");
    let migration = migrate_nginx_conf(&format!(
        r#"server {{
            listen 127.0.0.1:0;
            server_name app.test;
            root "{root}";
            location = /size {{ proxy_pass http://{peer}; }}
        }}"#
    ))
    .expect("migrate the same site");
    assert!(
        !migration.has_manual_actions(),
        "{:?}",
        migration.diagnostics
    );
    let migrated_toml = toml::to_string(&migration.config).expect("serialize");
    assert!(migrated_toml.contains("static_representations = true"));
    let renewed = Config::from_toml_str(&migrated_toml).expect("reparse migration");

    let mut legacy_with_cap = legacy.clone();
    for route in &mut legacy_with_cap.routes {
        route
            .nginx
            .as_mut()
            .expect("P0 nginx metadata")
            .max_body_bytes = Some(MIB);
    }
    let mut renewed_without_cap = renewed.clone();
    for route in &mut renewed_without_cap.routes {
        route
            .nginx
            .as_mut()
            .expect("P1 nginx metadata")
            .max_body_bytes = None;
    }
    for (cfg, old, cap) in [
        (legacy, true, 10 * MIB),
        (renewed, false, MIB),
        (legacy_with_cap, true, MIB),
        (renewed_without_cap, false, 10 * MIB),
    ] {
        let handle = ServerBuilder::new(cfg)
            .build()
            .expect("server")
            .start()
            .await
            .expect("start");
        let addr = handle.bound_listeners()[0].local_addr;
        assert_static_policy(addr, old).await;
        assert_upload_limit(addr, cap).await;
        handle.shutdown_gracefully().await.expect("shutdown");
    }
    origin.abort();
}

#[tokio::test]
async fn migrated_static_tables_and_gzip_follow_the_effective_location() {
    let root = tempfile::tempdir().expect("root");
    for relative in ["", "raw", "plain"] {
        let dir = root.path().join(relative);
        std::fs::create_dir_all(&dir).expect("subdirectory");
        std::fs::write(dir.join("page.custom"), "plain").expect("identity file");
        // Header and selection are tested through raw HTTP/1.1. The file bytes
        // are opaque to the gzip_static sender.
        std::fs::write(dir.join("page.custom.gz"), "gzip file").expect("gzip sibling");
        std::fs::write(dir.join("page.custom.br"), "br file").expect("br sibling");
    }
    let migration = migrate_nginx_conf(&format!(
        r#"
        http {{
            types {{ application/x-custom custom; }}
            default_type application/x-fallback;
            gzip_static on;
            server {{
                listen 127.0.0.1:0;
                server_name app.test;
                root "{}";
                location /raw/ {{ types {{}} }}
                location /plain/ {{ gzip_static off; }}
            }}
        }}
    "#,
        root.path().display().to_string().replace('\\', "/")
    ))
    .expect("migrate static");
    assert!(
        !migration.has_manual_actions(),
        "{:?}",
        migration.diagnostics
    );
    let handle = ServerBuilder::new(migration.config)
        .build()
        .expect("server")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;
    for (path, enc, expect, mime, vary) in [
        (
            "/page.custom",
            "gzip, br",
            "gzip file",
            "application/x-custom",
            true,
        ),
        (
            "/page.custom",
            "gzip;q=0, br",
            "plain",
            "application/x-custom",
            true,
        ),
        (
            "/raw/page.custom",
            "br",
            "plain",
            "application/x-fallback",
            true,
        ),
        (
            "/plain/page.custom",
            "gzip, br",
            "plain",
            "application/x-custom",
            false,
        ),
    ] {
        let headers = format!("Accept-Encoding: {enc}\r\n");
        let response = receive(client(addr, &request(path, "GET", &headers, "")).await).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.contains(&format!("content-type: {mime}\r\n")),
            "{response}"
        );
        assert_eq!(
            response.contains("vary: Accept-Encoding"),
            vary,
            "{response}"
        );
        assert_eq!(
            response.contains("content-encoding: gzip"),
            expect == "gzip file",
            "{response}"
        );
        assert!(response.ends_with(expect), "{response}");
    }
    let headers = "Via: 1.1 loopback.test\r\nAccept-Encoding: gzip\r\n";
    let response = receive(client(addr, &request("/page.custom", "GET", headers, "")).await).await;
    assert!(
        response.contains("vary: Accept-Encoding") && response.ends_with("plain"),
        "{response}"
    );
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn migrated_limits_apply_to_chunked_and_declared_bodies_across_route_hops() {
    let (peer, origin_calls, origin) = origin().await;
    let migration = migrate_nginx_conf(&format!(r"
        http {{
            client_max_body_size 100k;
            server {{
                listen 127.0.0.1:0;
                server_name app.test;
                client_max_body_size 8;
                location / {{ proxy_pass http://{peer}; }}
                location /tight/ {{ client_max_body_size 4; proxy_pass http://{peer}; }}
                location = /widen {{ client_max_body_size 4; rewrite ^ /target last; return 200 never; }}
                location = /narrow {{ client_max_body_size 10; rewrite ^ /tight/upload last; return 200 never; }}
                location = /fixed {{ client_max_body_size 4; return 200 fixed; }}
                location = /target {{ client_max_body_size 12; proxy_pass http://{peer}; }}
            }}
        }}
    ")).expect("migration");
    assert!(
        !migration.has_manual_actions(),
        "{:?}",
        migration.diagnostics
    );
    let toml = toml::to_string(&migration.config).expect("serialize migration");
    let cfg = Config::from_toml_str(&toml).expect("read migration");
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("server")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    for (path, cap) in [
        ("/upload", 8),
        ("/tight/upload", 4),
        ("/widen", 4),
        ("/narrow", 4),
        ("/fixed", 4),
    ] {
        for chunked in [false, true] {
            for size in [cap, cap + 1] {
                let payload = "x".repeat(size);
                let (headers, wire) = if chunked {
                    // The excess byte triggers rejection before the terminating chunk.
                    let end = if size > cap { "" } else { "\r\n0\r\n\r\n" };
                    (
                        "Transfer-Encoding: chunked\r\n".to_owned(),
                        format!(
                            "2\r\n{}\r\n{:x}\r\n{}{end}",
                            &payload[..2],
                            size - 2,
                            &payload[2..]
                        ),
                    )
                } else {
                    (format!("Content-Length: {size}\r\n"), payload.clone())
                };
                let before = origin_calls.load(Ordering::SeqCst);
                let conn = client(addr, &request(path, "POST", &headers, &wire)).await;
                if size > cap {
                    let case = format!("{path}/{chunked}/{size}");
                    let body = receive_upload_response(conn, 413, &case).await;
                    assert!(!body.is_empty(), "{case}: rejection body");
                    assert_eq!(origin_calls.load(Ordering::SeqCst), before);
                } else {
                    let response = receive(conn).await;
                    assert!(
                        response.starts_with("HTTP/1.1 200"),
                        "{path}/{chunked}/{size}: {response}"
                    );
                    if path != "/fixed" {
                        assert!(response.contains(&payload), "{response}");
                    }
                    assert_eq!(
                        origin_calls.load(Ordering::SeqCst),
                        before + usize::from(path != "/fixed")
                    );
                }
            }
        }
    }
    handle.shutdown_gracefully().await.expect("shutdown");
    origin.abort();
}

#[tokio::test]
async fn native_buffering_handles_caps_deadlines_disconnects_and_sse() {
    let (peer, origin_calls, origin) = origin().await;
    let cfg = Config::from_toml_str(&format!(
        r#"
        [server.proxy_buffers.normal.request]
        max_bytes = 8
        timeout_ms = 200
        [server.proxy_buffers.normal.response]
        max_bytes = 16
        timeout_ms = 200
        [[listeners]]
        id = "local"
        bind = "127.0.0.1:0"
        protocol = "http"
        [[upstreams]]
        id = "origin"
        allowed_cidrs = ["127.0.0.1/32"]
        endpoints = [{{addr = "{peer}"}}]
        [[routes]]
        id = "normal"
        listener = "local"
        host = "app.test"
        path_prefix = "/"
        action = {{type = "proxy", upstream = "origin"}}
    "#
    ))
    .expect("parse proxy policy");
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("server")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;
    let upload = |start| request("/echo", "POST", "Transfer-Encoding: chunked\r\n", start);
    let get = |path| request(path, "GET", "", "");

    drop(client(addr, &upload("4\r\ndata\r\n")).await);
    let incomplete = client(addr, &upload("4\r\ndata\r\n")).await;
    assert!(receive(incomplete).await.starts_with("HTTP/1.1 408"));
    let overflow = client(addr, &upload("9\r\n123456789")).await;
    let body = receive_upload_response(overflow, 413, "native chunked upload over cap").await;
    assert!(!body.is_empty(), "chunked rejection body");
    assert_eq!(origin_calls.load(Ordering::SeqCst), 0);
    let mut complete = client(addr, &upload("4\r\n1234\r\n")).await;
    assert_eq!(origin_calls.load(Ordering::SeqCst), 0);
    complete
        .write_all(b"4\r\n5678\r\n0\r\n\r\n")
        .await
        .expect("finish upload");
    let response = receive(complete).await;
    assert!(
        response.starts_with("HTTP/1.1 200") && response.contains("12345678"),
        "{response}"
    );
    assert!(
        receive(client(addr, &get("/too-big")).await)
            .await
            .starts_with("HTTP/1.1 502")
    );
    assert!(
        receive(client(addr, &get("/slow")).await)
            .await
            .starts_with("HTTP/1.1 504")
    );
    drop(client(addr, &get("/slow")).await);

    let mut events = client(addr, &get("/events")).await;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_millis(600), async {
        while !buf.ends_with(b"first\r\n") {
            buf.push(events.read_u8().await.expect("first event"));
        }
    })
    .await
    .expect("SSE delivered before origin EOF");
    assert!(buf.starts_with(b"HTTP/1.1 200"));
    assert!(receive(events).await.contains("last"));
    assert!(
        receive(client(addr, &upload("1\r\nx\r\n0\r\n\r\n")).await)
            .await
            .starts_with("HTTP/1.1 200")
    );
    handle.shutdown_gracefully().await.expect("shutdown");
    origin.abort();
}
