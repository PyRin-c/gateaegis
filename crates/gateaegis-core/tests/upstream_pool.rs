//! HTTP/1.1 pool regression tests through both Hyper dispatchers.
#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{Config, ServerBuilder, ServerHandle};
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn origin(stream: TcpStream, proxy_header: bool) -> std::io::Result<()> {
    let mut io = BufReader::new(stream);
    if proxy_header {
        let mut header = String::new();
        io.read_line(&mut header).await?;
        if !header.starts_with("PROXY TCP4 ") {
            return Ok(());
        }
    }
    loop {
        let mut line = String::new();
        if io.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
        loop {
            line.clear();
            if io.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            if line == "\r\n" {
                break;
            }
        }
        if path == "/big-head" || path == "/too-big-head" {
            let length = if path == "/big-head" {
                48 * 1024
            } else {
                72 * 1024
            };
            io.write_all(b"HTTP/1.1 200 OK\r\nX-Wide: ").await?;
            for _ in 0..length / 4096 {
                io.write_all(&[b'a'; 4096]).await?;
            }
            io.write_all(b"\r\nContent-Length: 2\r\n\r\nok").await?;
            continue;
        }
        let response = match path.as_str() {
            "/empty" => "Content-Length: 0\r\n\r\n",
            "/chunked" => "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            "/trailers" => {
                "Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n2\r\nok\r\n0\r\nX-End: done\r\n\r\n"
            }
            "/stall" => "Content-Length: 200\r\n\r\npartial",
            "/short" => "Content-Length: 200\r\n\r\nshort",
            "/close" => "Connection: close\r\nContent-Length: 2\r\n\r\nok",
            "/large" => "Content-Length: 65536\r\n\r\n",
            "/stream" => "Content-Length: 1048576\r\n\r\n",
            _ => "Content-Length: 2\r\n\r\nok",
        };
        io.write_all(format!("HTTP/1.1 200 OK\r\n{response}").as_bytes())
            .await?;
        if path == "/large" {
            io.write_all(&vec![b'x'; 65_536]).await?;
        }
        if path == "/stream" {
            for i in 0u8..=255 {
                io.write_all(&[i; 4096]).await?;
            }
        }
        if matches!(path.as_str(), "/short" | "/close") {
            return Ok(());
        }
    }
}

async fn start_proxy(proxy_header: bool) -> (ServerHandle, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let accepts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(origin(stream, proxy_header));
        }
    });
    let outbound = if proxy_header {
        "proxy_protocol = \"v1\""
    } else {
        ""
    };
    let cfg = Config::from_toml_str(&format!(
        r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"
[[upstreams]]
id = "backend"
http_version = "h1"
allowed_cidrs = ["127.0.0.1/32"]
max_connections_per_endpoint = 1
stream_idle_timeout_ms = 300
{outbound}
retry = {{ max_retries = 0 }}
endpoints = [{{ addr = "{addr}", weight = 1 }}]
[[routes]]
listener = "http"
host = "*"
path_prefix = "/"
action = {{ type = "proxy", upstream = "backend" }}
"#
    ))
    .expect("config");
    let server = ServerBuilder::new(cfg).build().expect("build");
    (server.start().await.expect("start"), accepts)
}

async fn client(handle: &ServerHandle) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
    let stream = TcpStream::connect(handle.bound_listeners()[0].local_addr)
        .await
        .expect("connect");
    let (tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("H1");
    tokio::spawn(conn);
    tx
}

fn request(path: &str) -> Request<Empty<Bytes>> {
    Request::get(path)
        .header("host", "test.local")
        .body(Empty::new())
        .expect("request")
}

#[tokio::test]
async fn downstream_slots_track_keepalive_and_disconnect() {
    let (handle, _) = start_proxy(false).await;
    assert_eq!(handle.active_connections(), 0);
    let mut tx = client(&handle).await;
    let resp = tx.send_request(request("/small")).await.expect("response");
    assert_eq!(resp.collect().await.expect("body").to_bytes(), "ok");
    assert_eq!(handle.active_connections(), 1);
    drop(tx);
    tokio::time::timeout(Duration::from_secs(2), async {
        while handle.active_connections() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("downstream slot released while upstream is pooled");
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h1_reuses_clean_fixed_empty_and_chunked_responses() {
    let (handle, accepts) = start_proxy(false).await;
    let mut tx = client(&handle).await;
    for path in [
        "/small",
        "/large",
        "/empty",
        "/chunked",
        "/trailers",
        "/small",
        "/close",
    ] {
        let resp = tx.send_request(request(path)).await.expect("response");
        assert_eq!(resp.status(), 200);
        let bytes = resp.collect().await.expect("complete body").to_bytes();
        match path {
            "/empty" => assert!(bytes.is_empty()),
            "/large" => assert_eq!(bytes, vec![b'x'; 65_536]),
            _ => assert_eq!(&bytes[..], b"ok"),
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "{path}");
    }
    let next = tx
        .send_request(request("/small"))
        .await
        .expect("new origin connection");
    assert_eq!(&next.collect().await.expect("body").to_bytes()[..], b"ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    drop(tx);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn truncated_body_releases_the_only_permit_without_reuse() {
    let (handle, accepts) = start_proxy(false).await;
    let mut tx = client(&handle).await;
    if let Ok(resp) = tx.send_request(request("/short")).await {
        assert!(resp.status() != 200 || resp.collect().await.is_err());
    }
    drop(tx);
    let mut next = client(&handle).await;
    let resp = tokio::time::timeout(Duration::from_secs(2), next.send_request(request("/small")))
        .await
        .expect("permit released")
        .expect("fresh request");
    assert_eq!(&resp.collect().await.expect("body").to_bytes()[..], b"ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    drop(next);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn idle_timeout_never_returns_a_partial_stream() {
    let (handle, accepts) = start_proxy(false).await;
    let mut tx = client(&handle).await;
    let resp = tx.send_request(request("/stall")).await.expect("headers");
    assert_eq!(resp.status(), 200);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), resp.collect())
            .await
            .expect("timeout enforced")
            .is_err()
    );
    let mut next = client(&handle).await;
    let resp = next
        .send_request(request("/small"))
        .await
        .expect("fresh request");
    assert_eq!(&resp.collect().await.expect("body").to_bytes()[..], b"ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    drop(next);
    drop(tx);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn downstream_disconnect_mid_body_does_not_reuse_the_upstream() {
    let (handle, accepts) = start_proxy(false).await;
    let mut tx = client(&handle).await;
    let mut resp = tx.send_request(request("/stall")).await.expect("headers");
    assert_eq!(resp.status(), 200);
    let first = resp
        .body_mut()
        .frame()
        .await
        .expect("partial")
        .expect("data");
    let data = first.data_ref().expect("data frame");
    assert!(!data.is_empty() && b"partial".starts_with(data));
    drop(resp);
    drop(tx);

    let mut next = client(&handle).await;
    let response =
        tokio::time::timeout(Duration::from_secs(2), next.send_request(request("/small")))
            .await
            .expect("only permit released")
            .expect("new request");
    assert_eq!(
        &response.collect().await.expect("body").to_bytes()[..],
        b"ok"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    drop(next);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn large_heads_and_slow_readers_keep_full_bodies_and_reuse() {
    let (handle, accepts) = start_proxy(false).await;
    let mut tx = client(&handle).await;
    let resp = tx
        .send_request(request("/big-head"))
        .await
        .expect("headers");
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-wide"].as_bytes(), vec![b'a'; 48 * 1024]);
    assert_eq!(resp.collect().await.expect("body").to_bytes(), "ok");
    let resp = tx.send_request(request("/stream")).await.expect("stream");
    assert_eq!(resp.status(), 200);
    tokio::time::sleep(Duration::from_millis(25)).await;
    let body = resp.collect().await.expect("large body").to_bytes();
    assert_eq!(body.len(), 1 << 20);
    for (chunk, value) in body.as_chunks::<4096>().0.iter().zip(0u8..=255) {
        assert!(chunk.iter().all(|&byte| byte == value));
    }
    let resp = tx.send_request(request("/small")).await.expect("reuse");
    assert_eq!(resp.collect().await.expect("body").to_bytes(), "ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    drop(tx);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn oversized_upstream_head_is_still_rejected() {
    let (handle, accepts) = start_proxy(false).await;
    let mut tx = client(&handle).await;
    let resp = tx
        .send_request(request("/too-big-head"))
        .await
        .expect("error response");
    assert_eq!(resp.status(), 502);
    let _ = resp.collect().await.expect("error body");
    let resp = tx
        .send_request(request("/small"))
        .await
        .expect("fresh request");
    assert_eq!(resp.collect().await.expect("body").to_bytes(), "ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    drop(tx);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn outbound_proxy_protocol_never_pools_client_identity() {
    let (handle, accepts) = start_proxy(true).await;
    for _ in 0..2 {
        let mut tx = client(&handle).await;
        let resp = tx.send_request(request("/small")).await.expect("request");
        assert_eq!(&resp.collect().await.expect("body").to_bytes()[..], b"ok");
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    handle.shutdown_gracefully().await.expect("shutdown");
}
