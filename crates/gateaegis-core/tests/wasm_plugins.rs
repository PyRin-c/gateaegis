//! End-to-end integration tests for Pure-Rust sandboxed WebAssembly (`wasmi`) plugins:
//! - Request inspection & request/response header injection (`ReadRequest`, `MutateRequestHeaders`,
//!   `MutateResponseHeaders`)
//! - WAF-style request short-circuiting (`ShortCircuitResponse`: `403 Forbidden` before upstream)
//! - Deterministic fuel-exhaustion trapping on infinite loops (`fail_open = false` vs `true`)
//! - Linear memory cap (`ResourceLimiter` denies excessive `memory.grow` without OOM)
//! - Strict capability least-privilege enforcement & framing header mutation blocking (`host`,
//!   `content-length`, `transfer-encoding`)
//! - Zero-downtime hot reload of WASM plugin capabilities

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use gateaegis_core::config::{
    Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig, UpstreamConfig,
    UpstreamEndpointConfig,
};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::wasm_plugin::{WasmCapability, WasmPluginConfig};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

async fn send_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> (StatusCode, http::HeaderMap, String) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri(path)
        .header("host", host)
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, String::from_utf8_lossy(&body).to_string())
}

async fn spawn_header_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let tag = req
                        .headers()
                        .get("x-wasm-req")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let host = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let body = format!("backend|req={tag}|host={host}|path={}", req.uri().path());
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body)))
                            .expect("resp"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn wasm_plugin_mutates_headers_blocks_framing_and_short_circuits_admin() {
    let backend = spawn_header_echo_backend().await;

    // WAT module:
    // - In `on_request`:
    //   1. Reads path into offset 256; if first 6 bytes == "/admin" (checks byte[1] == 'a'),
    //      calls `short_circuit(403, "blocked-by-wasm")`.
    //   2. Attempts to overwrite forbidden `host` header (must fail with -1!).
    //   3. Sets `x-wasm-req: from-sandbox` (succeeds when MutateRequestHeaders is granted).
    // - In `on_response`:
    //   Sets `x-wasm-resp: verified` (succeeds when MutateResponseHeaders is granted).
    let wat_src = r#"
    (module
      (import "env" "get_request_path" (func $get_path (param i32 i32) (result i32)))
      (import "env" "set_request_header" (func $set_req (param i32 i32 i32 i32) (result i32)))
      (import "env" "set_response_header" (func $set_resp (param i32 i32 i32 i32) (result i32)))
      (import "env" "short_circuit" (func $short (param i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 0)   "x-wasm-req")        ;; len 10
      (data (i32.const 16)  "from-sandbox")      ;; len 12
      (data (i32.const 32)  "x-wasm-resp")       ;; len 11
      (data (i32.const 48)  "verified")          ;; len 8
      (data (i32.const 64)  "blocked-by-wasm")   ;; len 15
      (data (i32.const 80)  "host")              ;; len 4
      (data (i32.const 96)  "evil.example")      ;; len 12

      (func (export "on_request") (result i32)
        (local $n i32)
        (local.set $n (call $get_path (i32.const 256) (i32.const 64)))
        ;; If path starts with "/a" (e.g. "/admin"), short-circuit 403!
        (if (i32.ge_s (local.get $n) (i32.const 2))
          (then
            (if (i32.eq (i32.load8_u (i32.const 257)) (i32.const 97)) ;; 'a'
              (then
                (drop (call $short (i32.const 403) (i32.const 64) (i32.const 15)))
                (return (i32.const 1))
              )
            )
          )
        )
        ;; Attempt forbidden `host` header mutation (must be ignored/rejected by host).
        (drop (call $set_req (i32.const 80) (i32.const 4) (i32.const 96) (i32.const 12)))
        ;; Set allowed custom request header.
        (drop (call $set_req (i32.const 0) (i32.const 10) (i32.const 16) (i32.const 12)))
        (i32.const 0)
      )

      (func (export "on_response") (param $status i32) (result i32)
        (drop (call $set_resp (i32.const 32) (i32.const 11) (i32.const 48) (i32.const 8)))
        (i32.const 0)
      )
    )
    "#;
    let wasm_bytes = wat::parse_str(wat_src).expect("compile wat");

    let mut wasm_plugins = BTreeMap::new();
    wasm_plugins.insert(
        "waf".into(),
        WasmPluginConfig {
            module_path: None,
            max_fuel: 50_000,
            max_memory_bytes: 256 * 1024,
            max_concurrent_invocations: 16,
            allowed_capabilities: vec![
                WasmCapability::ReadRequest,
                WasmCapability::MutateRequestHeaders,
                WasmCapability::MutateResponseHeaders,
                WasmCapability::ShortCircuitResponse,
            ],
            fail_open: false,
        },
    );

    let mut cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "app".into(),
            allow_private_ips: true,
            endpoints: vec![UpstreamEndpointConfig {
                addr: backend.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        wasm_plugins,
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "wasm.test".into(),
            path_prefix: Some("/".into()),
            wasm_plugins: vec!["waf".into()],
            action: RouteAction::Proxy {
                upstream: "app".into(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg.clone())
        .with_in_memory_wasm_module("waf", wasm_bytes)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Allowed path `/hello`: request header injected, forbidden `host` untouched, response header injected.
    let (st1, hdr1, b1) = send_get(addr, "wasm.test", "/hello").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        hdr1.get("x-wasm-resp").and_then(|v| v.to_str().ok()),
        Some("verified")
    );
    assert!(b1.contains("req=from-sandbox"), "body: {b1}");
    assert!(
        !b1.contains("evil.example"),
        "host header must be protected: {b1}"
    );

    // 2. Blocked path `/admin`: short-circuited 403 by WASM plugin!
    let (st2, _, b2) = send_get(addr, "wasm.test", "/admin").await;
    assert_eq!(st2, StatusCode::FORBIDDEN);
    assert_eq!(b2, "blocked-by-wasm");
    assert_eq!(handle.metrics().snapshot().wasm_short_circuits, 1);

    // 3. Hot-reload removing all capabilities -> plugin becomes least-privilege no-op!
    cfg.wasm_plugins
        .get_mut("waf")
        .expect("waf")
        .allowed_capabilities
        .clear();
    handle.reload_config(cfg, false).await.expect("reload");

    let (st3, hdr3, b3) = send_get(addr, "wasm.test", "/admin").await;
    assert_eq!(st3, StatusCode::OK);
    assert!(hdr3.get("x-wasm-resp").is_none());
    assert!(
        b3.contains("req=none"),
        "capabilities stripped must prevent mutation: {b3}"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn wasm_plugin_traps_infinite_loop_via_fuel_and_caps_memory_growth() {
    // 1. Infinite loop module: MUST trap deterministically via `max_fuel`.
    let loop_wat = r#"
    (module
      (memory (export "memory") 1)
      (func (export "on_request") (result i32)
        (loop $spin
          (br $spin)
        )
        (i32.const 0)
      )
    )
    "#;
    let loop_wasm = wat::parse_str(loop_wat).expect("loop wat");

    // 2. Memory bomb module: tries to grow linear memory by 100 pages (6.4 MiB) under a 64 KiB cap.
    //    `memory.grow` MUST return -1 (denied by ResourceLimiter); plugin returns 0 cleanly.
    let mem_wat = r#"
    (module
      (import "env" "set_response_header" (func $set_resp (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 0) "x-grow-denied")
      (data (i32.const 16) "yes")
      (func (export "on_response") (param $status i32) (result i32)
        (if (i32.eq (memory.grow (i32.const 100)) (i32.const -1))
          (then
            (drop (call $set_resp (i32.const 0) (i32.const 13) (i32.const 16) (i32.const 3)))
          )
        )
        (i32.const 0)
      )
    )
    "#;
    let mem_wasm = wat::parse_str(mem_wat).expect("mem wat");

    let mut wasm_plugins = BTreeMap::new();
    wasm_plugins.insert(
        "spin_closed".into(),
        WasmPluginConfig {
            module_path: None,
            max_fuel: 2_000,
            max_memory_bytes: 64 * 1024,
            max_concurrent_invocations: 8,
            allowed_capabilities: Vec::new(),
            fail_open: false,
        },
    );
    wasm_plugins.insert(
        "spin_open".into(),
        WasmPluginConfig {
            module_path: None,
            max_fuel: 2_000,
            max_memory_bytes: 64 * 1024,
            max_concurrent_invocations: 8,
            allowed_capabilities: Vec::new(),
            fail_open: true,
        },
    );
    wasm_plugins.insert(
        "mem_bomb".into(),
        WasmPluginConfig {
            module_path: None,
            max_fuel: 20_000,
            max_memory_bytes: 64 * 1024, // 1 page max -> grow(100) MUST fail!
            max_concurrent_invocations: 8,
            allowed_capabilities: vec![WasmCapability::MutateResponseHeaders],
            fail_open: false,
        },
    );

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        wasm_plugins,
        routes: vec![
            RouteConfig {
                listener: "http".into(),
                host: "sandbox.test".into(),
                path_exact: Some("/spin-closed".into()),
                wasm_plugins: vec!["spin_closed".into()],
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "ok".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                listener: "http".into(),
                host: "sandbox.test".into(),
                path_exact: Some("/spin-open".into()),
                wasm_plugins: vec!["spin_open".into()],
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "survived".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                listener: "http".into(),
                host: "sandbox.test".into(),
                path_exact: Some("/mem-bomb".into()),
                wasm_plugins: vec!["mem_bomb".into()],
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "safe".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_wasm_module("spin_closed", loop_wasm.clone())
        .with_in_memory_wasm_module("spin_open", loop_wasm)
        .with_in_memory_wasm_module("mem_bomb", mem_wasm)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Fail-closed fuel exhaustion -> deterministic 500 without hanging!
    let (st_closed, _, _) = send_get(addr, "sandbox.test", "/spin-closed").await;
    assert_eq!(st_closed, StatusCode::INTERNAL_SERVER_ERROR);

    // 2. Fail-open fuel exhaustion -> traps & logs, but still returns 200!
    let (st_open, _, body_open) = send_get(addr, "sandbox.test", "/spin-open").await;
    assert_eq!(st_open, StatusCode::OK);
    assert_eq!(body_open, "survived");

    // 3. Memory bomb denied cleanly by ResourceLimiter -> 200 with `x-grow-denied: yes`!
    let (st_mem, hdr_mem, body_mem) = send_get(addr, "sandbox.test", "/mem-bomb").await;
    assert_eq!(st_mem, StatusCode::OK);
    assert_eq!(body_mem, "safe");
    assert_eq!(
        hdr_mem.get("x-grow-denied").and_then(|v| v.to_str().ok()),
        Some("yes")
    );

    let snap = handle.metrics().snapshot();
    assert!(snap.wasm_traps >= 2);
    assert!(snap.wasm_invocations >= 3);
    let prom = handle.metrics().render_prometheus();
    assert!(prom.contains("gateaegis_wasm_traps_total "));

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn wasm_plugin_validates_abi_at_load_and_skips_on_response_for_acl_denials() {
    // 1. Export `on_request` with invalid signature (missing `i32` return) MUST fail at build().
    let bad_abi_wat = r#"
    (module
      (memory (export "memory") 1)
      (func (export "on_request"))
    )
    "#;
    let bad_wasm = wat::parse_str(bad_abi_wat).expect("bad wat");
    let mut bad_plugins = BTreeMap::new();
    bad_plugins.insert("bad".into(), WasmPluginConfig::default());
    let bad_cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        wasm_plugins: bad_plugins,
        ..Config::default()
    };
    let build_err = ServerBuilder::new(bad_cfg)
        .with_in_memory_wasm_module("bad", bad_wasm)
        .build()
        .err()
        .expect("invalid ABI signature must fail build");
    assert!(
        build_err.to_string().contains("on_request"),
        "unexpected error: {build_err}"
    );

    // 2. Route denied by IP ACL MUST NOT execute WASM `on_response` hook!
    let resp_wat = r#"
    (module
      (import "env" "set_response_header" (func $set_resp (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 0) "x-wasm-ran")
      (data (i32.const 16) "1")
      (func (export "on_response") (param $status i32) (result i32)
        (drop (call $set_resp (i32.const 0) (i32.const 10) (i32.const 16) (i32.const 1)))
        (i32.const 0)
      )
    )
    "#;
    let resp_wasm = wat::parse_str(resp_wat).expect("resp wat");
    let mut plugins = BTreeMap::new();
    plugins.insert(
        "tagger".into(),
        WasmPluginConfig {
            allowed_capabilities: vec![WasmCapability::MutateResponseHeaders],
            ..WasmPluginConfig::default()
        },
    );
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        wasm_plugins: plugins,
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "acl.test".into(),
            path_prefix: Some("/".into()),
            access_rules: vec![gateaegis_core::acl::IpAccessRule {
                action: gateaegis_core::acl::AccessAction::Deny,
                cidr: "all".into(),
            }],
            wasm_plugins: vec!["tagger".into()],
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_wasm_module("tagger", resp_wasm)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (st, hdrs, _) = send_get(addr, "acl.test", "/denied").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        hdrs.get("x-wasm-ran").is_none(),
        "WASM on_response must not execute on ACL-rejected responses"
    );
    assert_eq!(handle.metrics().snapshot().wasm_invocations, 0);

    handle.shutdown_gracefully().await.expect("shutdown");
}
