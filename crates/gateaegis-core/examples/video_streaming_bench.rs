//! GateAegis Video Streaming Optimization & Quiescent L2 Benchmark Suite.
//!
//! Measures end-to-end throughput, latency (p50/p95/p99), Byte Hit Ratio (BHR), origin offload,
//! chunked L2 AEAD (`GAE3`) direct range-read speedup, Live Read-While-Writer (RWW) TTFB,
//! MP4 keyframe pseudo-streaming, `MoQ` pub-sub fan-out, CMCD/RFC 9218 parsing, and quiescent
//! L2 reconciliation / clean-shutdown drain latency in `--release` mode.
//!
//! Run with:
//! ```text
//! cargo run --release -p gateaegis-core --example video_streaming_bench --jobs 1
//! ```

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cast_precision_loss)]

use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gateaegis_core::cache::{
    CacheL2WritePolicy, CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec,
    RouteCacheRules,
};
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::media::{derive_media_priority, parse_cmcd};
use gateaegis_core::moq::{MoqObject, MoqRelay, MoqRelayConfig};
use gateaegis_core::mp4::{build_synthetic_mp4_fixture, trim_mp4_by_time};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use http::header::{ACCEPT_RANGES, CACHE_CONTROL, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST, RANGE};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type DynResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::convert::Infallible>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn unique_temp_dir(label: &str) -> DynResult<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-bench-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn percentile_us(samples: &mut [u64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_unstable();
    let max_idx = samples.len().saturating_sub(1);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let idx = ((max_idx as f64) * pct).round() as usize;
    samples[idx.min(max_idx)] as f64
}

fn make_http_upstream(id: &str, addr: SocketAddr) -> UpstreamConfig {
    UpstreamConfig {
        id: id.to_string(),
        scheme: UpstreamScheme::Http,
        allow_private_ips: false,
        allowed_cidrs: vec!["127.0.0.1/32".into()],
        lb_policy: LbPolicyKind::WeightedRr,
        consistent_hash_key: ConsistentHashKey::Path,
        http_version: UpstreamHttpVersion::H1,
        connect_timeout_ms: 5_000,
        response_header_timeout_ms: 10_000,
        stream_idle_timeout_ms: 15_000,
        retry: RetryPolicyConfig {
            max_retries: 0,
            total_timeout_ms: 15_000,
            ..RetryPolicyConfig::default()
        },
        endpoints: vec![UpstreamEndpointConfig {
            addr: addr.to_string(),
            weight: 1,
            backup: false,
            down: false,
            slow_start_ms: 0,
        }],
        ..UpstreamConfig::default()
    }
}

async fn send_h1_timed(
    addr: SocketAddr,
    uri: &str,
    range: Option<&str>,
) -> DynResult<(StatusCode, Option<String>, usize, u64, u64)> {
    let t0 = Instant::now();
    let tcp = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = Request::builder()
        .uri(uri)
        .header(HOST, "bench.video.example");
    if let Some(r) = range {
        b = b.header(RANGE, r);
    }
    let req = b.body(Full::new(Bytes::new()))?;
    let mut resp = sender.send_request(req).await?;
    let status = resp.status();
    let x_cache = resp
        .headers()
        .get("x-cache")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut ttfb_us: Option<u64> = None;
    let mut total_bytes = 0usize;
    while let Some(frame_res) = resp.frame().await {
        let frame = frame_res?;
        if let Some(data) = frame.data_ref() {
            if ttfb_us.is_none() && !data.is_empty() {
                ttfb_us = Some(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
            }
            total_bytes = total_bytes.saturating_add(data.len());
        }
    }
    let total_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok((
        status,
        x_cache,
        total_bytes,
        ttfb_us.unwrap_or(total_us),
        total_us,
    ))
}

async fn bench1_vod_zero_copy_and_query_norm() -> DynResult<()> {
    println!("=== [Bench 1] VOD Zero-Copy L1 Cache & Query-String Normalization ===");
    let seg_size = 2 * 1024 * 1024usize;
    let payload = Bytes::from(vec![0xABu8; seg_size]);
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_bytes = Arc::new(AtomicU64::new(0));

    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    let payload_up = payload.clone();
    let hits_up = Arc::clone(&origin_hits);
    let bytes_up = Arc::clone(&origin_bytes);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            let p = payload_up.clone();
            let h = Arc::clone(&hits_up);
            let b = Arc::clone(&bytes_up);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req: Request<hyper::body::Incoming>| {
                            let body = p.clone();
                            let h_in = Arc::clone(&h);
                            let b_in = Arc::clone(&b);
                            async move {
                                h_in.fetch_add(1, Ordering::Relaxed);
                                b_in.fetch_add(body.len() as u64, Ordering::Relaxed);
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "video/mp4")
                                        .header(CACHE_CONTROL, "public, max-age=3600")
                                        .header(ETAG, "\"vod-seg-1\"")
                                        .body(Full::new(body))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    for (label, use_cache, ignore_query) in [
        ("Baseline (no cache, per-viewer ?token=...)", false, false),
        ("Optimized (L1 zero-copy + ignore_query=true)", true, true),
    ] {
        origin_hits.store(0, Ordering::Relaxed);
        origin_bytes.store(0, Ordering::Relaxed);
        let mut caches = BTreeMap::new();
        if use_cache {
            caches.insert(
                "vod".to_string(),
                CacheConfig {
                    memory_max_bytes: 32 * 1024 * 1024,
                    disk_dir: None,
                    disk_max_bytes: 0,
                    max_object_bytes: 8 * 1024 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Never,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
                    origin_shield_upstream: None,
                    distributed_purge_dir: None,
                },
            );
        }
        let cfg = Config {
            listeners: vec![ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("vod".to_string()),
                listener: "http".to_string(),
                host: "bench.video.example".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: use_cache.then(|| "vod".to_string()),
                },
                cache_rules: RouteCacheRules {
                    ignore_query_params: if ignore_query {
                        vec!["token".to_string()]
                    } else {
                        Vec::new()
                    },
                    ..RouteCacheRules::default()
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };
        let handle = ServerBuilder::new(cfg).build()?.start().await?;
        let addr = handle.bound_listeners()[0].local_addr;

        // Warm 1 request for the cached scenario to avoid cold-start skew in steady-state throughput.
        if use_cache {
            let _ = send_h1_timed(addr, "/hls/seg001.m4s?token=warmup", None).await?;
        }

        let concurrency = 32usize;
        let rounds = 4usize;
        let total_reqs = concurrency * rounds;
        let t_start = Instant::now();
        let mut tasks = Vec::with_capacity(concurrency);
        for worker in 0..concurrency {
            tasks.push(tokio::spawn(async move {
                let mut ttfbs = Vec::with_capacity(rounds);
                let mut total_rx = 0u64;
                for r in 0..rounds {
                    let uri = format!("/hls/seg001.m4s?token=viewer_{worker}_{r}");
                    let (status, _, sz, ttfb_us, _) = send_h1_timed(addr, &uri, None).await?;
                    if status != StatusCode::OK || sz != seg_size {
                        return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                            format!("unexpected status={status} size={sz}").into(),
                        );
                    }
                    ttfbs.push(ttfb_us);
                    total_rx = total_rx.saturating_add(sz as u64);
                }
                Ok((ttfbs, total_rx))
            }));
        }
        let mut all_ttfbs = Vec::with_capacity(total_reqs);
        let mut total_client_bytes = 0u64;
        for t in tasks {
            let (mut ts, rx) = t.await??;
            all_ttfbs.append(&mut ts);
            total_client_bytes = total_client_bytes.saturating_add(rx);
        }
        let elapsed_s = t_start.elapsed().as_secs_f64();
        let mib_s = (total_client_bytes as f64) / (1024.0 * 1024.0) / elapsed_s;
        let gbps = (total_client_bytes as f64 * 8.0) / 1e9 / elapsed_s;
        let o_hits = origin_hits.load(Ordering::Relaxed);
        let o_bytes = origin_bytes.load(Ordering::Relaxed);
        let bhr = if total_client_bytes > 0 {
            let offloaded = total_client_bytes.saturating_sub(o_bytes);
            (offloaded as f64) * 100.0 / (total_client_bytes as f64)
        } else {
            0.0
        };
        let p50_ms = percentile_us(&mut all_ttfbs, 0.50) / 1000.0;
        let p95_ms = percentile_us(&mut all_ttfbs, 0.95) / 1000.0;
        let p99_ms = percentile_us(&mut all_ttfbs, 0.99) / 1000.0;
        println!(
            "  {label}:\n    reqs={total_reqs} (256 MiB) | throughput={mib_s:.1} MiB/s ({gbps:.2} Gbps) | origin_reqs={o_hits} | BHR={bhr:.2}% | TTFB p50={p50_ms:.2}ms p95={p95_ms:.2}ms p99={p99_ms:.2}ms"
        );
        handle.shutdown_gracefully().await?;
    }
    Ok(())
}

async fn bench2_vod_slice_caching() -> DynResult<()> {
    println!("\n=== [Bench 2] VOD Slice Caching (1 MiB Aligned Slices) & Random Seek ===");
    let asset_size = 8 * 1024 * 1024usize;
    let asset = Bytes::from(
        (0..asset_size)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect::<Vec<u8>>(),
    );
    let origin_reqs = Arc::new(AtomicUsize::new(0));
    let origin_bytes = Arc::new(AtomicU64::new(0));

    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    let asset_up = asset.clone();
    let reqs_up = Arc::clone(&origin_reqs);
    let bytes_up = Arc::clone(&origin_bytes);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            let data = asset_up.clone();
            let r_cnt = Arc::clone(&reqs_up);
            let b_cnt = Arc::clone(&bytes_up);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let full = data.clone();
                            let r_in = Arc::clone(&r_cnt);
                            let b_in = Arc::clone(&b_cnt);
                            async move {
                                r_in.fetch_add(1, Ordering::Relaxed);
                                if let Some(rh) =
                                    req.headers().get(RANGE).and_then(|v| v.to_str().ok())
                                    && let Some(spec) = rh.strip_prefix("bytes=")
                                    && let Some((s, e)) = spec.split_once('-')
                                    && let (Ok(start), Ok(end)) =
                                        (s.parse::<usize>(), e.parse::<usize>())
                                {
                                    let clamped_end = end.min(full.len().saturating_sub(1));
                                    let slice = full.slice(start..=clamped_end);
                                    b_in.fetch_add(slice.len() as u64, Ordering::Relaxed);
                                    let cr = format!("bytes {start}-{clamped_end}/{}", full.len());
                                    return Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::PARTIAL_CONTENT)
                                            .header(ACCEPT_RANGES, "bytes")
                                            .header(CONTENT_RANGE, cr)
                                            .header(CACHE_CONTROL, "public, max-age=3600")
                                            .header(ETAG, "\"vod-8m-v1\"")
                                            .body(Full::new(slice))
                                            .unwrap_or_else(|_| {
                                                Response::new(Full::new(Bytes::new()))
                                            }),
                                    );
                                }
                                b_in.fetch_add(full.len() as u64, Ordering::Relaxed);
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(ACCEPT_RANGES, "bytes")
                                        .header(CACHE_CONTROL, "public, max-age=3600")
                                        .header(ETAG, "\"vod-8m-v1\"")
                                        .body(Full::new(full))
                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    // 48 overlapping random player seeks (512 KiB - 1.5 MiB) across the 8 MiB movie.
    let seek_ranges: Vec<(usize, usize)> = (0..48usize)
        .map(|i| {
            let start = ((i * 1_310_720) % (asset_size - 1_572_864)) + (i % 7) * 4096;
            let len = 524_288 + (i % 3) * 524_288;
            (start, (start + len - 1).min(asset_size - 1))
        })
        .collect();

    for (label, slice_size) in [
        (
            "Baseline (no slice caching, unaligned Range pass-through)",
            None,
        ),
        (
            "Optimized (slice_size = 1 MiB aligned slice cache)",
            Some(1024 * 1024usize),
        ),
    ] {
        origin_reqs.store(0, Ordering::Relaxed);
        origin_bytes.store(0, Ordering::Relaxed);
        let mut caches = BTreeMap::new();
        caches.insert(
            "slice_c".to_string(),
            CacheConfig {
                memory_max_bytes: 32 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 4 * 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
        let cfg = Config {
            listeners: vec![ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("vod_slice".to_string()),
                listener: "http".to_string(),
                host: "bench.video.example".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: slice_size.map(|_| "slice_c".to_string()),
                },
                cache_rules: RouteCacheRules {
                    slice_size,
                    ..RouteCacheRules::default()
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };
        let handle = ServerBuilder::new(cfg).build()?.start().await?;
        let addr = handle.bound_listeners()[0].local_addr;

        let t0 = Instant::now();
        let mut latencies = Vec::with_capacity(seek_ranges.len());
        let mut total_client_bytes = 0u64;
        for &(s, e) in &seek_ranges {
            let hdr = format!("bytes={s}-{e}");
            let (status, _, sz, _, total_us) =
                send_h1_timed(addr, "/movies/feature.mp4", Some(&hdr)).await?;
            if status != StatusCode::PARTIAL_CONTENT || sz != (e - s + 1) {
                return Err(format!("slice seek mismatch: status={status} got={sz}").into());
            }
            latencies.push(total_us);
            total_client_bytes = total_client_bytes.saturating_add(sz as u64);
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let o_reqs = origin_reqs.load(Ordering::Relaxed);
        let o_bytes = origin_bytes.load(Ordering::Relaxed);
        let bhr = (total_client_bytes.saturating_sub(o_bytes) as f64) * 100.0
            / (total_client_bytes as f64);
        let p50 = percentile_us(&mut latencies, 0.50) / 1000.0;
        let p95 = percentile_us(&mut latencies, 0.95) / 1000.0;
        println!(
            "  {label}:\n    seeks={} | client={:.1} MiB | origin_reqs={o_reqs} | origin={:.1} MiB | BHR={bhr:.1}% | total={elapsed_ms:.1}ms | p50={p50:.2}ms p95={p95:.2}ms",
            seek_ranges.len(),
            total_client_bytes as f64 / (1024.0 * 1024.0),
            o_bytes as f64 / (1024.0 * 1024.0),
        );
        handle.shutdown_gracefully().await?;
    }
    Ok(())
}

async fn bench3_chunked_l2_range_read() -> DynResult<()> {
    println!("\n=== [Bench 3] Chunked L2 (GAE3 Encrypted / GAP3 Plain) Direct Range Read ===");
    let dir = unique_temp_dir("l2-range")?;
    let key_file = dir.join("l2.key");
    std::fs::write(&key_file, [0x5Au8; 32])?;

    let obj_size = 16 * 1024 * 1024usize;
    let body = Bytes::from(vec![0x33u8; obj_size]);
    let entry = Arc::new(CachedEntry {
        primary_key: "http://bench/movie16m.mp4".to_string(),
        secondary_key: "default".to_string(),
        upstream_id: "up".to_string(),
        status: 200,
        headers: vec![("content-type".to_string(), b"video/mp4".to_vec())],
        body,
        stored_at_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        initial_age_secs: 0,
        max_age_secs: 3600,
        stale_while_revalidate_secs: 0,
        stale_if_error_secs: 0,
        must_revalidate: false,
        vary_headers: Vec::new(),
        etag: Some("\"movie16m\"".to_string()),
        last_modified: None,
        tags: Vec::new(),
    });

    for (label, encrypt) in [
        ("GAP3 Plain 16 MiB L2", false),
        ("GAE3 ChaCha20-Poly1305 Encrypted 16 MiB L2", true),
    ] {
        let sub = dir.join(if encrypt { "gae3" } else { "gap3" });
        let cache = Arc::new(HierarchicalCache::new(HierarchicalCacheSpec {
            id: "l2bench".to_string(),
            memory_max_bytes: 64 * 1024, // smaller than 16 MiB so reads hit L2 directly!
            disk_dir: Some(sub),
            disk_max_bytes: 64 * 1024 * 1024,
            max_object_bytes: 32 * 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: encrypt,
            l2_key_file: encrypt.then(|| key_file.clone()),
            distributed_purge_dir: None,
        })?);

        let t_put = Instant::now();
        cache.put("http://bench/movie16m.mp4", "default", Arc::clone(&entry));
        let put_ms = t_put.elapsed().as_secs_f64() * 1000.0;
        let put_mib_s = (obj_size as f64 / (1024.0 * 1024.0)) / (put_ms / 1000.0);

        // Full 16 MiB L2 read baseline (10 iterations)
        let mut full_us = Vec::with_capacity(10);
        for _ in 0..10 {
            let t0 = Instant::now();
            let got = cache
                .get("http://bench/movie16m.mp4", "default")
                .ok_or("expected L2 full HIT")?;
            if got.body.len() != obj_size {
                return Err("full size mismatch".into());
            }
            full_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }

        // Direct 64 KiB Range Read from mid-file (`read_l2_range`, 200 iterations)
        let mut range_us = Vec::with_capacity(200);
        for i in 0..200usize {
            let start = ((i * 65_536) % (obj_size - 65_536)) + 128;
            let end = start + 65_535;
            let t0 = Instant::now();
            let bytes = cache
                .read_l2_range("http://bench/movie16m.mp4", "default", start, end)
                .ok_or("expected L2 range HIT")?;
            if bytes.len() != 65_536 {
                return Err("range size mismatch".into());
            }
            range_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        }

        let full_p50_ms = percentile_us(&mut full_us, 0.50) / 1000.0;
        let range_p50_us = percentile_us(&mut range_us, 0.50);
        let range_p99_us = percentile_us(&mut range_us, 0.99);
        let speedup = (full_p50_ms * 1000.0) / range_p50_us.max(1.0);
        println!(
            "  {label}:\n    write_16MiB={put_ms:.1}ms ({put_mib_s:.1} MiB/s) | full_read_16MiB p50={full_p50_ms:.2}ms | direct_range_64KiB p50={range_p50_us:.1}us p99={range_p99_us:.1}us | speedup={speedup:.1}x"
        );
        cache.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

async fn bench4_live_rww_fanout() -> DynResult<()> {
    println!("\n=== [Bench 4] Live Read-While-Writer (RWW) 50-Viewer Fan-Out ===");
    let chunks = 16usize;
    let chunk_size = 64 * 1024usize;
    let chunk_interval = Duration::from_millis(20); // 16 * 20ms = 320ms live CMAF segment
    let origin_reqs = Arc::new(AtomicUsize::new(0));

    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    let reqs_up = Arc::clone(&origin_reqs);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            let r_cnt = Arc::clone(&reqs_up);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req: Request<hyper::body::Incoming>| {
                            let r_in = Arc::clone(&r_cnt);
                            async move {
                                r_in.fetch_add(1, Ordering::Relaxed);
                                let (tx, rx) = mpsc::channel(32);
                                tokio::spawn(async move {
                                    let chunk_data = Bytes::from(vec![0x77u8; chunk_size]);
                                    for i in 0..chunks {
                                        if i > 0 {
                                            tokio::time::sleep(chunk_interval).await;
                                        }
                                        if tx
                                            .send(Ok(Frame::data(chunk_data.clone())))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                });
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "video/mp4")
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .body(ChannelBody { rx })
                                        .unwrap_or_else(|_| {
                                            let (_, empty_rx) = mpsc::channel(1);
                                            Response::new(ChannelBody { rx: empty_rx })
                                        }),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    for (label, rww_enabled) in [
        (
            "Baseline (Collapsed Forwarding WITHOUT RWW — wait for EOF)",
            false,
        ),
        ("Optimized (Collapsed Forwarding + RWW Streaming Tee)", true),
    ] {
        origin_reqs.store(0, Ordering::Relaxed);
        let mut caches = BTreeMap::new();
        caches.insert(
            "live".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 4 * 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: rww_enabled,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
        let cfg = Config {
            listeners: vec![ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("live".to_string()),
                listener: "http".to_string(),
                host: "bench.video.example".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("live".to_string()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };
        let handle = ServerBuilder::new(cfg).build()?.start().await?;
        let addr = handle.bound_listeners()[0].local_addr;

        let viewers = 50usize;
        let expected_len = chunks * chunk_size;
        let t0 = Instant::now();
        let mut tasks = Vec::with_capacity(viewers);
        for _ in 0..viewers {
            tasks.push(tokio::spawn(async move {
                let (status, _, sz, ttfb_us, total_us) =
                    send_h1_timed(addr, "/live/llhls_chunk_9001.m4s", None).await?;
                if status != StatusCode::OK || sz != expected_len {
                    return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                        format!("live mismatch status={status} sz={sz}").into(),
                    );
                }
                Ok((ttfb_us, total_us))
            }));
        }
        let mut ttfbs = Vec::with_capacity(viewers);
        let mut totals = Vec::with_capacity(viewers);
        for t in tasks {
            let (tf, tt) = t.await??;
            ttfbs.push(tf);
            totals.push(tt);
        }
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let o_reqs = origin_reqs.load(Ordering::Relaxed);
        let ttfb_p50 = percentile_us(&mut ttfbs, 0.50) / 1000.0;
        let ttfb_p95 = percentile_us(&mut ttfbs, 0.95) / 1000.0;
        let done_p95 = percentile_us(&mut totals, 0.95) / 1000.0;
        println!(
            "  {label}:\n    viewers={viewers} | origin_reqs={o_reqs} ({viewers}x collapse) | TTFB p50={ttfb_p50:.1}ms p95={ttfb_p95:.1}ms | complete p95={done_p95:.1}ms | wall={wall_ms:.1}ms"
        );
        handle.shutdown_gracefully().await?;
    }
    Ok(())
}

fn bench5_mp4_pseudo_streaming() -> DynResult<()> {
    println!("\n=== [Bench 5] MP4 Pseudo-Streaming Keyframe Trim (`trim_mp4_by_time`) ===");
    let fixture = build_synthetic_mp4_fixture();
    let iters = 2_000usize;
    let mut lat_us = Vec::with_capacity(iters);
    let mut out_len = 0usize;
    let t_total = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        let trimmed = trim_mp4_by_time(&fixture, Some(2.0), None)?;
        out_len = trimmed.len();
        lat_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    let elapsed_s = t_total.elapsed().as_secs_f64();
    let ops_s = (iters as f64) / elapsed_s;
    let reduction_pct = (1.0 - (out_len as f64 / fixture.len() as f64)) * 100.0;
    let p50 = percentile_us(&mut lat_us, 0.50);
    let p99 = percentile_us(&mut lat_us, 0.99);
    println!(
        "  input={} B -> trimmed={} B ({reduction_pct:.1}% reduction) | {ops_s:.0} trims/s | p50={p50:.1}us p99={p99:.1}us",
        fixture.len(),
        out_len
    );
    Ok(())
}

async fn bench6_moq_relay_fanout() -> DynResult<()> {
    println!("\n=== [Bench 6] MoQ Pub-Sub Relay 100-Subscriber Fan-Out ===");
    let relay = MoqRelay::new(MoqRelayConfig {
        max_tracks: 16,
        max_groups_per_track: 32,
        max_lag_groups: 32,
        max_bytes_total: 64 * 1024 * 1024,
        max_objects_per_track: 512,
        max_objects_total: 4_096,
    });
    let subs_count = 100usize;
    let frames = 200u64;
    let frame_bytes = 4 * 1024usize;
    let payload = Bytes::from(vec![0x55u8; frame_bytes]);

    let mut sub_tasks = Vec::with_capacity(subs_count);
    for _ in 0..subs_count {
        let mut sub = relay.subscribe("live/sports", "video-1080p");
        sub_tasks.push(tokio::spawn(async move {
            let mut got = 0u64;
            while let Some(obj) = sub.recv().await {
                if obj.payload.len() == frame_bytes {
                    got = got.saturating_add(1);
                }
                if got >= frames {
                    break;
                }
            }
            got
        }));
    }

    let t0 = Instant::now();
    for f in 0..frames {
        let ok = relay.publish(
            "live/sports",
            "video-1080p",
            MoqObject {
                group_id: f / 30,
                object_id: f % 30,
                priority: 1,
                datagram: false,
                payload: payload.clone(),
            },
        );
        if !ok {
            return Err("moq publish failed".into());
        }
    }
    let mut delivered = 0u64;
    for t in sub_tasks {
        delivered = delivered.saturating_add(t.await?);
    }
    let elapsed_s = t0.elapsed().as_secs_f64();
    let total_mib = (delivered as f64 * frame_bytes as f64) / (1024.0 * 1024.0);
    let mib_s = total_mib / elapsed_s;
    let fps = (delivered as f64) / elapsed_s;
    println!(
        "  subscribers={subs_count} x frames={frames} ({delivered} deliveries, {total_mib:.1} MiB) | wall={:.2}ms | throughput={mib_s:.1} MiB/s ({fps:.0} frames/s)",
        elapsed_s * 1000.0
    );
    Ok(())
}

fn bench7_cmcd_and_rfc9218_micro() {
    println!("\n=== [Bench 7] CMCD Parsing + RFC 9218 Priority + Dynamic Pacing ===");
    let mut headers = HeaderMap::new();
    headers.insert(
        "cmcd-object",
        HeaderValue::from_static("br=4000,d=2000,ot=v"),
    );
    headers.insert(
        "cmcd-request",
        HeaderValue::from_static("bl=6000,mtp=12000,nor=\"seg002.m4s\""),
    );
    headers.insert("cmcd-status", HeaderValue::from_static("bs"));
    let iters = 100_000usize;
    let t0 = Instant::now();
    let mut acc = 0u64;
    for _ in 0..iters {
        if let Some(cmcd) = parse_cmcd(&headers, None) {
            let prio = derive_media_priority(&headers, "/live/seg001.m4s", Some(&cmcd));
            let bps = cmcd.dynamic_pacing_bytes_per_sec(1.5, 65_536).unwrap_or(0);
            acc = acc.wrapping_add(u64::from(prio.urgency)).wrapping_add(bps);
        }
    }
    let elapsed_s = t0.elapsed().as_secs_f64();
    let ns_per_op = (elapsed_s * 1e9) / (iters as f64);
    let ops_s = (iters as f64) / elapsed_s;
    println!("  {iters} iters | {ns_per_op:.1} ns/op ({ops_s:.0} ops/s) | checksum={acc}");
}

async fn bench8_quiescent_l2_reconcile_and_shutdown() -> DynResult<()> {
    println!("\n=== [Bench 8] L2 Quiescent Reconcile (200 Files) & 32 MiB Encrypted Shutdown ===");
    let dir = unique_temp_dir("quiescent-l2-bench")?;
    let key_file = dir.join("l2-reconcile.key");
    std::fs::write(&key_file, [0x7Eu8; 32])?;

    let l2_dir = dir.join("l2");
    let mk_spec = |id: &str, disk_max: u64| HierarchicalCacheSpec {
        id: id.to_string(),
        memory_max_bytes: 4096,
        disk_dir: Some(l2_dir.clone()),
        disk_max_bytes: disk_max,
        max_object_bytes: 40 * 1024 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: true,
        l2_key_file: Some(key_file.clone()),
        distributed_purge_dir: None,
    };

    let c1 = Arc::new(HierarchicalCache::new(mk_spec("seed", 64 * 1024 * 1024))?);
    let small_body = Bytes::from(vec![0x99u8; 8 * 1024]);
    for i in 0..200usize {
        let pk = format!("http://bench/seg/{i}");
        c1.put(
            &pk,
            "s",
            Arc::new(CachedEntry {
                primary_key: pk.clone(),
                secondary_key: "s".to_string(),
                upstream_id: "up".to_string(),
                status: 200,
                headers: vec![("content-type".to_string(), b"video/mp4".to_vec())],
                body: small_body.clone(),
                stored_at_secs: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
                initial_age_secs: 0,
                max_age_secs: 3600,
                stale_while_revalidate_secs: 0,
                stale_if_error_secs: 0,
                must_revalidate: false,
                vary_headers: Vec::new(),
                etag: None,
                last_modified: None,
                tags: Vec::new(),
            }),
        );
    }

    // FastPath reconcile (same-scope live dir, 200 encrypted files)
    let t_fast = Instant::now();
    let c_fast = Arc::new(HierarchicalCache::new(mk_spec("fast", 64 * 1024 * 1024))?);
    let fast_ms = t_fast.elapsed().as_secs_f64() * 1000.0;
    c_fast.shutdown().await;

    // 32 MiB encrypted write interrupted by `shutdown().await` (R22-#1 prompt abort)
    let huge = Arc::new(CachedEntry {
        primary_key: "http://bench/huge32m".to_string(),
        secondary_key: "s".to_string(),
        upstream_id: "up".to_string(),
        status: 200,
        headers: vec![("content-type".to_string(), b"video/mp4".to_vec())],
        body: Bytes::from(vec![0xAAu8; 32 * 1024 * 1024]),
        stored_at_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        initial_age_secs: 0,
        max_age_secs: 3600,
        stale_while_revalidate_secs: 0,
        stale_if_error_secs: 0,
        must_revalidate: false,
        vary_headers: Vec::new(),
        etag: None,
        last_modified: None,
        tags: Vec::new(),
    });
    let c1_w = Arc::clone(&c1);
    let t_writer = tokio::task::spawn_blocking(move || {
        c1_w.put("http://bench/huge32m", "s", huge);
    });
    tokio::time::sleep(Duration::from_millis(5)).await;
    let t_sd = Instant::now();
    c1.shutdown().await;
    let sd_ms = t_sd.elapsed().as_secs_f64() * 1000.0;
    let _ = t_writer.await;
    let clean_sentinel = !l2_dir.join(".l2-active").exists();

    // Cold FullScan reconcile (200 encrypted files from disk)
    let t_cold = Instant::now();
    let c_cold = Arc::new(HierarchicalCache::new(mk_spec("cold", 64 * 1024 * 1024))?);
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
    let keeper_hit = c_cold.get("http://bench/seg/199", "s").is_some();
    c_cold.shutdown().await;

    println!(
        "  200-file FastPath reconcile={fast_ms:.2}ms | 200-file Cold FullScan reconcile={cold_ms:.2}ms | 32 MiB encrypted write shutdown_drain={sd_ms:.2}ms (sentinel_removed={clean_sentinel}, keeper_hit={keeper_hit})"
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::main]
async fn main() -> DynResult<()> {
    println!("GateAegis Video Streaming Optimization Release Benchmark\n");
    bench1_vod_zero_copy_and_query_norm().await?;
    bench2_vod_slice_caching().await?;
    bench3_chunked_l2_range_read().await?;
    bench4_live_rww_fanout().await?;
    bench5_mp4_pseudo_streaming()?;
    bench6_moq_relay_fanout().await?;
    bench7_cmcd_and_rfc9218_micro();
    bench8_quiescent_l2_reconcile_and_shutdown().await?;
    println!("\nAll 8 benchmarks completed successfully.");
    Ok(())
}
