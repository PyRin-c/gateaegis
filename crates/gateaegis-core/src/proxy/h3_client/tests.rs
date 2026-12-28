#![allow(clippy::unwrap_used)]

use super::*;
use crate::acme::local::{Authority, Purpose};
use crate::{Config, ServerBuilder, ServerHandle};
use gateaegis_tls::{
    GateAegisCertResolver, LoadedCertificate, SniCertTable, TlsPolicySpec,
    build_quic_client_config, build_quic_endpoint_config, build_quic_server_config,
    load_certificate_from_der,
};
use http::HeaderMap;
use http_body::Body;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::collections::VecDeque;
use std::pin::Pin;

const WAIT: Duration = Duration::from_secs(4);

fn test_identity() -> (CertificateDer<'static>, LoadedCertificate) {
    let root = Authority::create(Purpose::Server).unwrap();
    let issuer = Authority::open(Purpose::Server, &root.certificate, root.key).unwrap();
    let identity = issuer.server(&["origin.test".into()]).unwrap();
    let profile = TlsPolicySpec::default();
    let cert = load_certificate_from_der(
        "origin",
        vec![CertificateDer::from(identity.certificate)],
        PrivatePkcs8KeyDer::from(identity.key.to_vec()).into(),
        &profile,
    )
    .unwrap();
    (CertificateDer::from(root.certificate), cert)
}

fn bind_origin(cert: &LoadedCertificate, streams: u32) -> quinn::Endpoint {
    let mut table = SniCertTable::new(true);
    table.insert(&["origin.test".into()], cert).unwrap();
    let (server_config, _) = build_quic_server_config(
        &TlsPolicySpec::default(),
        Arc::new(GateAegisCertResolver::new(table)),
        None,
        vec![b"h3".to_vec()],
        streams,
        WAIT,
        None,
    )
    .unwrap();
    quinn::Endpoint::new(
        build_quic_endpoint_config().unwrap(),
        Some(server_config),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

async fn connect_client(addr: SocketAddr, root: CertificateDer<'static>) -> Arc<Session> {
    let pool = Pool::default();
    let endpoint = pool.endpoint(addr).unwrap();
    assert_eq!(
        endpoint.local_addr().unwrap(),
        pool.endpoint(addr).unwrap().local_addr().unwrap()
    );
    let (client_config, _) = build_quic_client_config(
        &TlsPolicySpec::default(),
        &[root],
        None,
        vec![b"h3".to_vec()],
    )
    .unwrap();
    let connection = endpoint
        .connect_with(client_config, addr, "origin.test")
        .unwrap()
        .await
        .unwrap();
    let permit = Arc::clone(&pool.connections).try_acquire_owned().unwrap();
    Session::start(endpoint, connection, permit, TokioInstant::now() + WAIT)
        .await
        .unwrap()
}

async fn accept_origin(
    origin: &quinn::Endpoint,
) -> h3::server::Connection<h3_quinn::Connection, Bytes> {
    let accepted = origin.accept().await.unwrap().await.unwrap();
    h3::server::builder()
        .build(h3_quinn::Connection::new(accepted))
        .await
        .unwrap()
}

async fn pair(
    streams: u32,
) -> (
    quinn::Endpoint,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
    Arc<Session>,
) {
    let (root, cert) = test_identity();
    let origin = bind_origin(&cert, streams);
    tokio::time::timeout(WAIT, async {
        let (server, session) = tokio::join!(
            accept_origin(&origin),
            connect_client(origin.local_addr().unwrap(), root)
        );
        (origin, server, session)
    })
    .await
    .unwrap()
}

fn gateway_config(origin: SocketAddr) -> Config {
    toml::from_str(&format!(
        r#"
[server]
graceful_shutdown_timeout_ms = 100
[tls_profiles.local]
policy = "compatible"
[[listeners]]
id = "front"
bind = "127.0.0.1:0"
protocol = "https"
tls_profile = "local"
enable_http3 = true
[[routes]]
listener = "front"
host = "origin.test"
path_prefix = "/"
[routes.action]
type = "proxy"
upstream = "origin"
[[upstreams]]
id = "origin"
scheme = "https"
http_version = "h3"
tls_profile = "local"
sni_server_name = "origin.test"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{origin}" }}]
max_connections_per_endpoint = 1
"#
    ))
    .unwrap()
}

async fn start_gateway(
    config: Config,
    root: CertificateDer<'static>,
    cert: LoadedCertificate,
) -> ServerHandle {
    ServerBuilder::new(config)
        .with_in_memory_certificate("front", vec!["origin.test".into()], cert)
        .with_in_memory_upstream_roots("origin", vec![root])
        .build()
        .unwrap()
        .start()
        .await
        .unwrap()
}

#[tokio::test]
async fn configured_idle_timeout_reaches_the_upstream_quic_transport() {
    let (root, cert) = test_identity();
    let origin = bind_origin(&cert, 4);
    let mut config = gateway_config(origin.local_addr().unwrap());
    let upstream = &mut config.upstreams[0];
    upstream.connect_timeout_ms = 400;
    upstream.response_header_timeout_ms = 500;
    upstream.stream_idle_timeout_ms = 550;
    upstream.retry.total_timeout_ms = 600;
    let proxy = start_gateway(config, root.clone(), cert).await;
    let peer = tokio::spawn(async move {
        let connection = origin.accept().await.unwrap().await.unwrap();
        let mut server = h3::server::builder()
            .build::<_, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .unwrap();
        let (_, mut stream) = server
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        stream.send_response(Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
        // The server advertises four seconds. A dormant proxy connection must
        // expire using its shorter, configured application window (600 ms).
        let closed = tokio::time::timeout(Duration::from_secs(2), connection.closed())
            .await
            .unwrap();
        assert_eq!(closed, quinn::ConnectionError::TimedOut);
    });
    tokio::time::timeout(WAIT, async {
        let front = connect_client(proxy.bound_listeners()[0].quic_local_addr.unwrap(), root).await;
        let mut stream = submit(
            Arc::clone(&front)
                .reserve(Instant::now() + WAIT)
                .await
                .unwrap(),
        )
        .await;
        stream.finish().await.unwrap();
        assert_eq!(
            stream.recv_response().await.unwrap().status(),
            StatusCode::OK
        );
        assert!(stream.recv_data().await.unwrap().is_none());
        peer.await.unwrap();
        proxy.shutdown_gracefully().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn downstream_h3_disconnect_and_forced_shutdown_release_the_upstream_stream() {
    let (root, cert) = test_identity();
    let origin = bind_origin(&cert, 4);
    let config = gateway_config(origin.local_addr().unwrap());
    let proxy = start_gateway(config, root.clone(), cert).await;
    let (dropped, mut done) = tokio::sync::mpsc::channel(2);
    let origin = tokio::spawn(async move {
        let mut server = accept_origin(&origin).await;
        for _ in 0..2 {
            let (_, mut peer) = server
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            peer.send_response(Response::new(())).await.unwrap();
            while peer.send_data(Bytes::from_static(b"chunk")).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            dropped.send(()).await.unwrap();
        }
    });
    tokio::time::timeout(WAIT, async {
        let front = connect_client(proxy.bound_listeners()[0].quic_local_addr.unwrap(), root).await;
        let begin = async || {
            let mut stream = submit(
                Arc::clone(&front)
                    .reserve(Instant::now() + WAIT)
                    .await
                    .unwrap(),
            )
            .await;
            stream.finish().await.unwrap();
            assert_eq!(
                stream.recv_response().await.unwrap().status(),
                StatusCode::OK
            );
            assert!(stream.recv_data().await.unwrap().is_some());
            stream
        };
        drop(begin().await);
        assert_eq!(done.recv().await, Some(()));
        assert_eq!(proxy.list_upstreams()[0].endpoints[0].in_flight, 0);
        let _active = begin().await;
        assert_eq!(proxy.list_upstreams()[0].endpoints[0].in_flight, 1);
        proxy.shutdown_gracefully().await.unwrap();
        assert_eq!(done.recv().await, Some(()));
        origin.await.unwrap();
    })
    .await
    .unwrap();
}

async fn submit(slot: RequestSlot) -> RequestStreamPair {
    let request = Request::post("https://origin.test/").body(()).unwrap();
    slot.send(request, TokioInstant::now() + WAIT)
        .await
        .unwrap()
        .1
}

#[tokio::test]
async fn reservation_waits_for_stream_credit_before_request_submission() {
    let (_endpoint, mut server, session) = pair(1).await;
    let first = Arc::clone(&session)
        .reserve(Instant::now() + WAIT)
        .await
        .unwrap();
    let blocked = Arc::clone(&session)
        .reserve(Instant::now() + Duration::from_millis(60))
        .await;
    assert!(matches!(blocked, Err(err) if err.status == StatusCode::GATEWAY_TIMEOUT));
    assert!(
        tokio::time::timeout(Duration::from_millis(25), server.accept())
            .await
            .is_err()
    );
    // The waiting reservation did not consume or transmit the first request.
    let (outgoing, incoming) =
        tokio::time::timeout(WAIT, async { tokio::join!(submit(first), server.accept()) })
            .await
            .unwrap();
    let resolver = incoming.unwrap().unwrap();
    let (head, _) = resolver.resolve_request().await.unwrap();
    assert_eq!(head.method(), Method::POST);
    drop(outgoing);
}

#[tokio::test]
async fn cancelled_dial_wakes_waiters_without_fabricating_a_timeout() {
    let slot = Slot::default();
    let Checkout::Dial(leader) = slot.checkout() else {
        unreachable!()
    };
    let Checkout::Wait(mut follower) = slot.checkout() else {
        unreachable!()
    };
    drop(leader);
    assert!(follower.wait_for(Option::is_some).await.is_err());
    let Checkout::Dial(next) = slot.checkout() else {
        unreachable!()
    };
    let Checkout::Wait(mut follower) = slot.checkout() else {
        unreachable!()
    };
    next.finish(Err(unavailable("certificate mismatch")))
        .err()
        .unwrap();
    let outcome = follower.wait_for(Option::is_some).await.unwrap();
    assert!(matches!(outcome.as_ref(), Some(Err(err)) if err.status == StatusCode::BAD_GATEWAY));
}

struct Frames(VecDeque<Frame<Bytes>>);

impl Body for Frames {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

#[tokio::test]
async fn empty_data_and_sanitized_empty_trailers_are_not_forwarded() {
    let (_endpoint, mut server, session) = pair(1).await;
    let outgoing = async {
        let slot = Arc::clone(&session)
            .reserve(Instant::now() + WAIT)
            .await
            .unwrap();
        let (send, recv) = submit(slot).await.split();
        let mut empty_trailer = HeaderMap::new();
        empty_trailer.insert("connection", "keep-alive".parse().unwrap());
        let body = RequestBody::from_body(
            Frames(VecDeque::from([
                Frame::data(Bytes::new()),
                Frame::data(Bytes::from_static(b"request")),
                Frame::trailers(empty_trailer),
            ])),
            128,
        );
        assert!(
            send_body(
                SendStream {
                    inner: send,
                    finished: false
                },
                body,
                WAIT
            )
            .await
            .is_ok()
        );
        let mut stream = ReceiveStream {
            inner: recv,
            finished: false,
        };
        assert_eq!(
            receive_headers(&mut stream, false).await.unwrap().status(),
            StatusCode::OK
        );
        let (pipe, mut body) = ResponsePipe::with_read_ahead(1);
        let (_shutdown, mut receiver) = watch::channel(false);
        let mut known_length = None;
        {
            let transfer = pipe.forward(
                &mut receiver,
                receive_body(&mut stream, &pipe, WAIT, &mut known_length),
            );
            tokio::pin!(transfer);
            assert!(
                tokio::time::timeout(Duration::from_millis(40), &mut transfer)
                    .await
                    .is_err()
            );
            let first = body.frame().await.unwrap().unwrap();
            assert_eq!(first.into_data().unwrap(), "a");
            let (clean, second) = tokio::join!(&mut transfer, body.frame());
            assert!(clean);
            assert_eq!(second.unwrap().unwrap().into_data().unwrap(), "b");
        }
        drop(pipe);
        assert!(body.frame().await.is_none());
    };
    let incoming = async {
        let (_, mut peer) = server
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(peer.recv_data().await.unwrap().unwrap().chunk(), b"request");
        assert!(peer.recv_data().await.unwrap().is_none());
        assert!(peer.recv_trailers().await.unwrap().is_none());
        peer.send_response(Response::new(())).await.unwrap();
        peer.send_data(Bytes::new()).await.unwrap();
        peer.send_data(Bytes::from_static(b"a")).await.unwrap();
        peer.send_data(Bytes::new()).await.unwrap();
        peer.send_data(Bytes::new()).await.unwrap();
        peer.send_data(Bytes::from_static(b"b")).await.unwrap();
        peer.send_data(Bytes::new()).await.unwrap();
        let mut trailers = HeaderMap::new();
        trailers.insert("connection", "keep-alive".parse().unwrap());
        peer.send_trailers(trailers).await.unwrap();
        peer.finish().await.unwrap();
    };
    tokio::time::timeout(WAIT, async {
        tokio::join!(outgoing, incoming);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn upstream_empty_data_preserves_body_and_trailers_with_or_without_content_length() {
    let (root, cert) = test_identity();
    let origin = bind_origin(&cert, 4);
    let proxy = start_gateway(
        gateway_config(origin.local_addr().unwrap()),
        root.clone(),
        cert,
    )
    .await;
    let (finished, hold) = tokio::sync::oneshot::channel();
    let upstream = tokio::spawn(async move {
        let mut server = accept_origin(&origin).await;
        for known_length in [false, true] {
            let (_, mut peer) = server
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let mut response = Response::new(());
            if known_length {
                response
                    .headers_mut()
                    .insert(CONTENT_LENGTH, "2".parse().unwrap());
            }
            peer.send_response(response).await.unwrap();
            for data in [b"".as_slice(), b"a", b"", b"", b"b", b""] {
                peer.send_data(Bytes::from_static(data)).await.unwrap();
            }
            let mut trailers = HeaderMap::new();
            trailers.insert("x-result", "complete".parse().unwrap());
            peer.send_trailers(trailers).await.unwrap();
            peer.finish().await.unwrap();
        }
        // Keep the connection alive until the downstream finishes reading it.
        hold.await.unwrap();
    });
    tokio::time::timeout(WAIT, async {
        let front = connect_client(proxy.bound_listeners()[0].quic_local_addr.unwrap(), root).await;
        for known_length in [false, true] {
            let mut stream = submit(
                Arc::clone(&front)
                    .reserve(Instant::now() + WAIT)
                    .await
                    .unwrap(),
            )
            .await;
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.headers().contains_key(CONTENT_LENGTH),
                known_length
            );
            let mut bytes = Vec::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                assert!(data.has_remaining());
                let size = data.remaining();
                bytes.extend_from_slice(&data.copy_to_bytes(size));
            }
            assert_eq!(bytes, b"ab");
            let trailers = stream.recv_trailers().await.unwrap().unwrap();
            assert_eq!(trailers["x-result"], "complete");
        }
        finished.send(()).unwrap();
        drop(front);
        proxy.shutdown_gracefully().await.unwrap();
        upstream.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn empty_data_before_final_headers_remains_a_protocol_error() {
    let (_endpoint, mut server, session) = pair(1).await;
    tokio::time::timeout(WAIT, async {
        let reserved = Arc::clone(&session)
            .reserve(Instant::now() + WAIT)
            .await
            .unwrap();
        let (_, recv) = submit(reserved).await.split();
        let (_, mut peer) = server
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        peer.send_response(
            Response::builder()
                .status(StatusCode::EARLY_HINTS)
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        peer.send_data(Bytes::new()).await.unwrap();
        peer.send_response(Response::new(())).await.unwrap();
        peer.finish().await.unwrap();
        let mut stream = ReceiveStream {
            inner: recv,
            finished: false,
        };
        assert_eq!(
            receive_headers(&mut stream, false)
                .await
                .unwrap_err()
                .status,
            StatusCode::BAD_GATEWAY
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn data_after_trailers_remains_a_protocol_error_even_when_empty() {
    for data in [Bytes::new(), Bytes::from_static(b"invalid")] {
        let (_endpoint, mut server, session) = pair(1).await;
        tokio::time::timeout(WAIT, async {
            let reserved = Arc::clone(&session)
                .reserve(Instant::now() + WAIT)
                .await
                .unwrap();
            let (_, recv) = submit(reserved).await.split();
            let (_, mut peer) = server
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            peer.send_response(Response::new(())).await.unwrap();
            peer.send_data(Bytes::from_static(b"a")).await.unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("x-result", "complete".parse().unwrap());
            peer.send_trailers(trailers).await.unwrap();
            peer.send_data(data).await.unwrap();
            peer.finish().await.unwrap();
            let mut stream = ReceiveStream {
                inner: recv,
                finished: false,
            };
            receive_headers(&mut stream, false).await.unwrap();
            let (pipe, mut body) = ResponsePipe::with_read_ahead(1);
            let error = receive_body(&mut stream, &pipe, WAIT, &mut None)
                .await
                .unwrap_err();
            assert!(matches!(error, BodyError::Transport(_)));
            drop(pipe);
            assert_eq!(
                body.frame().await.unwrap().unwrap().into_data().unwrap(),
                "a"
            );
            assert!(body.frame().await.is_none());
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn empty_data_does_not_extend_the_response_body_idle_deadline() {
    let (_endpoint, mut server, session) = pair(1).await;
    tokio::time::timeout(WAIT, async {
        let reserved = Arc::clone(&session)
            .reserve(Instant::now() + WAIT)
            .await
            .unwrap();
        let (_, recv) = submit(reserved).await.split();
        let (_, mut peer) = server
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        peer.send_response(Response::new(())).await.unwrap();
        let feed = async {
            while peer.send_data(Bytes::new()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let read = async {
            let mut stream = ReceiveStream {
                inner: recv,
                finished: false,
            };
            receive_headers(&mut stream, false).await.unwrap();
            let (pipe, mut body) = ResponsePipe::with_read_ahead(1);
            let idle = Duration::from_millis(60);
            let result = receive_body(&mut stream, &pipe, idle, &mut None).await;
            assert!(matches!(result, Err(BodyError::Timeout)));
            drop(pipe);
            assert!(body.frame().await.is_none());
        };
        tokio::join!(feed, read);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn normal_upload_stop_preserves_the_early_response() {
    let (_endpoint, mut server, session) = pair(1).await;
    let (send, recv) = submit(
        Arc::clone(&session)
            .reserve(Instant::now() + WAIT)
            .await
            .unwrap(),
    )
    .await
    .split();
    let (_, mut peer) = server
        .accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap();
    peer.stop_sending(Code::H3_NO_ERROR);
    let status = StatusCode::PAYLOAD_TOO_LARGE;
    peer.send_response(Response::builder().status(status).body(()).unwrap())
        .await
        .unwrap();
    peer.send_data(Bytes::from_static(b"upload skipped"))
        .await
        .unwrap();
    peer.finish().await.unwrap();
    let mut stream = ReceiveStream {
        inner: recv,
        finished: false,
    };
    let response = receive_headers(&mut stream, false).await.unwrap();
    assert_eq!(response.status(), status);
    let upload = RequestBody::from_body(
        Frames(VecDeque::from([Frame::data(Bytes::from_static(b"unread"))])),
        128,
    );
    assert!(
        send_body(
            SendStream {
                inner: send,
                finished: false
            },
            upload,
            WAIT
        )
        .await
        .is_ok()
    );
    assert_eq!(
        stream.inner.recv_data().await.unwrap().unwrap().chunk(),
        b"upload skipped"
    );
}
