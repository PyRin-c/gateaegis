use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use gateaegis_tls::{MinTlsVersion, ProtocolVersion, TlsPolicySpec, build_tcp_client_config};
use http::{HeaderMap, StatusCode, Version, header};
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{CipherSuite, NamedGroup, client::Resumption};

use super::cases::Case;
use super::{Issue, Options, read_file};

const MAX_CA_BYTES: usize = 128 * 1024;
const MAX_CA_CERTS: usize = 16;
const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 256 * 1024;

pub(super) struct Observation {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body: Bytes,
    pub(super) tls: Option<TlsObservation>,
}

pub(super) struct TlsObservation {
    pub(super) version: ProtocolVersion,
    pub(super) alpn: Option<&'static [u8]>,
    pub(super) cipher: CipherSuite,
    pub(super) key_exchange: NamedGroup,
}

pub(super) enum Transport {
    Http,
    Https(TlsConnector),
}

impl Transport {
    pub(super) fn new(options: &Options) -> Result<Self, Issue> {
        let Some(path) = &options.ca_bundle else {
            return Ok(Self::Http);
        };
        let pem = read_file(path, MAX_CA_BYTES).map_err(|_| Issue::InvalidTrustBundle)?;
        let roots = CertificateDer::pem_slice_iter(&pem)
            .take(MAX_CA_CERTS + 1)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Issue::InvalidTrustBundle)?;
        if !(1..=MAX_CA_CERTS).contains(&roots.len()) {
            return Err(Issue::InvalidTrustBundle);
        }
        let policy = TlsPolicySpec {
            min_version: if options.allow_tls12 {
                MinTlsVersion::Tls12
            } else {
                MinTlsVersion::Tls13
            },
            allow_rsa_signing: options.allow_rsa_signing,
            ..TlsPolicySpec::default()
        };
        let (mut config, _) =
            build_tcp_client_config(&policy, &roots, None, vec![b"http/1.1".to_vec()])
                .map_err(|_| Issue::InvalidTrustBundle)?;
        // Every probe must authenticate its own connection, even when reusing a client config.
        config.resumption = Resumption::disabled();
        Ok(Self::Https(TlsConnector::from(Arc::new(config))))
    }

    pub(super) async fn observe(
        &self,
        socket: SocketAddr,
        case: &Case,
    ) -> Result<Observation, Issue> {
        let tcp = TcpStream::connect(socket)
            .await
            .map_err(|_| Issue::ConnectFailed)?;
        match (self, &case.tls) {
            (Self::Http, None) => exchange(tcp, case, None).await,
            (Self::Https(connector), Some(expected)) => {
                let stream = connector
                    .connect(expected.name.clone(), tcp)
                    .await
                    .map_err(|_| Issue::TlsHandshakeFailed)?;
                let (_, connection) = stream.get_ref();
                let version = connection
                    .protocol_version()
                    .ok_or(Issue::TlsParametersMissing)?;
                let alpn = match connection.alpn_protocol() {
                    Some(b"http/1.1") => Some(b"http/1.1".as_slice()),
                    None => None,
                    Some(_) => return Err(Issue::TlsParametersMissing),
                };
                let cipher = connection
                    .negotiated_cipher_suite()
                    .ok_or(Issue::TlsParametersMissing)?
                    .suite();
                let key_exchange = connection
                    .negotiated_key_exchange_group()
                    .ok_or(Issue::TlsParametersMissing)?
                    .name();
                let tls = TlsObservation {
                    version,
                    alpn,
                    cipher,
                    key_exchange,
                };
                exchange(stream, case, Some(tls)).await
            }
            _ => Err(Issue::TlsParametersMissing),
        }
    }
}

async fn exchange<I>(io: I, case: &Case, tls: Option<TlsObservation>) -> Result<Observation, Issue>
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut client, connection) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(MAX_RESPONSE_HEADER_BYTES)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|_| Issue::HttpFailed)?;
    // Dropping the scope on a timeout also aborts the associated connection driver.
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let response = client
        .send_request(case.request())
        .await
        .map_err(|_| Issue::HttpFailed)?;
    let (parts, mut incoming) = response.into_parts();
    if parts.status.is_informational() || parts.version != Version::HTTP_11 {
        return Err(Issue::HttpFailed);
    }
    if parts.headers.contains_key(header::TRAILER) {
        return Err(Issue::TrailersUnsupported);
    }
    let mut body = BytesMut::new();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.map_err(|_| Issue::BodyReadFailed)?;
        let data = frame.into_data().map_err(|_| Issue::TrailersUnsupported)?;
        if data.len() > MAX_RESPONSE_BODY_BYTES - body.len() {
            return Err(Issue::BodyLimit);
        }
        body.extend_from_slice(&data);
    }
    Ok(Observation {
        status: parts.status,
        headers: parts.headers,
        body: body.freeze(),
        tls,
    })
}
