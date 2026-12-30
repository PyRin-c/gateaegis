use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use gateaegis_tls::ProtocolVersion;
use http::header::{self, HeaderName};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::Full;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};

use super::probe::Observation;
use super::{AllowanceResult, CaseResult, Finding, Issue, Side};

pub(super) const MAX_MANIFEST_BYTES: usize = 256 * 1024;
pub(super) const BACKEND: HeaderName = HeaderName::from_static("x-gateaegis-parity-backend");
pub(super) const UPSTREAM_URI: HeaderName = HeaderName::from_static("x-gateaegis-parity-uri");
const MAX_CASES: usize = 64;
const MAX_TARGET_BYTES: usize = 2048;
const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024;
const MAX_REQUEST_HEADER_BYTES: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    version: u8,
    pub(super) cases: Vec<CaseInput>,
}

impl Manifest {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, Issue> {
        let manifest: Self = serde_json::from_slice(bytes).map_err(|_| Issue::InvalidManifest)?;
        if manifest.version != 1 || !(1..=MAX_CASES).contains(&manifest.cases.len()) {
            return Err(Issue::InvalidManifest);
        }
        Ok(manifest)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CaseInput {
    method: String,
    host: String,
    path: String,
    query: Option<String>,
    authorization: Option<String>,
    body: Option<String>,
    #[serde(default)]
    headers: Vec<HeaderInput>,
    expect: Expectations,
    tls: Option<TlsInput>,
    #[serde(default)]
    allowances: Vec<Allowance>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderInput {
    name: String,
    values: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectations {
    status: u16,
    access: Access,
    upstream: Upstream,
    body: Option<String>,
    #[serde(default)]
    headers: Vec<HeaderInput>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Access {
    Unrestricted,
    AuthenticationAllowed,
    AuthenticationRequired,
    AclAllowed,
    AclDenied,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Upstream {
    None {},
    Echo { backend: String, uri: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Allowance {
    GeneratedDate,
    ServerIdentification,
}

impl Allowance {
    fn header(self) -> HeaderName {
        match self {
            Self::GeneratedDate => header::DATE,
            Self::ServerIdentification => header::SERVER,
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::GeneratedDate => "independently generated response timestamps",
            Self::ServerIdentification => "listener-specific Server identification",
        }
    }

    fn permits(self, nginx: &HeaderMap, gateaegis: &HeaderMap) -> bool {
        let name = self.header();
        match self {
            Self::GeneratedDate => [nginx, gateaegis].into_iter().all(|headers| {
                let mut values = headers.get_all(&name).iter();
                values
                    .next()
                    .and_then(|date| date.to_str().ok())
                    .is_some_and(|date| httpdate::parse_http_date(date).is_ok())
                    && values.next().is_none()
            }),
            Self::ServerIdentification => [nginx, gateaegis]
                .into_iter()
                .all(|headers| headers.get_all(&name).iter().count() <= 1),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsInput {
    server_name: String,
    version: TlsVersion,
    alpn: Alpn,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
enum TlsVersion {
    #[serde(rename = "1.3")]
    V13,
    #[serde(rename = "1.2")]
    V12,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Alpn {
    Http11,
    None,
}

pub(super) struct TlsExpectation {
    pub(super) name: ServerName<'static>,
    version: ProtocolVersion,
    alpn: Option<&'static [u8]>,
}

struct HeaderExpectation {
    name: HeaderName,
    values: Vec<HeaderValue>,
}

pub(super) struct Case {
    method: Method,
    target: Uri,
    headers: HeaderMap,
    body: Bytes,
    expect: Expectations,
    expected_headers: Vec<HeaderExpectation>,
    pub(super) tls: Option<TlsExpectation>,
    allowances: Vec<Allowance>,
}

impl CaseInput {
    pub(super) fn validate(self, https: bool, allow_tls12: bool) -> Result<Case, ()> {
        let method = self.method.parse::<Method>().map_err(|_| ())?;
        if !matches!(
            method,
            Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
                | Method::OPTIONS
        ) {
            return Err(());
        }
        let target = make_target(&self.path, self.query.as_deref())?;
        validate_host(&self.host)?;
        let mut headers = request_headers(self.headers, &self.host, self.authorization.as_deref())?;
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        let body = self.body.unwrap_or_default();
        if body.len() > MAX_REQUEST_BODY_BYTES || (method == Method::HEAD && !body.is_empty()) {
            return Err(());
        }

        self.expect.validate(self.authorization.is_some())?;
        let expected_headers = expected_headers(&self.expect.headers, &self.allowances)?;
        let tls = match (https, self.tls) {
            (true, Some(tls)) => Some(tls.validate(allow_tls12)?),
            (false, None) => None,
            _ => return Err(()),
        };
        Ok(Case {
            method,
            target,
            headers,
            body: Bytes::from(body),
            expect: self.expect,
            expected_headers,
            tls,
            allowances: self.allowances,
        })
    }
}

impl Expectations {
    fn validate(&self, has_authorization: bool) -> Result<(), ()> {
        let status = self.status;
        let consistent = match self.access {
            Access::Unrestricted => (200..=599).contains(&status),
            Access::AuthenticationAllowed => has_authorization && (200..=299).contains(&status),
            Access::AclAllowed => (200..=299).contains(&status),
            Access::AuthenticationRequired => {
                status == 401 && matches!(self.upstream, Upstream::None { .. })
            }
            Access::AclDenied => status == 403 && matches!(self.upstream, Upstream::None { .. }),
        };
        if !consistent {
            return Err(());
        }
        if let Upstream::Echo { backend, uri } = &self.upstream {
            if !(1..=64).contains(&backend.len())
                || !backend
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                || uri.len() > MAX_TARGET_BYTES
            {
                return Err(());
            }
            let (path, query) = uri
                .split_once('?')
                .map_or((uri.as_str(), None), |(path, query)| (path, Some(query)));
            make_target(path, query)?;
        }
        Ok(())
    }
}

impl TlsInput {
    fn validate(self, allow_tls12: bool) -> Result<TlsExpectation, ()> {
        if self.version == TlsVersion::V12 && !allow_tls12 {
            return Err(());
        }
        let name = ServerName::try_from(self.server_name).map_err(|_| ())?;
        if !matches!(name, ServerName::DnsName(_)) {
            return Err(());
        }
        let version = match self.version {
            TlsVersion::V12 => ProtocolVersion::TLSv1_2,
            TlsVersion::V13 => ProtocolVersion::TLSv1_3,
        };
        let alpn = match self.alpn {
            Alpn::Http11 => Some(b"http/1.1".as_slice()),
            Alpn::None => None,
        };
        Ok(TlsExpectation {
            name,
            version,
            alpn,
        })
    }
}

fn make_target(path: &str, query: Option<&str>) -> Result<Uri, ()> {
    if !path.starts_with('/') || path.starts_with("//") || path.contains('?') {
        return Err(());
    }
    let raw = query.map_or_else(|| path.to_owned(), |query| format!("{path}?{query}"));
    if raw.len() > MAX_TARGET_BYTES || !valid_target_bytes(raw.as_bytes()) {
        return Err(());
    }
    let target = raw.parse::<PathAndQuery>().map_err(|_| ())?;
    Ok(Uri::from(target))
}

fn valid_target_bytes(mut bytes: &[u8]) -> bool {
    while let Some((&next, rest)) = bytes.split_first() {
        match next {
            b'%' => {
                let [a, b, remaining @ ..] = rest else {
                    return false;
                };
                if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
                    return false;
                }
                bytes = remaining;
            }
            b'!'..=b'~' if !matches!(next, b'#' | b'\\') => bytes = rest,
            _ => return false,
        }
    }
    true
}

fn validate_host(host: &str) -> Result<(), ()> {
    if host.len() > 260 || host.contains('@') {
        return Err(());
    }
    let authority = host.parse::<Authority>().map_err(|_| ())?;
    let name = authority.host();
    if name.len() != host.len() && authority.port_u16().is_none_or(|port| port == 0) {
        return Err(());
    }
    let valid = if let Some(ip) = name.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().is_ok()
    } else {
        name.parse::<Ipv4Addr>().is_ok()
            || matches!(ServerName::try_from(name), Ok(ServerName::DnsName(_)))
    };
    if valid { Ok(()) } else { Err(()) }
}

pub(super) fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

fn checked_header(input: &HeaderInput) -> Result<HeaderExpectation, ()> {
    let name = HeaderName::from_lowercase(input.name.as_bytes()).map_err(|_| ())?;
    if input.name.len() > 64
        || input.values.len() > 16
        || hop_by_hop(&name)
        || name == BACKEND
        || name == UPSTREAM_URI
    {
        return Err(());
    }
    let values = input
        .values
        .iter()
        .map(|value| checked_value(value))
        .collect::<Result<_, _>>()?;
    Ok(HeaderExpectation { name, values })
}

fn checked_value(value: &str) -> Result<HeaderValue, ()> {
    if value.len() > 2048 || value.trim_matches([' ', '\t']) != value || !value.is_ascii() {
        return Err(());
    }
    HeaderValue::from_str(value).map_err(|_| ())
}

fn request_headers(
    inputs: Vec<HeaderInput>,
    host: &str,
    authorization: Option<&str>,
) -> Result<HeaderMap, ()> {
    if inputs.len() > 32 {
        return Err(());
    }
    let mut bytes = host.len() + 6;
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, checked_value(host)?);
    if let Some(authorization) = authorization {
        if authorization.is_empty() {
            return Err(());
        }
        let mut value = checked_value(authorization)?;
        value.set_sensitive(true);
        bytes += authorization.len() + 15;
        headers.insert(header::AUTHORIZATION, value);
    }
    for input in inputs {
        let HeaderExpectation { name, values } = checked_header(&input)?;
        if headers.contains_key(&name)
            || matches!(
                name,
                header::AUTHORIZATION | header::CONTENT_LENGTH | header::EXPECT
            )
            || values.is_empty()
        {
            return Err(());
        }
        for value in values {
            bytes += name.as_str().len() + value.len() + 4;
            headers.append(name.clone(), value);
        }
    }
    if bytes > MAX_REQUEST_HEADER_BYTES || headers.len() > 60 {
        return Err(());
    }
    Ok(headers)
}

fn expected_headers(
    inputs: &[HeaderInput],
    allowances: &[Allowance],
) -> Result<Vec<HeaderExpectation>, ()> {
    if inputs.len() > 32
        || allowances.len() > 2
        || allowances
            .iter()
            .enumerate()
            .any(|(i, allowance)| allowances[..i].contains(allowance))
    {
        return Err(());
    }
    let mut expected: Vec<HeaderExpectation> = Vec::new();
    for input in inputs {
        let header = checked_header(input)?;
        if expected.iter().any(|existing| existing.name == header.name)
            || allowances
                .iter()
                .any(|allowance| allowance.header() == header.name)
        {
            return Err(());
        }
        expected.push(header);
    }
    Ok(expected)
}

impl Case {
    pub(super) fn request(&self) -> Request<Full<Bytes>> {
        let mut request = Request::new(Full::new(self.body.clone()));
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.target.clone();
        *request.headers_mut() = self.headers.clone();
        request
    }

    pub(super) fn evaluate(
        &self,
        case_index: usize,
        nginx: Result<Observation, Issue>,
        gateaegis: Result<Observation, Issue>,
    ) -> CaseResult {
        let mut result = CaseResult {
            case_index,
            findings: Vec::new(),
            allowances: self
                .allowances
                .iter()
                .map(|allowance| AllowanceResult {
                    reason: *allowance,
                    applied: false,
                })
                .collect(),
        };
        for (side, observed) in [(Side::Nginx, &nginx), (Side::Gateaegis, &gateaegis)] {
            match observed {
                Ok(observed) => self.check_observation(observed, side, &mut result),
                Err(code) => result.record(side, *code),
            }
        }
        if let (Ok(nginx), Ok(gateaegis)) = (nginx, gateaegis) {
            compare_responses(&self.method, &nginx, &gateaegis, &mut result);
        }
        result
    }

    fn check_observation(&self, observed: &Observation, side: Side, result: &mut CaseResult) {
        if observed.status.as_u16() != self.expect.status {
            result.record(side, Issue::Status);
        }
        if self.expect.access == Access::AuthenticationRequired
            && !observed
                .headers
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .any(|value| !value.is_empty())
        {
            result.record(side, Issue::AuthenticationChallenge);
        }
        if self
            .expect
            .body
            .as_ref()
            .is_some_and(|expected| expected.as_bytes() != observed.body.as_ref())
        {
            result.record(side, Issue::Body);
        }
        for (index, expected) in self.expected_headers.iter().enumerate() {
            if !observed
                .headers
                .get_all(&expected.name)
                .iter()
                .eq(&expected.values)
            {
                result.findings.push(Finding {
                    side,
                    code: Issue::ExpectedHeader,
                    expectation_index: Some(index + 1),
                });
            }
        }
        self.check_upstream(&observed.headers, side, result);
        match (&self.tls, &observed.tls) {
            (Some(expected), Some(actual)) => {
                if expected.version != actual.version {
                    result.record(side, Issue::TlsVersion);
                }
                if expected.alpn != actual.alpn {
                    result.record(side, Issue::TlsAlpn);
                }
            }
            (None, None) => (),
            _ => result.record(side, Issue::TlsParametersMissing),
        }
    }

    fn check_upstream(&self, headers: &HeaderMap, side: Side, result: &mut CaseResult) {
        let backend = headers.get_all(BACKEND);
        let uri = headers.get_all(UPSTREAM_URI);
        match &self.expect.upstream {
            Upstream::None {} if backend.iter().next().is_some() || uri.iter().next().is_some() => {
                result.record(side, Issue::UnexpectedUpstreamEvidence);
            }
            Upstream::Echo {
                backend: expected_backend,
                uri: expected_uri,
            } => {
                if backend.iter().next().is_none() || uri.iter().next().is_none() {
                    result.record(side, Issue::UpstreamEvidenceMissing);
                } else {
                    if !backend
                        .iter()
                        .map(HeaderValue::as_bytes)
                        .eq([expected_backend.as_bytes()])
                    {
                        result.record(side, Issue::UpstreamBackend);
                    }
                    if !uri
                        .iter()
                        .map(HeaderValue::as_bytes)
                        .eq([expected_uri.as_bytes()])
                    {
                        result.record(side, Issue::UpstreamUri);
                    }
                }
            }
            Upstream::None {} => (),
        }
    }
}

fn compare_responses(
    method: &Method,
    nginx: &Observation,
    gateaegis: &Observation,
    result: &mut CaseResult,
) {
    if nginx.status != gateaegis.status {
        result.record(Side::Comparison, Issue::Status);
    }
    if nginx.body != gateaegis.body {
        result.record(Side::Comparison, Issue::Body);
    }
    // Both observations are complete. For body-bearing responses the byte comparison replaces
    // framing length comparison. HEAD and 304 can carry representation length metadata.
    let length_is_framing = method != Method::HEAD
        && [nginx.status, gateaegis.status]
            .into_iter()
            .all(|status| !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED));
    compare_headers(
        &nginx.headers,
        &gateaegis.headers,
        length_is_framing,
        result,
    );
    if let (Some(nginx), Some(gateaegis)) = (&nginx.tls, &gateaegis.tls) {
        if nginx.cipher != gateaegis.cipher {
            result.record(Side::Comparison, Issue::TlsCipher);
        }
        if nginx.key_exchange != gateaegis.key_exchange {
            result.record(Side::Comparison, Issue::TlsKeyExchange);
        }
    }
}

fn compare_headers(
    nginx: &HeaderMap,
    gateaegis: &HeaderMap,
    length_is_framing: bool,
    result: &mut CaseResult,
) {
    let names = nginx
        .keys()
        .chain(gateaegis.keys().filter(|name| !nginx.contains_key(*name)));
    let mut other_differences = false;
    for name in names {
        if hop_by_hop(name)
            || (length_is_framing && name == header::CONTENT_LENGTH)
            || name == BACKEND
            || name == UPSTREAM_URI
            || nginx
                .get_all(name)
                .iter()
                .eq(gateaegis.get_all(name).iter())
        {
            continue;
        }
        if let Some(allowance) = result.allowances.iter_mut().find(|allowance| {
            allowance.reason.header() == *name && allowance.reason.permits(nginx, gateaegis)
        }) {
            allowance.applied = true;
            continue;
        }
        match *name {
            header::LOCATION => result.record(Side::Comparison, Issue::Location),
            header::CONTENT_TYPE => result.record(Side::Comparison, Issue::ContentType),
            header::CACHE_CONTROL => result.record(Side::Comparison, Issue::CacheControl),
            _ => other_differences = true,
        }
    }
    if other_differences {
        result.record(Side::Comparison, Issue::Headers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration_parity::probe::TlsObservation;
    use serde_json::json;
    use tokio_rustls::rustls::{CipherSuite, NamedGroup};

    #[test]
    #[allow(clippy::unwrap_used)]
    fn nginx_parity_compares_cipher_suite_and_key_exchange_independently() {
        let case: CaseInput = serde_json::from_value(json!({
            "method": "GET", "host": "fixture.test", "path": "/",
            "expect": {"status": 200, "access": "unrestricted", "upstream": {"mode": "none"}},
            "tls": {"server_name": "fixture.test", "version": "1.3", "alpn": "http11"}
        }))
        .unwrap();
        let case = case.validate(true, false).unwrap();
        let observation = |cipher, key_exchange| {
            Ok(Observation {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::new(),
                tls: Some(TlsObservation {
                    version: ProtocolVersion::TLSv1_3,
                    alpn: Some(b"http/1.1"),
                    cipher,
                    key_exchange,
                }),
            })
        };
        let cipher = CipherSuite::TLS13_AES_128_GCM_SHA256;
        let group = NamedGroup::X25519;
        for (other_cipher, other_group, expected) in [
            (cipher, group, None),
            (
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                group,
                Some("tls_cipher"),
            ),
            (cipher, NamedGroup::secp256r1, Some("tls_key_exchange")),
        ] {
            let result = case.evaluate(
                1,
                observation(cipher, group),
                observation(other_cipher, other_group),
            );
            let findings = result
                .findings
                .iter()
                .map(|finding| (finding.side.label(), finding.code.label()));
            assert!(findings.eq(expected.map(|code| ("comparison", code))));
        }
    }
}
