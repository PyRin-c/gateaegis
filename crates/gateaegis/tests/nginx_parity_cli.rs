//! Live loopback migration comparison at the built CLI entry point.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};

use bytes::Bytes;
use gateaegis_core::acme::local::{Authority, Purpose};
use gateaegis_core::config::Config;
use gateaegis_core::server::{ServerBuilder, ServerHandle};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};

const EXAMPLE: &str = include_str!("../../../examples/nginx-parity/cases.json");
const GATE: &str = include_str!("../../../examples/nginx-parity/gateaegis.toml");
const CASES: &str = "private-fixture-path.json";

fn compare(dir: &Path, nginx: impl ToString + Copy, gate: SocketAddr, extra: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
    command
        .current_dir(dir)
        .args(["migrate", "compare-nginx", "--cases", CASES, "--nginx"])
        .arg(nginx.to_string())
        .arg("--gateaegis")
        .arg(gate.to_string())
        .args(extra);
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env(key, "http://127.0.0.1:0");
    }
    command.env_remove("NO_PROXY").env_remove("no_proxy");
    command.output().unwrap()
}

fn checked_report(output: &Output, exit: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "unexpected exit from comparison CLI"
    );
    assert_eq!(
        output.stderr.len(),
        0,
        "comparison wrote an unexpected diagnostic"
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["version"], 1);
    assert_eq!(report["cutover_ready"], exit == 0);
    report
}

fn write_manifest(dir: &Path, manifest: &Value) {
    fs::write(dir.join(CASES), manifest.to_string()).unwrap();
}

fn base_case() -> Value {
    json!({"method": "GET", "host": "private-name.test", "path": "/private-path",
        "expect": {"status": 200, "access": "unrestricted", "upstream": {"mode": "none"}}})
}

fn has_finding(report: &Value, index: usize, side: &str, code: &str) -> bool {
    report["cases"][index]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["side"] == side && finding["code"] == code)
}

struct Fixture {
    address: SocketAddr,
    listener: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

async fn echo(backend: &'static str) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                Ok((socket, _)) = listener.accept() => {
                    connections.spawn(async move {
                        let service = service_fn(move |request: http::Request<hyper::body::Incoming>| async move {
                            let (parts, body) = request.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            let mut reply = Response::new(Full::new(Bytes::from_static(b"synthetic response")));
                            if parts.method == Method::POST && (parts.headers["x-parity-input"] != "blue" || body != "synthetic request") {
                                *reply.status_mut() = StatusCode::BAD_REQUEST;
                            }
                            let headers = reply.headers_mut();
                            headers.insert("x-gateaegis-parity-backend", backend.parse().unwrap());
                            headers.insert("x-gateaegis-parity-uri", parts.uri.to_string().parse().unwrap());
                            headers.insert("content-type", "text/plain".parse().unwrap());
                            headers.insert("cache-control", "no-store".parse().unwrap());
                            headers.append("x-parity-output", "first".parse().unwrap());
                            headers.append("x-parity-output", "second".parse().unwrap());
                            Ok::<_, std::convert::Infallible>(reply)
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(socket), service).await;
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => (),
            }
        }
    });
    Fixture {
        address,
        listener: worker,
    }
}

async fn gate(source: &str) -> ServerHandle {
    ServerBuilder::new(Config::from_toml_str(source).unwrap())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap()
}

fn address(gate: &ServerHandle) -> SocketAddr {
    gate.bound_listeners()[0].local_addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_live_proxy_acl_auth_and_candidate_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let blue = echo("blue").await;
    let green = echo("green").await;
    let config = GATE
        .replace("@GATEAEGIS_PORT@", "0")
        .replace("@BLUE_PORT@", &blue.address.port().to_string())
        .replace("@GREEN_PORT@", &green.address.port().to_string());
    let reference = gate(&config).await;
    let candidate = gate(&config).await;
    let mut manifest: Value = serde_json::from_str(EXAMPLE).unwrap();
    write_manifest(dir.path(), &manifest);
    let outcome = compare(
        dir.path(),
        address(&reference),
        address(&candidate),
        &["--json"],
    );
    assert_eq!(checked_report(&outcome, 0)["planned_cases"], 4);

    let changed = config
        .replace("strip_prefix = \"/blue\"", "strip_prefix = \"/\"")
        .replace(
            "action = { type = \"proxy\", upstream = \"green\" }",
            "action = { type = \"proxy\", upstream = \"blue\" }",
        );
    candidate
        .reload_config(Config::from_toml_str(&changed).unwrap(), false)
        .await
        .unwrap();
    let outcome = compare(
        dir.path(),
        address(&reference),
        address(&candidate),
        &["--json"],
    );
    let report = checked_report(&outcome, 2);
    assert!(has_finding(&report, 0, "gateaegis", "upstream_uri"));
    assert!(has_finding(&report, 1, "gateaegis", "upstream_backend"));
    candidate
        .reload_config(Config::from_toml_str(&config).unwrap(), false)
        .await
        .unwrap();

    // Two correct denials still block cutover when the suite was meant to prove access.
    manifest["cases"][3]["expect"]["status"] = json!(200);
    manifest["cases"][3]["expect"]["access"] = json!("acl_allowed");
    write_manifest(dir.path(), &manifest);
    let outcome = compare(
        dir.path(),
        address(&reference),
        address(&candidate),
        &["--json"],
    );
    let report = checked_report(&outcome, 2);
    for side in ["nginx", "gateaegis"] {
        assert!(has_finding(&report, 3, side, "status"));
    }
    assert!(!has_finding(&report, 3, "comparison", "status"));

    // A fresh CLI run evaluates the restored expectations independently.
    fs::write(dir.path().join(CASES), EXAMPLE).unwrap();
    let outcome = compare(dir.path(), address(&reference), address(&candidate), &[]);
    assert_eq!(outcome.status.code(), Some(0));
    let human = String::from_utf8(outcome.stdout).unwrap();
    assert!(human.contains("Cutover ready for compared cases"));
    assert!(!human.contains("/green/item"));
    for server in [reference, candidate] {
        server.shutdown_gracefully().await.unwrap();
    }
}

async fn raw_reply(data: Vec<u8>) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut line = Vec::new();
            while stream
                .read_until(b'\n', &mut line)
                .await
                .is_ok_and(|count| count > 2)
            {
                line.clear();
            }
            let _ = stream.get_mut().write_all(&data).await;
            let _ = stream.get_mut().shutdown().await;
        }
    });
    Fixture {
        address,
        listener: worker,
    }
}

fn raw_response(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend_from_slice(body);
    reply
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_compares_complete_bodies_across_transfer_framing() {
    let dir = tempfile::tempdir().unwrap();
    let fixed = raw_reply(raw_response("Content-Type: text/plain\r\n", b"foo")).await;
    let preamble = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunked =
        raw_reply([preamble.as_slice(), b"1\r\nf\r\n2\r\noo\r\n0\r\n\r\n"].concat()).await;
    let different = raw_reply([preamble.as_slice(), b"3\r\nbar\r\n0\r\n\r\n"].concat()).await;
    let incomplete = raw_reply([preamble.as_slice(), b"3\r\nfoo\r\n"].concat()).await;
    let mut case = base_case();
    case["expect"]["headers"] = json!([{"name": "content-type", "values": ["text/plain"]}]);
    write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
    for (nginx, gate) in [
        (fixed.address, chunked.address),
        (chunked.address, fixed.address),
    ] {
        checked_report(&compare(dir.path(), nginx, gate, &["--json"]), 0);
    }
    for (peer, side, code) in [
        (different.address, "comparison", "body"),
        (incomplete.address, "gateaegis", "body_read_failed"),
    ] {
        let report = checked_report(&compare(dir.path(), fixed.address, peer, &["--json"]), 2);
        assert!(has_finding(&report, 0, side, code));
        assert!(!has_finding(&report, 0, "comparison", "headers"));
    }
    for (values, mismatched_side) in [(json!(["3"]), "gateaegis"), (json!([]), "nginx")] {
        case["expect"]["headers"] = json!([{"name": "content-length", "values": values}]);
        write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
        let report = checked_report(
            &compare(dir.path(), fixed.address, chunked.address, &["--json"]),
            2,
        );
        assert_eq!(
            report["cases"][0]["findings"],
            json!([
                {"side": mismatched_side, "code": "expected_header", "expectation_index": 1}
            ])
        );
    }
    for (request_name, expected_name) in [
        ("content-length", "content-type"),
        ("content-type", "transfer-encoding"),
    ] {
        case["headers"] = json!([{"name": request_name, "values": ["3"]}]);
        case["expect"]["headers"] = json!([{"name": expected_name, "values": ["text/plain"]}]);
        write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
        let report = checked_report(
            &compare(dir.path(), fixed.address, chunked.address, &["--json"]),
            1,
        );
        assert_eq!(report["error"], "invalid_case");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_preserves_representation_length_for_head_and_not_modified() {
    let dir = tempfile::tempdir().unwrap();
    for (method, status, status_line) in [("HEAD", 200, "200 OK"), ("GET", 304, "304 Not Modified")]
    {
        let reply = |length| {
            format!(
                "HTTP/1.1 {status_line}\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n"
            )
            .into_bytes()
        };
        let nginx = raw_reply(reply(3)).await;
        let gate = raw_reply(reply(4)).await;
        let mut case = base_case();
        case["method"] = json!(method);
        case["expect"]["status"] = json!(status);
        write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
        let report = checked_report(
            &compare(dir.path(), nginx.address, gate.address, &["--json"]),
            2,
        );
        assert_eq!(
            report["cases"][0]["findings"],
            json!([{"side":"comparison", "code":"headers"}])
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_distinguishes_unused_allowances_and_empty_header_values() {
    let dir = tempfile::tempdir().unwrap();
    let headers = "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\nX-Empty:\r\n";
    let nginx = raw_reply(raw_response(headers, b"foo")).await;
    let matching = raw_reply(raw_response(headers, b"foo")).await;
    let mut case = base_case();
    case["allowances"] = json!(["generated_date", "server_identification"]);
    case["expect"]["headers"] = json!([
        {"name":"x-empty", "values":[""]},
        {"name":"x-absent", "values":[]}
    ]);
    write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
    let report = checked_report(
        &compare(dir.path(), nginx.address, matching.address, &["--json"]),
        0,
    );
    assert_eq!(
        report["cases"][0]["allowances"],
        json!([
            {"reason":"generated_date", "applied":false},
            {"reason":"server_identification", "applied":false}
        ])
    );

    for headers in ["X-Empty:\r\n", "Date: fixture-invalid-date\r\nX-Empty:\r\n"] {
        let gate = raw_reply(raw_response(headers, b"foo")).await;
        let report = checked_report(
            &compare(dir.path(), nginx.address, gate.address, &["--json"]),
            2,
        );
        assert_eq!(report["cases"][0]["allowances"][0]["applied"], false);
        assert_eq!(
            report["cases"][0]["findings"],
            json!([{"side":"comparison", "code":"headers"}])
        );
    }

    let gate = raw_reply(raw_response(
        "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\nX-Absent:\r\n",
        b"foo",
    ))
    .await;
    let report = checked_report(
        &compare(dir.path(), nginx.address, gate.address, &["--json"]),
        2,
    );
    for index in 1..=2 {
        assert!(
            report["cases"][0]["findings"]
                .as_array()
                .unwrap()
                .contains(&json!({
                    "side": "gateaegis", "code": "expected_header", "expectation_index": index
                }))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_reports_masked_body_header_and_upstream_differences() {
    let dir = tempfile::tempdir().unwrap();
    let nginx = raw_reply(raw_response(
        "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\nServer: first\r\nLocation: /private-redirect\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nX-Synthetic-Responses: first\r\nX-Synthetic-Responses: second\r\n",
        b"response-private-one\xff",
    )).await;
    let gate = raw_reply(raw_response(
        "Date: Sun, 06 Nov 1994 08:49:38 GMT\r\nLocation: /private-other\r\nContent-Type: text/html\r\nCache-Control: private\r\nX-Synthetic-Responses: second\r\nX-Synthetic-Responses: first\r\n",
        b"response-private-two\xff",
    )).await;
    let mut case = base_case();
    case["authorization"] = json!("Bearer private-credential");
    case["allowances"] = json!(["generated_date", "server_identification"]);
    case["expect"]["upstream"] =
        json!({"mode":"echo", "backend":"private-backend", "uri":"/private-upstream"});
    case["expect"]["headers"] =
        json!([{"name":"x-synthetic-responses", "values":["first","second"]}]);
    write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
    let output = compare(dir.path(), nginx.address, gate.address, &["--json"]);
    let report = checked_report(&output, 2);
    for issue in [
        "body",
        "headers",
        "location",
        "content_type",
        "cache_control",
    ] {
        assert!(has_finding(&report, 0, "comparison", issue));
    }
    assert!(!has_finding(&report, 0, "comparison", "status"));
    assert!(has_finding(
        &report,
        0,
        "nginx",
        "upstream_evidence_missing"
    ));
    assert!(has_finding(
        &report,
        0,
        "gateaegis",
        "upstream_evidence_missing"
    ));
    assert!(has_finding(&report, 0, "gateaegis", "expected_header"));
    assert_eq!(report["cases"][0]["allowances"][0]["applied"], true);
    assert_eq!(report["cases"][0]["allowances"][1]["applied"], true);
    let human = compare(dir.path(), nginx.address, gate.address, &[]);
    assert_eq!(human.status.code(), Some(2));
    let human = std::str::from_utf8(&human.stdout).unwrap();
    for finding in report["cases"][0]["findings"].as_array().unwrap() {
        let side = finding["side"].as_str().unwrap();
        let code = finding["code"].as_str().unwrap();
        assert!(
            human
                .lines()
                .any(|line| line.split_whitespace().take(2).eq([side, code]))
        );
    }
    for masked in [std::str::from_utf8(&output.stdout).unwrap(), human] {
        assert!(!masked.contains("private-"));
        assert!(!masked.contains("x-synthetic-responses"));
    }

    case["method"] = json!("invalid-method");
    write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
    let report = checked_report(
        &compare(dir.path(), nginx.address, gate.address, &["--json"]),
        1,
    );
    assert_eq!(report["error"], "invalid_case");
    let human = compare(dir.path(), nginx.address, gate.address, &[]);
    assert_eq!(human.status.code(), Some(1));
    let human = std::str::from_utf8(&human.stdout).unwrap();
    let code = report["error"].as_str().unwrap();
    assert!(
        human
            .lines()
            .any(|line| line == format!("Comparison stopped with {code} (case 1)"))
    );
    assert!(!human.contains("invalid-method"));
    assert!(!human.contains("private-"));

    let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:0/private-redirect\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let nginx = raw_reply(redirect.to_vec()).await;
    let gate = raw_reply(redirect.to_vec()).await;
    let mut case = base_case();
    case["expect"]["status"] = json!(302);
    case["expect"]["headers"] =
        json!([{"name":"location", "values":["http://127.0.0.1:0/private-redirect"]}]);
    write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
    let output = compare(dir.path(), nginx.address, gate.address, &["--json"]);
    checked_report(&output, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_blocks_incomplete_observations_and_invalid_input() {
    let dir = tempfile::tempdir().unwrap();
    let nginx = raw_reply(raw_response("", b"good")).await;
    let missing = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let truncated = raw_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx".to_vec()).await;
    let oversized = raw_reply(raw_response("", &vec![0; 256 * 1024 + 1])).await;
    let trailer = raw_reply(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Footer: secret\r\n\r\n".to_vec()).await;
    let mut manifest = json!({"version":1, "cases":[base_case()]});
    write_manifest(dir.path(), &manifest);
    for (peer, issue) in [
        (missing.local_addr().unwrap(), "timeout"),
        (truncated.address, "body_read_failed"),
        (oversized.address, "body_limit"),
        (trailer.address, "trailers_unsupported"),
    ] {
        let output = compare(
            dir.path(),
            nginx.address,
            peer,
            &["--timeout-ms", "250", "--json"],
        );
        assert!(has_finding(
            &checked_report(&output, 2),
            0,
            "gateaegis",
            issue
        ));
    }

    for invalid in [
        "https://127.0.0.1:80",
        "127.0.0.2:80",
        "localhost:80",
        "[::ffff:127.0.0.1]:80",
        "[::1%1]:80",
        "[::1%0]:80",
        "127.0.0.1:+80",
        "127.0.0.1:0",
    ] {
        let output = compare(dir.path(), invalid, nginx.address, &["--json"]);
        assert_eq!(checked_report(&output, 1)["error"], "invalid_listeners");
    }
    let output = compare(dir.path(), nginx.address, nginx.address, &["--json"]);
    assert_eq!(checked_report(&output, 1)["error"], "invalid_listeners");

    let peer = missing.local_addr().unwrap();
    let output = compare(
        dir.path(),
        nginx.address,
        peer,
        &["--timeout-ms", "0", "--json"],
    );
    assert_eq!(checked_report(&output, 1)["error"], "invalid_timeout");
    manifest["cases"] = json!([]);
    write_manifest(dir.path(), &manifest);
    let output = compare(dir.path(), nginx.address, peer, &["--json"]);
    assert_eq!(checked_report(&output, 1)["error"], "invalid_manifest");

    let mut unknown = base_case();
    unknown["expect"]["upstream"]["backend"] = json!("private-backend");
    write_manifest(dir.path(), &json!({"version":1, "cases":[unknown]}));
    let output = compare(dir.path(), nginx.address, peer, &["--json"]);
    assert_eq!(checked_report(&output, 1)["error"], "invalid_manifest");

    let mut case = base_case();
    for (field, value) in [
        ("path", json!("//private-path")),
        ("path", json!("/invalid%1")),
        ("method", json!("CONNECT")),
        (
            "expect",
            json!({"status":200,"access":"acl_denied","upstream":{"mode":"none"}}),
        ),
        (
            "headers",
            json!([{"name":"x-gateaegis-parity-backend","values":["private-backend"]}]),
        ),
        ("allowances", json!(["generated_date", "generated_date"])),
    ] {
        let original = case[field].take();
        case[field] = value;
        write_manifest(
            dir.path(),
            &json!({"version":1, "cases":[base_case(), case]}),
        );
        let output = compare(dir.path(), nginx.address, peer, &["--json"]);
        let report = checked_report(&output, 1);
        assert_eq!(report["invalid_case_index"], 2);
        assert_eq!(report["cases"], json!([]));
        case[field] = original;
        if case[field].is_null() {
            case.as_object_mut().unwrap().remove(field);
        }
    }
    fs::write(dir.path().join(CASES), vec![b' '; 256 * 1024 + 1]).unwrap();
    let output = compare(dir.path(), nginx.address, peer, &["--json"]);
    assert_eq!(checked_report(&output, 1)["error"], "manifest_read");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nginx_parity_verifies_tls_trust_sni_and_negotiation() {
    let dir = tempfile::tempdir().unwrap();
    let root = Authority::create(Purpose::Server).unwrap();
    let authority = Authority::open(Purpose::Server, &root.certificate, root.key).unwrap();
    let identity = authority.server(&["private-name.test".into()]).unwrap();
    fs::write(
        dir.path().join("roots.pem"),
        Authority::trust_pem(&root.certificate),
    )
    .unwrap();
    let pem = dir.path().join("identity.pem");
    fs::write(&pem, identity.bundle().as_bytes()).unwrap();
    let other = Authority::create(Purpose::Server).unwrap();
    fs::write(
        dir.path().join("other-roots.pem"),
        Authority::trust_pem(&other.certificate),
    )
    .unwrap();

    let config = format!(
        r#"
[tls_profiles.fixture]
policy = "compatible"
[[listeners]]
id = "fixture"
bind = "127.0.0.1:0"
protocol = "https"
tls_profile = "fixture"
strict_sni = true
certificates = ["fixture"]
[[certificates]]
id = "fixture"
server_names = ["private-name.test"]
[certificates.source]
type = "files"
certificate = '{pem}'
private_key = '{pem}'
[[routes]]
listener = "fixture"
host = "private-name.test"
path_exact = "/private-path"
action = {{ type = "fixed_response", status = 200, body = "secure fixture" }}
"#,
        pem = pem.display()
    );
    let nginx = gate(&config).await;
    let candidate = gate(&config).await;
    let mut case = base_case();
    case["expect"]["body"] = json!("secure fixture");
    case["allowances"] = json!(["generated_date"]);
    case["tls"] = json!({"server_name":"private-name.test","version":"1.3","alpn":"http11"});
    let run = |case: &Value, extra: &[&str]| {
        write_manifest(dir.path(), &json!({"version":1, "cases":[case]}));
        compare(dir.path(), address(&nginx), address(&candidate), extra)
    };
    let trusted = ["--json", "--ca-bundle", "roots.pem"];
    checked_report(&run(&case, &trusted), 0);
    let output = run(&case, &["--json", "--ca-bundle", "other-roots.pem"]);
    assert!(has_finding(
        &checked_report(&output, 2),
        0,
        "nginx",
        "tls_handshake_failed"
    ));

    case["tls"]["server_name"] = json!("other.test");
    let output = run(&case, &trusted);
    assert!(has_finding(
        &checked_report(&output, 2),
        0,
        "gateaegis",
        "tls_handshake_failed"
    ));
    case["tls"]["server_name"] = json!("private-name.test");
    case["tls"]["alpn"] = json!("none");
    let output = run(&case, &trusted);
    assert!(has_finding(
        &checked_report(&output, 2),
        0,
        "gateaegis",
        "tls_alpn"
    ));
    case["tls"]["alpn"] = json!("http11");
    case["tls"]["version"] = json!("1.2");
    let output = run(
        &case,
        &["--json", "--ca-bundle", "roots.pem", "--allow-tls12"],
    );
    assert!(has_finding(
        &checked_report(&output, 2),
        0,
        "gateaegis",
        "tls_version"
    ));
    nginx.shutdown_gracefully().await.unwrap();
    candidate.shutdown_gracefully().await.unwrap();
}
