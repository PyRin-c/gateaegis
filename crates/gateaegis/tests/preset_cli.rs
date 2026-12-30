//! Preset CLI and loopback runtime coverage with disposable fixtures.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use bytes::Bytes;
use gateaegis_core::acme::local::{Authority, Purpose};
use gateaegis_core::admin::{AdminClient, config_digest};
use gateaegis_core::aegis_guard::AegisPolicy;
use gateaegis_core::audit_log::AuditLifecycleConfig;
use gateaegis_core::config::Config;
use gateaegis_core::server::{ServerBuilder, ServerHandle};
use gateaegis_core::signed_policy::{
    PolicyPrecondition, RevisionState, TrustStore, VerifiedPolicy,
};
use gateaegis_platform::AdminEndpoint;
use gateaegis_tls::{
    LoadedCertificate, TlsPolicySpec, build_tcp_client_config, encrypt_pkcs8_der_to_pem_pbes2,
    fill_os_random, load_certificate_from_files, load_client_identity_from_files,
    load_trust_roots_from_pem_file, parse_sni_server_name,
};
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::SignatureScheme;
use x509_parser::der_parser::der::parse_der_sequence;

const PRESETS: [&str; 5] = [
    "public-web",
    "api-gateway",
    "internal",
    "inference",
    "strict",
];
const AUDIENCE: &str = "synthetic-gateway";
const ISSUER: &str = "https://issuer.test";
const SECRET_MARKER: &str = "fixture-sensitive-marker";
const SERVER_FILE: &str = "gateaegis.toml";
const POLICY_FILE: &str = "aegis-policy.toml";
const CHAT: &str = "/v1/chat/completions";
const BODY: &str =
    r#"{"model":"toy","messages":[{"role":"user","content":"hello"}],"max_tokens":16}"#;

struct Fixture {
    dir: tempfile::TempDir,
    signer: LoadedCertificate,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = Authority::create(Purpose::Server).unwrap();
        let server_ca = Authority::open(Purpose::Server, &root.certificate, root.key).unwrap();
        fs::write(
            dir.path().join("roots.pem"),
            Authority::trust_pem(&root.certificate),
        )
        .unwrap();

        let leaf = server_ca
            .server(&["gateway.test".into(), "origin.test".into()])
            .unwrap();
        fs::write(dir.path().join("edge.pem"), leaf.bundle().as_bytes()).unwrap();
        let issuer = server_ca.server(&["issuer.test".into()]).unwrap();
        let issuer_path = dir.path().join("issuer.pem");
        fs::write(&issuer_path, issuer.bundle().as_bytes()).unwrap();
        let signer = load_certificate_from_files(
            "fixture",
            &issuer_path,
            &issuer_path,
            &TlsPolicySpec::default(),
        )
        .unwrap();

        let root = Authority::create(Purpose::Device).unwrap();
        let device_ca = Authority::open(Purpose::Device, &root.certificate, root.key).unwrap();
        fs::write(
            dir.path().join("client-ca.pem"),
            Authority::trust_pem(&root.certificate),
        )
        .unwrap();
        fs::write(
            dir.path().join("device.pem"),
            device_ca.device("test-device").unwrap().bundle().as_bytes(),
        )
        .unwrap();

        let fixture = Self { dir, signer };
        fixture.write("jwks.json", fixture.jwks().to_string());
        // A test-only audit key in a disposable file with the same mode as production.
        let mut key_file = fs::OpenOptions::new();
        key_file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            key_file.mode(0o600);
        }
        key_file
            .open(fixture.path("audit.key"))
            .unwrap()
            .write_all(&[0x42; 32])
            .unwrap();
        fixture
    }

    fn path(&self, path: &str) -> PathBuf {
        self.dir.path().join(path)
    }

    fn write(&self, path: &str, contents: impl AsRef<[u8]>) {
        fs::write(self.path(path), contents).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        command.current_dir(self.dir.path()).args(args);
        command
    }

    fn cli(&self, args: &[&str], code: i32) -> Output {
        let output = self.command(args).output().unwrap();
        verify_output(&output, args, code);
        output
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let output = self.command(args).arg("--json").output().unwrap();
        verify_output(&output, args, code);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn spec(&self, name: &str, origin: SocketAddr) -> Value {
        let mut spec = json!({
            "scope": {"host": "gateway.test"},
            "server": {
                "bind": "127.0.0.1:0", "certificate": self.path("edge.pem"),
                "private_key": self.path("edge.pem"), "security_log": self.path("security.jsonl"),
            },
            "upstream": {
                "address": origin, "server_name": "origin.test", "trust_bundle": self.path("roots.pem"),
            },
        });
        if matches!(name, "internal" | "strict") {
            spec["scope"]["client_cidrs"] = json!(["127.0.0.1/32"]);
            spec["server"]["client_ca"] = json!(self.path("client-ca.pem"));
        }
        if matches!(name, "api-gateway" | "inference" | "strict") {
            spec["jwt"] = json!({
                "algorithm": "ES256", "issuer": ISSUER, "audience": AUDIENCE,
                "jwks_file": self.path("jwks.json"),
            });
        }
        if name == "strict" {
            spec["server"]["audit_log"] = json!(self.path("audit.jsonl"));
            spec["server"]["audit_key_file"] = json!(self.path("audit.key"));
        }
        if name == "inference" {
            spec["inference"] = json!({
                "limits": {"max_output_tokens": 32},
                "tenants": {"test-team": {
                    "models": ["toy"],
                    "budget": {"requests_per_minute": 1, "tokens_per_minute": 10_000, "max_concurrent": 1},
                }},
            });
        }
        spec
    }

    fn write_spec(&self, name: &str, spec: &Value) {
        self.write(
            &format!("{name}.toml"),
            toml::to_string_pretty(spec).unwrap(),
        );
    }

    fn generate(&self, name: &str, origin: SocketAddr) -> Value {
        self.write_spec(name, &self.spec(name, origin));
        self.json(
            &[
                "preset",
                "generate",
                name,
                "--spec",
                &format!("{name}.toml"),
                "--output-dir",
                name,
                "--preflight",
            ],
            0,
        )
    }

    fn jwks(&self) -> Value {
        let (_, cert) =
            x509_parser::parse_x509_certificate(&self.signer.certified_key.cert[0]).unwrap();
        let point = &cert.public_key().subject_public_key.data;
        assert_eq!((point[0], point.len()), (4, 65));
        json!({"keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "fixture",
            "x": Base64UrlUnpadded::encode_string(&point[1..33]),
            "y": Base64UrlUnpadded::encode_string(&point[33..]),
        }]})
    }

    fn jwt(&self, subject: &str, audience: &str) -> String {
        let header = json!({"alg": "ES256", "kid": "fixture"}).to_string();
        let claims = json!({"iss": ISSUER, "aud": audience, "sub": subject,
            "exp": time::OffsetDateTime::now_utc().unix_timestamp() + 300})
        .to_string();
        let message = format!(
            "{}.{}",
            Base64UrlUnpadded::encode_string(header.as_bytes()),
            Base64UrlUnpadded::encode_string(claims.as_bytes())
        );
        let signer = self
            .signer
            .certified_key
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let der = signer.sign(message.as_bytes()).unwrap();
        // The TLS provider returns DER. JOSE encodes the same r and s as fixed-width octets.
        let (_, sequence) = parse_der_sequence(&der).unwrap();
        let mut signature = [0; 64];
        for (integer, slot) in sequence
            .as_sequence()
            .unwrap()
            .iter()
            .zip(signature.as_chunks_mut::<32>().0)
        {
            let bytes = integer.as_slice().unwrap();
            let bytes = bytes.strip_prefix(&[0]).unwrap_or(bytes);
            slot[32 - bytes.len()..].copy_from_slice(bytes);
        }
        format!("{message}.{}", Base64UrlUnpadded::encode_string(&signature))
    }

    async fn origin(&self) -> ServerHandle {
        let config = json!({
            "tls_profiles": {"edge": {"policy":"compatible", "min_version":"1.2"}},
            "certificates": [{"id":"edge", "server_names":["origin.test"], "source":{
                "type":"files", "certificate": self.path("edge.pem"), "private_key":self.path("edge.pem"),
            }}],
            "listeners": [{"id":"origin", "bind":"127.0.0.1:0","protocol":"https","tls_profile":"edge"}],
            "routes": [{"listener":"origin","path_prefix":"/","host":"*","action":{
                "type":"fixed_response","status":200,"content_type":"application/json",
                "body": r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}"#,
            }}],
        });
        start(
            Config::from_toml_str(&toml::to_string(&config).unwrap()).unwrap(),
            None,
        )
        .await
    }

    async fn request(
        &self,
        gateway: &ServerHandle,
        mtls: bool,
        token: Option<&str>,
        path: &str,
        body: &str,
    ) -> Option<StatusCode> {
        timeout(Duration::from_secs(8), async {
            let roots = load_trust_roots_from_pem_file(&self.path("roots.pem")).unwrap();
            let profile = TlsPolicySpec::default();
            let device_path = self.path("device.pem");
            let device = mtls.then(|| {
                load_client_identity_from_files(&device_path, &device_path, &profile).unwrap()
            });
            let (tls, _) = build_tcp_client_config(
                &profile,
                &roots,
                device.as_ref(),
                vec![b"http/1.1".to_vec()],
            )
            .unwrap();
            let socket = TcpStream::connect(gateway.bound_listeners()[0].local_addr)
                .await
                .unwrap();
            let connection = TlsConnector::from(Arc::new(tls))
                .connect(parse_sni_server_name("gateway.test").unwrap(), socket)
                .await
                .ok()?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(connection))
                    .await
                    .ok()?;
            tokio::spawn(async move {
                let _ = connection.await;
            });

            let mut request = Request::builder().uri(path).header("host", "gateway.test");
            if !body.is_empty() {
                request = request
                    .method("POST")
                    .header("content-type", "application/json");
            }
            request = request.header("x-verified-tenant", "test-team");
            if let Some(token) = token {
                request = request.header("authorization", format!("Bearer {token}"));
            }
            let response = sender
                .send_request(
                    request
                        .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                        .unwrap(),
                )
                .await
                .ok()?;
            let status = response.status();
            response.into_body().collect().await.unwrap();
            Some(status)
        })
        .await
        .unwrap()
    }
}

async fn start(config: Config, policy: Option<AegisPolicy>) -> ServerHandle {
    let mut builder = ServerBuilder::new(config);
    if let Some(policy) = policy {
        builder = builder.with_aegis_policy(policy);
    }
    builder.build().unwrap().start().await.unwrap()
}

fn verify_output(output: &Output, args: &[&str], code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(SECRET_MARKER));
    }
}

fn origin_address() -> SocketAddr {
    "127.0.0.1:8444".parse().unwrap()
}

#[test]
fn preset_matrix_generates_and_checks_all_five() {
    let fixture = Fixture::new();
    let names = fixture.json(&["preset", "list"], 0);
    assert_eq!(names.as_array().unwrap().len(), PRESETS.len());
    for name in PRESETS {
        let generated = fixture.generate(name, origin_address());
        let shown = fixture.json(
            &["preset", "show", name, "--spec", &format!("{name}.toml")],
            0,
        );
        assert_eq!(generated["target"], shown["target"]);
        assert_eq!(shown["preset"]["name"], name);
        assert_eq!(generated["disk_preflight"], true);
        let server = format!("{name}/{SERVER_FILE}");
        let policy = format!("{name}/{POLICY_FILE}");
        let config = Config::load_file(&fixture.path(&server)).unwrap();
        assert_eq!(
            config.routes[0].auth_jwt.is_some(),
            matches!(name, "api-gateway" | "inference" | "strict")
        );
        assert_eq!(
            config.listeners[0].client_auth_trust_bundle.is_some(),
            matches!(name, "internal" | "strict")
        );
        assert_eq!(config.server.inference.is_some(), name == "inference");
        assert_eq!(config.server.audit_log.is_some(), name == "strict");
        fixture.json(&["check", "-c", &server, "--aegis-policy", &policy], 0);
        let report = fixture.json(
            &[
                "preset",
                "check",
                name,
                "--spec",
                &format!("{name}.toml"),
                "-c",
                &server,
            ],
            0,
        );
        assert_eq!(report["disk_preflight"], true);
        assert_eq!(report["aegis_guard"]["findings"], json!([]));
        assert_eq!(report["preset_findings"], json!([]));
    }
    assert!(!fixture.path("security.jsonl").exists());
    assert!(!fixture.path("audit.jsonl").exists());
}

#[test]
fn preset_matrix_diffs_and_rejects_all_five() {
    let fixture = Fixture::new();
    fixture.write(
        "current.toml",
        format!(
            r#"
[[listeners]]
id = "edge"
bind = "127.0.0.1:0"
protocol = "http"
[[routes]]
listener = "edge"
host = "gateway.test"
path_prefix = "/"
action = {{type = "fixed_response", status = 200, body = "{SECRET_MARKER}"}}
"#
        ),
    );
    for name in PRESETS {
        fixture.write_spec(name, &fixture.spec(name, origin_address()));
        let spec = format!("{name}.toml");
        let check = [
            "preset",
            "check",
            name,
            "--spec",
            &spec,
            "-c",
            "current.toml",
            "--syntax-only",
        ];
        let rejected = fixture.json(&check, 2);
        assert_eq!(rejected["status"], "rejected");
        assert!(
            rejected["aegis_guard"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["code"] == "ingress_tls_required")
        );
        let diff = [
            "preset",
            "diff",
            name,
            "--spec",
            &spec,
            "--current",
            "current.toml",
        ];
        let comparison = fixture.json(&diff, 0);
        assert_eq!(comparison["aegis_guard"]["before"]["allowed"], false);
        assert_eq!(comparison["aegis_guard"]["after"]["allowed"], true);
        assert!(comparison["changes"].get("listeners[0].protocol").is_some());
        let rejected = fixture.json(
            &[diff.as_slice(), &["--candidate", "current.toml"]].concat(),
            2,
        );
        assert_eq!(rejected["aegis_guard"]["after"]["allowed"], false);
        let observed = fixture.json(&[check.as_slice(), &["--mode", "observe"]].concat(), 0);
        assert_eq!(observed["aegis_guard"]["mode"], "observe");
        assert_ne!(observed["aegis_guard"]["findings"], json!([]));
        fixture.cli(&diff, 0);
    }
}

#[test]
fn preset_diff_counts_array_fields_and_redacted_entries() {
    let fixture = Fixture::new();
    fixture.generate("strict", origin_address());
    let raw = fs::read_to_string(fixture.path("strict").join(SERVER_FILE)).unwrap();
    let mut before: toml::Value = toml::from_str(&raw).unwrap();
    let mut after = before.clone();
    before["server"].as_table_mut().unwrap().remove("audit_log");
    before["listeners"][0]
        .as_table_mut()
        .unwrap()
        .remove("client_auth_trust_bundle");
    after["listeners"][0]["client_auth_trust_bundle"] =
        toml::Value::String(fixture.path(SECRET_MARKER).to_str().unwrap().into());
    after["routes"][0]["access_rules"][0]["cidr"] = toml::Value::String("127.0.0.2/32".into());
    after["routes"][0].as_table_mut().unwrap().insert(
        "allowed_methods".into(),
        toml::Value::Array(vec![toml::Value::String("GET".into())]),
    );
    after["upstreams"][0]["endpoints"][0]["addr"] = toml::Value::String("127.0.0.1:8445".into());
    after["server"].as_table_mut().unwrap().insert(
        "trusted_proxies".into(),
        toml::Value::Array(vec![toml::Value::String("127.0.0.2/32".into())]),
    );
    let mut spare_upstream = after["upstreams"][0].clone();
    spare_upstream["id"] = toml::Value::String("spare".into());
    after["upstreams"]
        .as_array_mut()
        .unwrap()
        .push(spare_upstream);
    let mut spare_cert = after["certificates"][0].clone();
    spare_cert["id"] = toml::Value::String("spare".into());
    spare_cert["server_names"] = toml::Value::Array(vec![toml::Value::String("spare.test".into())]);
    after["certificates"]
        .as_array_mut()
        .unwrap()
        .push(spare_cert);
    let spare_route = toml::to_string(&json!({
        "id": "spare", "listener": "edge", "host": "spare.test", "path_prefix": "/",
        "action": {"type": "fixed_response", "status": 200, "body": SECRET_MARKER},
    }))
    .unwrap();
    after["routes"]
        .as_array_mut()
        .unwrap()
        .push(toml::from_str(&spare_route).unwrap());
    fixture.write("before.toml", toml::to_string(&before).unwrap());
    fixture.write("after.toml", toml::to_string(&after).unwrap());

    let diff = |from, to| {
        fixture.json(
            &[
                "preset",
                "diff",
                "strict",
                "--spec",
                "strict.toml",
                "--mode",
                "observe",
                "--current",
                from,
                "--candidate",
                to,
            ],
            0,
        )
    };
    let forward = diff("before.toml", "after.toml");
    let reverse = diff("after.toml", "before.toml");
    for field in [
        "routes[0].allowed_methods",
        "server.trusted_proxies",
        "server.audit_log",
        "listeners[0].client_auth_trust_bundle",
        "certificates[1]",
        "upstreams[1]",
        "routes[1]",
    ] {
        assert_eq!(
            forward["changes"][field],
            json!({"added": 1, "removed": 0, "modified": 0}),
            "{field}"
        );
        assert_eq!(
            reverse["changes"][field],
            json!({"added": 0, "removed": 1, "modified": 0}),
            "{field}"
        );
    }
    for field in ["routes[0].access_rules", "upstreams[0].endpoints"] {
        assert_eq!(
            forward["changes"][field],
            json!({"added": 0, "removed": 0, "modified": 1}),
            "{field}"
        );
        assert_eq!(reverse["changes"][field], forward["changes"][field]);
    }
}

#[test]
fn preset_dns_inputs_match_tls_server_names() {
    let fixture = Fixture::new();
    let mut spec = fixture.spec("public-web", origin_address());
    let show = ["preset", "show", "public-web", "--spec", "public-web.toml"];
    for (section, field, code) in [
        ("scope", "host", "scope_host_invalid"),
        ("upstream", "server_name", "upstream_server_name_invalid"),
    ] {
        let original = spec[section][field].clone();
        for invalid in [
            "-bad.test",
            "bad-.test",
            "gateway.123",
            "0x7f000001",
            "*",
            "127.0.0.1",
            "[::1]",
        ] {
            spec[section][field] = json!(invalid);
            fixture.write_spec("public-web", &spec);
            assert_eq!(
                fixture.json(&show, 1)["error"],
                json!({"phase": "spec", "code": code}),
                "{invalid}"
            );
        }
        spec[section][field] = original;
    }
    spec["scope"]["host"] = json!("GateWay.Test.");
    spec["upstream"]["server_name"] = json!("Origin.Test.");
    fixture.write_spec("public-web", &spec);
    assert_eq!(fixture.json(&show, 0)["target"]["host"], "gateway.test");
    fixture.json(
        &[
            "preset",
            "generate",
            "public-web",
            "--spec",
            "public-web.toml",
            "--output-dir",
            "normalized",
            "--preflight",
        ],
        0,
    );
    let config = Config::load_file(&fixture.path("normalized/gateaegis.toml")).unwrap();
    assert_eq!(
        config.upstreams[0].sni_server_name.as_deref(),
        Some("origin.test")
    );
}

#[test]
fn inference_preset_validates_tenants_using_core_constraints() {
    let fixture = Fixture::new();
    let spec = fixture.spec("inference", origin_address());
    let mut invalid_id = spec.clone();
    invalid_id["inference"]["tenants"] =
        json!({"alice@example.test": spec["inference"]["tenants"]["test-team"]});
    let mut invalid_models = spec.clone();
    invalid_models["inference"]["tenants"]["test-team"]["models"] = json!(["toy", "toy"]);
    let mut invalid_model_name = spec.clone();
    invalid_model_name["inference"]["tenants"]["test-team"]["models"] = json!(["toy with spaces"]);
    let mut too_many_models = spec.clone();
    too_many_models["inference"]["tenants"]["test-team"]["models"] = json!(
        (0..257)
            .map(|index| format!("model-{index}"))
            .collect::<Vec<_>>()
    );
    let mut invalid_concurrency = spec.clone();
    invalid_concurrency["inference"]["tenants"]["test-team"]["budget"]["max_concurrent"] =
        json!(4097);
    let mut overflowing_price = spec.clone();
    overflowing_price["inference"]["tenants"]["test-team"]["budget"]["input_cost_per_token"] =
        json!(1_u64 << 42);
    for invalid in [
        invalid_id,
        invalid_models,
        invalid_model_name,
        too_many_models,
        invalid_concurrency,
        overflowing_price,
    ] {
        fixture.write_spec("inference", &invalid);
        let expected = json!({"phase": "spec", "code": "inference_tenant_invalid"});
        assert_eq!(
            fixture.json(
                &["preset", "show", "inference", "--spec", "inference.toml"],
                1
            )["error"],
            expected
        );
        assert_eq!(
            fixture.json(
                &[
                    "preset",
                    "generate",
                    "inference",
                    "--spec",
                    "inference.toml",
                    "--policy-only",
                    "--output-dir",
                    "invalid-policy",
                ],
                1
            )["error"],
            expected
        );
        assert!(!fixture.path("invalid-policy").exists());
    }
}

#[test]
fn preset_policy_only_and_no_clobber_are_safe_under_concurrency() {
    let fixture = Fixture::new();
    fixture.write(
        "only.toml",
        "[scope]\nhost = 'gateway.test'\nclient_cidrs = ['127.0.0.1/32']\n",
    );
    let only = [
        "preset",
        "generate",
        "strict",
        "--spec",
        "only.toml",
        "--policy-only",
        "--mode",
        "enforce",
        "--output-dir",
        "policy",
    ];
    let output = fixture.json(&only, 0);
    assert_eq!(output["mode"], "enforce");
    let path = fixture.path("policy").join(POLICY_FILE);
    AegisPolicy::load_file(&path).unwrap();
    assert!(!fixture.path("policy").join(SERVER_FILE).exists());
    let original = fs::read(&path).unwrap();
    assert_eq!(
        fixture.json(&only, 1)["error"]["code"],
        "output_directory_exists"
    );
    assert_eq!(fs::read(&path).unwrap(), original);

    fixture.write_spec("public-web", &fixture.spec("public-web", origin_address()));
    let generate = [
        "preset",
        "generate",
        "public-web",
        "--spec",
        "public-web.toml",
        "--output-dir",
        "race",
        "--preflight",
        "--json",
    ];
    let spawn = || {
        fixture
            .command(&generate)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let (first, second) = (spawn(), spawn());
    let mut outcomes = [
        first.wait_with_output().unwrap(),
        second.wait_with_output().unwrap(),
    ];
    outcomes.sort_by_key(|output| output.status.code());
    verify_output(&outcomes[0], &generate, 0);
    verify_output(&outcomes[1], &generate, 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&outcomes[1].stdout).unwrap()["error"]["code"],
        "output_directory_exists"
    );
    assert_eq!(fs::read_dir(fixture.path("race")).unwrap().count(), 2);
    fixture.json(
        &[
            "check",
            "-c",
            "race/gateaegis.toml",
            "--aegis-policy",
            "race/aegis-policy.toml",
        ],
        0,
    );
}

#[test]
fn preset_preflight_refuses_invalid_resources_and_recovers() {
    let fixture = Fixture::new();
    let mut spec = fixture.spec("strict", origin_address());
    spec["jwt"]["algorithm"] = json!("HS256");
    fixture.write_spec("strict", &spec);
    let generate = [
        "preset",
        "generate",
        "strict",
        "--spec",
        "strict.toml",
        "--output-dir",
        "result",
        "--preflight",
    ];
    assert_eq!(
        fixture.json(&generate, 1)["error"]["code"],
        "jwt_asymmetric_algorithm_required"
    );

    spec["jwt"]["algorithm"] = json!("ES256");
    spec["scope"]["client_cidrs"] = json!(["0.0.0.0/0"]);
    fixture.write_spec("strict", &spec);
    assert_eq!(
        fixture.json(&generate, 1)["error"]["code"],
        "scope_client_cidr_invalid_or_too_broad"
    );

    spec["scope"]["client_cidrs"] = json!(["127.0.0.1/32"]);
    spec["server"]["client_ca"] = json!(fixture.path("missing-client-ca.pem"));
    fixture.write_spec("strict", &spec);
    assert_eq!(fixture.json(&generate, 1)["error"]["phase"], "preflight");
    assert!(!fixture.path("result").exists());

    fs::copy(
        fixture.path("client-ca.pem"),
        fixture.path("missing-client-ca.pem"),
    )
    .unwrap();
    fixture.write("jwks.json", SECRET_MARKER);
    assert_eq!(fixture.json(&generate, 1)["error"]["phase"], "preflight");
    assert!(!fixture.path("result").exists());
    fixture.write("jwks.json", fixture.jwks().to_string());
    fs::rename(fixture.path("audit.key"), fixture.path("audit.key.saved")).unwrap();
    assert_eq!(fixture.json(&generate, 1)["error"]["phase"], "preflight");
    assert!(!fixture.path("result").exists());
    fs::rename(fixture.path("audit.key.saved"), fixture.path("audit.key")).unwrap();
    fixture.json(&generate, 0);

    let contents = fs::read(fixture.path("result").join(SERVER_FILE)).unwrap();
    assert_eq!(
        fixture.json(&generate, 1)["error"]["code"],
        "output_directory_exists"
    );
    assert_eq!(
        fs::read(fixture.path("result").join(SERVER_FILE)).unwrap(),
        contents
    );
    fixture.write("invalid.toml", format!("malformed = {SECRET_MARKER}"));
    assert_eq!(
        fixture.json(&["preset", "show", "strict", "--spec", "invalid.toml"], 1)["error"]["code"],
        "spec_invalid_toml_or_schema"
    );
}

#[test]
fn inference_preset_detects_missing_admission_and_weaker_entitlements() {
    let fixture = Fixture::new();
    fixture.generate("inference", origin_address());
    let raw = fs::read_to_string(fixture.path("inference").join(SERVER_FILE)).unwrap();
    let mut candidate: toml::Value = toml::from_str(&raw).unwrap();
    let before = candidate.clone();
    candidate["server"]
        .as_table_mut()
        .unwrap()
        .remove("inference");
    let args = [
        "preset",
        "check",
        "inference",
        "--spec",
        "inference.toml",
        "-c",
        "candidate.toml",
    ];
    fixture.write("candidate.toml", toml::to_string(&candidate).unwrap());
    let result = fixture.json(&args, 2);
    assert_eq!(result["aegis_guard"]["allowed"], true);
    assert_eq!(
        result["preset_findings"],
        json!(["inference_admission_required"])
    );

    let mut candidate = before;
    let inference = &mut candidate["server"]["inference"];
    inference["routes"]["application"]["max_output_tokens"] = toml::Value::Integer(33);
    inference["tenants"]["test-team"]["budget"]["requests_per_minute"] = toml::Value::Integer(0);
    fixture.write("candidate.toml", toml::to_string(&candidate).unwrap());
    let result = fixture.json(&args, 2);
    assert_eq!(
        result["preset_findings"],
        json!([
            "inference_generation_or_admission_limit_exceeded",
            "inference_entitlement_or_budget_exceeded",
        ])
    );
}

#[test]
fn inference_preset_reports_route_and_identity_findings_in_check_and_diff() {
    let fixture = Fixture::new();
    fixture.generate("inference", origin_address());
    let raw = fs::read_to_string(fixture.path("inference").join(SERVER_FILE)).unwrap();
    let baseline: toml::Value = toml::from_str(&raw).unwrap();
    let check = [
        "preset",
        "check",
        "inference",
        "--spec",
        "inference.toml",
        "-c",
        "candidate.toml",
        "--syntax-only",
    ];
    let check_candidate = |candidate: &toml::Value, code: i32| {
        fixture.write("candidate.toml", toml::to_string(candidate).unwrap());
        fixture.json(&check, code)["preset_findings"].clone()
    };

    let mut missing = baseline.clone();
    missing["routes"][0]["host"] = toml::Value::String("other.test".into());
    assert_eq!(
        check_candidate(&missing, 2),
        json!(["inference_effective_route_missing"])
    );

    let mut shadowed = baseline.clone();
    let mut ordinary = shadowed["routes"][0].clone();
    ordinary["id"] = toml::Value::String("ordinary".into());
    ordinary["action"] = toml::from_str("type = 'fixed_response'\nstatus = 200\n").unwrap();
    shadowed["routes"]
        .as_array_mut()
        .unwrap()
        .insert(0, ordinary);
    assert_eq!(
        check_candidate(&shadowed, 2),
        json!(["inference_effective_route_unprotected"])
    );

    let mut different_case = baseline.clone();
    let header = toml::Value::String("X-Verified-Tenant".into());
    different_case["server"]["inference"]["routes"]["application"]["tenant_header"] =
        header.clone();
    different_case["routes"][0]["auth_jwt"]["forward_claims"]["sub"] = header;
    assert_eq!(check_candidate(&different_case, 0), json!([]));

    let mut different_issuer = different_case;
    different_issuer["routes"][0]["auth_jwt"]["issuer"] =
        toml::Value::String("https://other.test".into());
    let findings = json!(["inference_verified_tenant_required"]);
    assert_eq!(check_candidate(&different_issuer, 2), findings);
    let observed = fixture.json(&[check.as_slice(), &["--mode", "observe"]].concat(), 0);
    assert_eq!(observed["preset_findings"], findings);

    let diff = [
        "preset",
        "diff",
        "inference",
        "--spec",
        "inference.toml",
        "--current",
        "inference/gateaegis.toml",
        "--candidate",
        "candidate.toml",
    ];
    for (mode, code) in [("strict", 2), ("observe", 0)] {
        let result = fixture.json(&[diff.as_slice(), &["--mode", mode]].concat(), code);
        assert_eq!(result["aegis_guard"]["after"]["allowed"], true);
        assert_eq!(
            result["preset_findings"],
            json!({"before": [], "after": findings})
        );
    }

    fixture.write("scope-only.toml", "[scope]\nhost = 'gateway.test'\n");
    fixture.json(
        &[
            "preset",
            "generate",
            "inference",
            "--spec",
            "scope-only.toml",
            "--policy-only",
            "--output-dir",
            "scope-only",
        ],
        0,
    );
    let mut check = check;
    check[4] = "scope-only.toml";
    assert_eq!(
        fixture.json(&check, 1)["error"]["code"],
        "inference_inputs_required"
    );
    let mut diff = diff;
    diff[4] = "scope-only.toml";
    assert_eq!(
        fixture.json(&diff, 1)["error"]["code"],
        "inference_inputs_required"
    );
}

#[test]
fn preset_shipped_inference_example_preflights_encrypted_listener_key() {
    let fixture = Fixture::new();
    let example = include_str!("../../../examples/aegis-preset.inference.toml");
    let mut spec: toml::Value = toml::from_str(example).unwrap();

    let ca = Authority::create(Purpose::Server).unwrap();
    let ca = Authority::open(Purpose::Server, &ca.certificate, ca.key).unwrap();
    let name = spec["scope"]["host"].as_str().unwrap();
    let leaf = ca.server(&[name.to_owned()]).unwrap();
    let (mut salt, mut iv) = ([0; 16], [0; 16]);
    fill_os_random(&mut salt).unwrap();
    fill_os_random(&mut iv).unwrap();
    let pem = encrypt_pkcs8_der_to_pem_pbes2(&leaf.key, SECRET_MARKER.as_bytes(), &salt, &iv, 2048)
        .unwrap();
    fixture.write("example.pem", Authority::trust_pem(&leaf.certificate));
    fixture.write("example.key", pem);
    fixture.write("example.pass", "wrong-password\n");

    let path = |name| toml::Value::String(fixture.path(name).to_str().unwrap().into());
    spec["server"]["certificate"] = path("example.pem");
    spec["server"]["private_key"] = path("example.key");
    spec["server"]
        .as_table_mut()
        .unwrap()
        .insert("private_key_password_file".into(), path("example.pass"));
    spec["server"]["security_log"] = path("security.jsonl");
    spec["upstream"]["address"] = toml::Value::String(origin_address().to_string());
    spec["upstream"]["trust_bundle"] = path("roots.pem");
    spec["jwt"]["jwks_file"] = path("jwks.json");
    fixture.write("example.toml", toml::to_string_pretty(&spec).unwrap());

    let generate = [
        "preset",
        "generate",
        "inference",
        "--spec",
        "example.toml",
        "--output-dir",
        "example",
        "--preflight",
    ];
    assert_eq!(fixture.json(&generate, 1)["error"]["phase"], "preflight");
    assert!(!fixture.path("example").exists());
    fixture.write("example.pass", format!("{SECRET_MARKER}\n"));
    fixture.json(&generate, 0);
    let generated = fs::read_to_string(fixture.path("example/gateaegis.toml")).unwrap();
    assert!(!generated.contains(SECRET_MARKER));
    let check = [
        "preset",
        "check",
        "inference",
        "--spec",
        "example.toml",
        "-c",
        "example/gateaegis.toml",
    ];
    fixture.json(&[check.as_slice(), &["--syntax-only"]].concat(), 0);
    fixture.json(&check, 0);
}

#[test]
fn preset_human_output_reports_status_without_sensitive_values() {
    let fixture = Fixture::new();
    let mut spec = fixture.spec("public-web", origin_address());
    spec["server"]["security_log"] = json!(fixture.path(SECRET_MARKER));
    fixture.write_spec("public-web", &spec);
    let shown = fixture.cli(&["preset", "list"], 0);
    let stdout = String::from_utf8(shown.stdout).unwrap();
    assert!(PRESETS.iter().all(|name| stdout.contains(name)));
    let show = ["preset", "show", "public-web", "--spec", "public-web.toml"];
    let shown = fixture.cli(&show, 0);
    assert!(
        String::from_utf8(shown.stdout)
            .unwrap()
            .contains("host=gateway.test")
    );
    let generated = fixture.cli(
        &[
            "preset",
            "generate",
            "public-web",
            "--spec",
            "public-web.toml",
            "--output-dir",
            "public",
        ],
        0,
    );
    assert!(
        String::from_utf8(generated.stdout)
            .unwrap()
            .contains("Wrote aegis-policy.toml and gateaegis.toml")
    );
    let mut check = [
        "preset",
        "check",
        "public-web",
        "--spec",
        "public-web.toml",
        "-c",
        "public/gateaegis.toml",
    ];
    let accepted = fixture.cli(&check, 0);
    assert!(
        String::from_utf8(accepted.stdout)
            .unwrap()
            .contains("Disk preflight OK")
    );

    fixture.write(
        "weak.toml",
        format!(
            r#"
[[listeners]]
id = "edge"
bind = "127.0.0.1:0"
protocol = "http"
[[routes]]
listener = "edge"
host = "gateway.test"
path_prefix = "/"
action = {{type = "fixed_response", status = 200, body = "{SECRET_MARKER}"}}
"#
        ),
    );
    check[6] = "weak.toml";
    let rejected = fixture.cli(&check, 2);
    assert!(
        String::from_utf8(rejected.stdout)
            .unwrap()
            .contains("Preset check rejected")
    );

    spec["scope"]["host"] = json!(format!("-{SECRET_MARKER}.test"));
    fixture.write_spec("public-web", &spec);
    let error = fixture.cli(&show, 1);
    assert_eq!(
        String::from_utf8(error.stderr).unwrap().trim(),
        "preset spec failed (scope_host_invalid)"
    );
}

#[tokio::test]
async fn preset_strict_denies_outside_cidr_and_verifies_startup_journal() {
    let fixture = Fixture::new();
    let origin = fixture.origin().await;
    let mut spec = fixture.spec("strict", origin.bound_listeners()[0].local_addr);
    spec["scope"]["client_cidrs"] = json!(["127.0.0.2/32"]);
    fixture.write_spec("strict", &spec);
    fixture.json(
        &[
            "preset",
            "generate",
            "strict",
            "--spec",
            "strict.toml",
            "--output-dir",
            "strict",
            "--preflight",
        ],
        0,
    );
    let config = Config::load_file(&fixture.path("strict/gateaegis.toml")).unwrap();
    let policy = AegisPolicy::load_file(&fixture.path("strict/aegis-policy.toml")).unwrap();
    let gateway = start(config, Some(policy)).await;
    let jwt = fixture.jwt("test-team", AUDIENCE);
    assert_eq!(
        fixture.request(&gateway, true, Some(&jwt), "/", "").await,
        Some(StatusCode::FORBIDDEN),
    );
    gateway.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();

    let output = fixture.cli(
        &[
            "verify-audit",
            "--log",
            "audit.jsonl",
            "--key-file",
            "audit.key",
        ],
        0,
    );
    let checkpoint = String::from_utf8(output.stdout).unwrap();
    let (sequence, _) = checkpoint.trim().split_once(':').unwrap();
    assert!(sequence.parse::<u64>().unwrap() > 0);
}

#[tokio::test]
async fn preset_matrix_runs_with_tls_and_enforces_controls_on_loopback() {
    let fixture = Fixture::new();
    let origin = fixture.origin().await;
    for name in PRESETS {
        fixture.generate(name, origin.bound_listeners()[0].local_addr);
        let dir = fixture.path(name);
        let config = Config::load_file(&dir.join(SERVER_FILE)).unwrap();
        let policy = AegisPolicy::load_file(&dir.join(POLICY_FILE)).unwrap();
        let gateway = start(config, Some(policy)).await;
        let mtls = matches!(name, "internal" | "strict");
        if mtls {
            assert_eq!(fixture.request(&gateway, false, None, "/", "").await, None);
        }
        let jwt = matches!(name, "api-gateway" | "inference" | "strict");
        let (path, body) = if name == "inference" {
            (CHAT, BODY)
        } else {
            ("/", "")
        };
        if jwt {
            assert_eq!(
                fixture.request(&gateway, mtls, None, path, body).await,
                Some(StatusCode::UNAUTHORIZED),
                "{name}"
            );
            let wrong_audience = fixture.jwt("test-team", "wrong-audience");
            assert_eq!(
                fixture
                    .request(&gateway, mtls, Some(&wrong_audience), path, body)
                    .await,
                Some(StatusCode::UNAUTHORIZED),
                "{name}"
            );
        }
        let token = jwt.then(|| fixture.jwt("test-team", AUDIENCE));
        if name == "inference" {
            let unauthorized = fixture.jwt("other-team", AUDIENCE);
            assert_eq!(
                fixture
                    .request(&gateway, mtls, Some(&unauthorized), path, body)
                    .await,
                Some(StatusCode::FORBIDDEN)
            );
            let over_limit = body.replace("16", "33");
            assert_eq!(
                fixture
                    .request(&gateway, mtls, token.as_deref(), path, &over_limit)
                    .await,
                Some(StatusCode::PAYLOAD_TOO_LARGE)
            );
        }
        assert_eq!(
            fixture
                .request(&gateway, mtls, token.as_deref(), path, body)
                .await,
            Some(StatusCode::OK),
            "{name}"
        );
        if name == "inference" {
            assert_eq!(
                fixture
                    .request(&gateway, mtls, token.as_deref(), path, body)
                    .await,
                Some(StatusCode::TOO_MANY_REQUESTS)
            );
        }
        gateway.shutdown_gracefully().await.unwrap();
    }
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn signed_strict_preset_audits_conditional_refusals_across_segments() {
    let fixture = Fixture::new();
    let origin = fixture.origin().await;
    fixture.generate("strict", origin.bound_listeners()[0].local_addr);
    for name in ["journal", "pins", "trust", "state"] {
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt as _;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        builder.create(fixture.path(name)).unwrap();
    }
    let policy_path = "strict/aegis-policy.toml";
    fixture.cli(&["policy", "trust", "--trust", "trust", "init"], 0);
    fixture.cli(
        &["policy", "init-state", "--state", "state", "--id", "edge"],
        0,
    );
    fixture.cli(
        &[
            "policy",
            "keygen",
            "--private-key",
            "private",
            "--public-key",
            "public",
        ],
        0,
    );
    fixture.cli(
        &[
            "policy",
            "trust",
            "--trust",
            "trust",
            "add",
            "--public-key",
            "public",
        ],
        0,
    );
    let signed = fixture.cli(
        &[
            "policy",
            "sign",
            "--policy",
            policy_path,
            "--private-key",
            "private",
            "--signature",
            "policy.sig",
            "--id",
            "edge",
            "--revision",
            "7",
        ],
        0,
    );
    let identity: Value = serde_json::from_slice(&signed.stdout).unwrap();
    let flags = [
        "--require-signed-policy",
        "--aegis-policy",
        policy_path,
        "--aegis-policy-signature",
        "policy.sig",
        "--aegis-policy-trust",
        "trust",
        "--aegis-policy-state",
        "state",
    ];

    let mut config = Config::load_file(&fixture.path("strict/gateaegis.toml")).unwrap();
    let token_file = fixture.path("admin.token");
    config.admin = Some(AdminEndpoint::LoopbackToken {
        bind: "127.0.0.1:0".parse().unwrap(),
        token_file: token_file.clone(),
    });
    let audit = config.server.audit_log.as_mut().unwrap();
    audit.path = fixture.path("journal/audit.jsonl");
    audit.lifecycle = Some(Box::new(AuditLifecycleConfig {
        max_segment_bytes: 8_704,
        max_age_seconds: 3_600,
        checkpoint_file: fixture.path("pins/current"),
        archive_directory: None,
        retain_seconds: None,
        key_history: Vec::new(),
    }));
    let config_path = "strict/gateaegis.toml";
    let config_bytes = toml::to_string_pretty(&config).unwrap();
    fixture.write(config_path, &config_bytes);
    let pin = fixture.cli(&["audit", "--config", config_path, "initialize"], 0);
    let pin = String::from_utf8(pin.stdout).unwrap();
    let check = ["check", "--config", config_path];
    let preflight = fixture.json(&[check.as_slice(), &flags].concat(), 0);
    assert_eq!(preflight["aegis_guard"]["verified"], identity);

    let revision_history = fixture.path("state/revisions.jsonl");
    let before = fs::read(&revision_history).unwrap();
    for (checkpoint, archive) in [
        ("state/managed-checkpoints/current", None),
        ("pins/current", Some(fixture.path("trust/archived-audit"))),
    ] {
        let mut overlapping = config.clone();
        let lifecycle = overlapping
            .server
            .audit_log
            .as_mut()
            .unwrap()
            .lifecycle
            .as_mut()
            .unwrap();
        lifecycle.checkpoint_file = fixture.path(checkpoint);
        lifecycle.archive_directory = archive;
        fixture.write(
            "overlapping.toml",
            toml::to_string_pretty(&overlapping).unwrap(),
        );
        let failed = fixture.json(
            &[
                &["check", "--config", "overlapping.toml", "--syntax-only"][..],
                &flags,
            ]
            .concat(),
            1,
        );
        assert_eq!(failed["error"], "config_validation");
    }
    assert_eq!(fs::read(revision_history).unwrap(), before);

    let mut weaker = config.clone();
    weaker.server.audit_log = None;
    let weaker = toml::to_string_pretty(&weaker).unwrap();
    fixture.write("weaker.toml", &weaker);
    let checked = fixture.json(
        &[&["check", "--config", "weaker.toml"][..], &flags].concat(),
        2,
    );
    assert!(
        checked["aegis_guard"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["code"] == "audit_log_required")
    );
    fixture.cli(
        &[&["run", "--config", "weaker.toml"][..], &flags].concat(),
        2,
    );

    let verified = VerifiedPolicy::load(
        &fixture.path(policy_path),
        &fixture.path("policy.sig"),
        TrustStore::new(fixture.path("trust")),
        RevisionState::new(fixture.path("state")),
    )
    .unwrap();
    let gateway = ServerBuilder::new(config)
        .with_config_path(fixture.path(config_path))
        .with_signed_aegis_policy(verified)
        .build_with_preflight()
        .unwrap()
        .0
        .start()
        .await
        .unwrap();
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: gateway.bound_admin().unwrap().local_addr.unwrap(),
        token_file,
    })
    .unwrap();
    let live = client.healthz().await.unwrap();
    assert_eq!(
        serde_json::to_value(&live.verified_policy).unwrap(),
        identity
    );
    let policy = live.verified_policy.clone().unwrap();
    let expected = PolicyPrecondition {
        identity: policy.clone(),
        instance: live.policy_instance.clone(),
    };
    let mut mismatch = expected.clone();
    mismatch.identity.revision += 1;
    let digest = config_digest(config_bytes.as_bytes());
    for _ in 0..12 {
        let refusal = client
            .reload_if_current_with_policy(live.generation, digest.clone(), mismatch.clone())
            .await;
        assert!(
            matches!(refusal, Err(gateaegis_core::Error::PolicyIdentityChanged { active_generation }) if active_generation == live.generation)
        );
    }
    fixture.write(config_path, &weaker);
    let refusal = client
        .reload_if_current_with_policy(live.generation, config_digest(weaker.as_bytes()), expected)
        .await;
    assert!(
        matches!(refusal, Err(gateaegis_core::Error::AdminPolicyRejected { active_generation }) if active_generation == live.generation)
    );
    assert_eq!(client.healthz().await.unwrap(), live);
    let token = fixture.jwt("test-team", AUDIENCE);
    assert_eq!(
        fixture.request(&gateway, true, Some(&token), "/", "").await,
        Some(StatusCode::OK)
    );
    fixture.write(config_path, config_bytes);
    gateway.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();

    let inspected = fixture.cli(&["audit", "--config", config_path, "inspect"], 0);
    let inspection: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(inspection["checkpoint_status"], "matched");
    assert_eq!(inspection["incomplete_intents"], 0);
    assert!(inspection["sealed_segments"].as_u64().unwrap() > 0);
    let checked = fixture.cli(
        &[
            "verify-audit",
            "--config",
            config_path,
            "--checkpoint",
            pin.trim(),
        ],
        0,
    );
    assert_eq!(
        String::from_utf8(checked.stdout).unwrap().trim(),
        inspection["head"]
    );

    let label = format!("{}@{}:{}", policy.id, policy.revision, policy.key_id);
    let mut audit_records = Vec::new();
    for entry in fs::read_dir(fixture.path("journal")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "jsonl") {
            let text = fs::read_to_string(path).unwrap();
            audit_records.extend(
                text.lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap()),
            );
        }
    }
    for reason in [
        "aegis_policy_passed",
        "aegis_policy_identity_changed",
        "aegis_policy_rejected",
    ] {
        assert!(
            audit_records.iter().any(|record| {
                record["record"]["reason"] == reason && record["record"]["target_id"] == label
            }),
            "missing audited {reason}"
        );
    }
    let security = fs::read_to_string(fixture.path("security.jsonl")).unwrap();
    assert!(security.contains("aegis_policy_identity_changed"));
    assert!(security.contains("aegis_policy_rejected"));
}
