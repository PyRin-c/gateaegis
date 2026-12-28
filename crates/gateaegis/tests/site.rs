//! Local site lifecycle tests using the real listener and exported identities.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "site/managed.rs"]
mod managed;
#[path = "site/qr.rs"]
mod qr;

use gateaegis_core::{config::Config, server::ServerBuilder};
use gateaegis_tls::{ClientIdentity, KeyAlgorithmClass, build_tcp_client_config};
use hmac::{KeyInit, Mac};
use pkcs8::{
    EncryptedPrivateKeyInfoOwned,
    der::{
        Decode, Encode,
        asn1::{ContextSpecific, OctetString},
    },
    pkcs5::EncryptionScheme,
};
use pkcs12::{AuthenticatedSafe, CertBag, Pfx, SafeBag, cms::encrypted_data::EncryptedData};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use std::{fs, net::SocketAddr, path::Path, process::Command, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

const PASS: &str = "test-only-ephemeral";
fn cli(base: &Path, args: &[&str], success: bool) {
    fs::write(base.join("ca-pass"), "local-test-CA-password").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(base)
        .args(["site", "--ca-password-file", "ca-pass"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.success(),
        success,
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(PASS));
}

fn client(dir: &Path, name: Option<&str>) -> TlsConnector {
    let identity = name.map(|name| {
        let bytes = fs::read(dir.join(name)).unwrap();
        let pfx = Pfx::from_der(&bytes).unwrap();
        let der = pfx.auth_safe.content.decode_as::<OctetString>().unwrap();
        let mac = pfx.mac_data.unwrap();
        let key = pkcs12::kdf::derive_key_utf8::<sha2::Sha256>(
            PASS,
            mac.mac_salt.as_bytes(),
            pkcs12::kdf::Pkcs12KeyType::Mac,
            mac.iterations,
            32,
        )
        .unwrap();
        let mut check = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
        check.update(der.as_bytes());
        check.verify_slice(mac.mac.digest.as_bytes()).unwrap();
        let safe = AuthenticatedSafe::from_der(der.as_bytes()).unwrap();
        assert_eq!(safe.len(), 2);
        let encrypted = safe[0]
            .content
            .decode_as::<EncryptedData>()
            .unwrap()
            .enc_content_info;
        let scheme =
            EncryptionScheme::from_der(&encrypted.content_enc_alg.to_der().unwrap()).unwrap();
        let cert_der = scheme
            .decrypt(PASS, encrypted.encrypted_content.unwrap().as_bytes())
            .unwrap();
        let certs = Vec::<SafeBag>::from_der(&cert_der).unwrap();
        assert_eq!(certs.len(), 1);
        let cert = ContextSpecific::<CertBag>::from_der(&certs[0].bag_value)
            .unwrap()
            .value
            .cert_value;
        let data = safe[1].content.decode_as::<OctetString>().unwrap();
        let bags = Vec::<SafeBag>::from_der(data.as_bytes()).unwrap();
        assert_eq!(bags.len(), 1);
        assert_eq!(bags[0].bag_attributes, certs[0].bag_attributes);
        let wrapped = ContextSpecific::<EncryptedPrivateKeyInfoOwned>::from_der(&bags[0].bag_value)
            .unwrap()
            .value;
        let private = wrapped.decrypt(PASS).unwrap();
        ClientIdentity {
            cert_chain: vec![CertificateDer::from(cert.as_bytes().to_vec())],
            private_key: PrivatePkcs8KeyDer::from(private.as_bytes().to_vec()).into(),
            key_algorithm: KeyAlgorithmClass::Ecdsa,
        }
    });
    let trust = CertificateDer::from(fs::read(dir.join("site/root.cer")).unwrap());
    let (cfg, _) = build_tcp_client_config(
        &gateaegis_tls::TlsPolicySpec::default(),
        &[trust],
        identity.as_ref(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    TlsConnector::from(Arc::new(cfg))
}
async fn get(
    addr: SocketAddr,
    tls: &TlsConnector,
    name: &'static str,
    host: &str,
) -> std::io::Result<String> {
    let mut sock = tls
        .connect(
            ServerName::try_from(name).unwrap(),
            TcpStream::connect(addr).await?,
        )
        .await?;
    sock.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut buf = [0; 4096];
    let n = sock.read(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf[..n]).to_string())
}

fn setup_site(dir: &Path) {
    fs::create_dir(dir.join("public")).unwrap();
    fs::write(dir.join("public/index.html"), "hello").unwrap();
    fs::write(dir.join("password"), PASS).unwrap();
    cli(
        dir,
        &[
            "create",
            "--dir",
            "site",
            "--root",
            "public",
            "--bind",
            "127.0.0.1:0",
            "--host",
            "127.0.0.1,home.test,::1",
            "--mtls",
        ],
        true,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let path = dir.join("site/gateaegis.toml");
    cli(
        dir,
        &[
            "client",
            "--dir",
            "site",
            "--name",
            "phone",
            "--password-file",
            "password",
            "--out",
            "public/phone.p12",
        ],
        false,
    );
    for name in ["phone", "tablet"] {
        cli(
            dir,
            &[
                "client",
                "--dir",
                "site",
                "--name",
                name,
                "--password-file",
                "password",
                "--out",
                &format!("{name}.p12"),
            ],
            true,
        );
    }
    let phone = client(dir, Some("phone.p12"));
    let tablet = client(dir, Some("tablet.p12"));
    let anonymous = client(dir, None);
    let server = ServerBuilder::new(Config::load_file(&path).unwrap())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let addr = server.bound_listeners()[0].local_addr;
    tokio::time::timeout(Duration::from_secs(30), async {
        for (name, host) in [
            ("127.0.0.1", "127.0.0.1"),
            ("home.test", "home.test"),
            ("::1", "[::1]"),
        ] {
            let result = get(addr, &phone, name, host).await.unwrap();
            assert!(result.starts_with("HTTP/1.1 200"), "{name}: {result}");
        }
        assert!(
            get(addr, &anonymous, "127.0.0.1", "127.0.0.1")
                .await
                .is_err()
        );
        assert!(get(addr, &phone, "wrong.test", "home.test").await.is_err());
        assert!(
            !get(addr, &phone, "127.0.0.1", "wrong.test")
                .await
                .unwrap()
                .contains("200 OK")
        );
        let old = fs::read(dir.join("site/server.pem")).unwrap();
        cli(dir, &["renew", "--dir", "site", "--if-due"], true);
        assert_eq!(old, fs::read(dir.join("site/server.pem")).unwrap());
        cli(dir, &["renew", "--dir", "site"], true);
        assert_ne!(old, fs::read(dir.join("site/server.pem")).unwrap());
        cli(dir, &["revoke", "--dir", "site", "--name", "phone"], true);
        server.reload_from_file(&path, true).await.unwrap();
        assert!(get(addr, &phone, "home.test", "home.test").await.is_err());
        assert!(
            get(addr, &tablet, "home.test", "home.test")
                .await
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
    })
    .await
    .unwrap();
    server.shutdown_gracefully().await.unwrap();
}

#[test]
fn independent_sites_reuse_only_the_server_root() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    cli(dir, &["init", "--dir", "ca"], true);
    cli(dir, &["init", "--dir", "ca"], false);
    for name in ["first", "second"] {
        let args = [
            "create",
            "--dir",
            name,
            "--ca",
            "ca",
            "--bind",
            "192.168.1.10:8443",
            "--upstream",
            "127.0.0.1:8080",
            "--mtls",
            "--owner",
            name,
        ];
        cli(dir, &args, true);
        cli(dir, &args, false);
        let cfg = Config::load_file(&dir.join(name).join("gateaegis.toml")).unwrap();
        assert_eq!(cfg.certificates[0].server_names, ["192.168.1.10"]);
        assert!(!cfg.listeners[0].strict_sni);
        assert!(
            cfg.listeners[0]
                .client_auth_trust_bundle
                .as_ref()
                .unwrap()
                .ends_with(format!("{name}/devices.pem"))
        );
    }
    let pair = |file: &str| ["first", "second"].map(|n| fs::read(dir.join(n).join(file)).unwrap());
    let roots = pair("root.cer");
    assert_eq!(roots[0], roots[1]);
    for file in ["devices.pem", "server.pem", "devices/issuer.key"] {
        let copies = pair(file);
        assert_ne!(copies[0], copies[1]);
    }
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("first/site.json")).unwrap()).unwrap();
    let generation = manifest["generation"].as_str().unwrap();
    for name in ["second", "first"] {
        cli(
            dir,
            &[
                "retire",
                "--dir",
                "first",
                "--owner",
                name,
                "--generation",
                generation,
            ],
            name == "first",
        );
    }
    assert!(!dir.join("first/gateaegis.toml").exists());
    cli(dir, &["renew", "--dir", "first", "--ca", "ca"], false);
    cli(dir, &["renew", "--dir", "second", "--ca", "ca"], true);
}

#[test]
fn private_paths_and_form_input() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    fs::create_dir(dir.join("public")).unwrap();
    cli(dir, &["wizard", "--out", "setup.html"], true);
    cli(
        dir,
        &[
            "create",
            "--dir",
            "public/private",
            "--bind",
            "127.0.0.1:443",
            "--root",
            "public",
        ],
        false,
    );
    for invalid in ["0.0.0.0", "*", "*.test.invalid", "invalid/host", "[:::]"] {
        cli(
            dir,
            &[
                "create",
                "--dir",
                "site",
                "--bind",
                "127.0.0.1:443",
                "--root",
                "public",
                "--host",
                invalid,
            ],
            false,
        );
        assert!(!dir.join("site").exists());
    }
    fs::write(dir.join("request.json"),r#"{"dir":"site","bind":"127.0.0.1:443","root":"public","host":["home.test"],"mtls":false}"#).unwrap();
    cli(dir, &["import", "--input", "request.json"], true);
    let cfg = Config::load_file(&dir.join("site/gateaegis.toml")).unwrap();
    assert!(cfg.listeners[0].strict_sni);
    assert!(cfg.listeners[0].client_auth_trust_bundle.is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in ["site/ca/issuer.key", "site/server.pem"] {
            assert_eq!(
                fs::metadata(dir.join(path)).unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }
}

#[test]
fn encrypted_issuers_work_after_disconnecting_the_separately_locked_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("root-pass"), "test-offline-passphrase").unwrap();
    fs::write(dir.join("password"), PASS).unwrap();
    cli(
        dir,
        &[
            "create",
            "--dir",
            "app",
            "--offline-dir",
            "external",
            "--root-password-file",
            "root-pass",
            "--bind",
            "127.0.0.1:0",
            "--upstream",
            "127.0.0.1:8080",
            "--mtls",
        ],
        true,
    );
    assert!(!dir.join("app/ca/root.key").exists());
    assert!(!dir.join("app/devices/root.key").exists());
    for path in [
        "external/sites/root.key",
        "external/devices/root.key",
        "app/ca/issuer.key",
        "app/devices/issuer.key",
    ] {
        let bytes = fs::read(dir.join(path)).unwrap();
        let encrypted = EncryptedPrivateKeyInfoOwned::from_der(&bytes).unwrap();
        let offline = path.starts_with("external");
        let expected = if offline {
            "test-offline-passphrase"
        } else {
            "local-test-CA-password"
        };
        let wrong = if offline {
            "local-test-CA-password"
        } else {
            "test-offline-passphrase"
        };
        assert!(encrypted.decrypt(wrong).is_err());
        assert!(encrypted.decrypt(expected).is_ok());
    }
    fs::rename(dir.join("external"), dir.join("detached")).unwrap();
    cli(dir, &["renew", "--dir", "app"], true);
    cli(
        dir,
        &[
            "client",
            "--dir",
            "app",
            "--name",
            "first",
            "--out",
            "first.p12",
            "--password-file",
            "password",
        ],
        true,
    );
    cli(dir, &["revoke", "--dir", "app", "--name", "first"], true);
    cli(
        dir,
        &[
            "client",
            "--dir",
            "app",
            "--name",
            "other",
            "--out",
            "other.p12",
            "--password-file",
            "ca-pass",
        ],
        false,
    );
    let pem = fs::read_to_string(dir.join("app/server.pem")).unwrap();
    assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 2);
    let out = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(dir)
        .args([
            "site",
            "renew",
            "--dir",
            "app",
            "--ca-password-file",
            "root-pass",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read_to_string(dir.join("app/server.pem")).unwrap(), pem);
}

#[test]
fn legacy_ca_protection_keeps_the_same_trust() {
    use gateaegis_core::acme::local::{Authority, Purpose};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let site = dir.join("site");
    fs::rename(site.join("ca"), site.join("unused-ca")).unwrap();
    fs::create_dir(site.join("ca")).unwrap();
    let id = Authority::create(Purpose::Server).unwrap();
    fs::write(site.join("ca/root.key"), &*id.key).unwrap();
    fs::write(site.join("ca/root.cer"), &id.certificate).unwrap();
    fs::write(site.join("root.cer"), &id.certificate).unwrap();
    let mut json: serde_json::Value =
        serde_json::from_slice(&fs::read(site.join("site.json")).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("issuer");
    json["fingerprint"] =
        hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(&id.certificate)).into();
    fs::write(site.join("site.json"), serde_json::to_vec(&json).unwrap()).unwrap();
    cli(dir, &["renew", "--dir", "site"], true);
    cli(dir, &["protect", "--dir", "site"], true);
    let encrypted = fs::read(site.join("ca/root.key")).unwrap();
    let key = EncryptedPrivateKeyInfoOwned::from_der(&encrypted).unwrap();
    assert_eq!(
        key.decrypt("local-test-CA-password").unwrap().as_bytes(),
        &*id.key
    );
    cli(dir, &["protect", "--dir", "site"], true);
    assert_eq!(encrypted, fs::read(site.join("ca/root.key")).unwrap());
    cli(dir, &["renew", "--dir", "site"], true);
    assert_eq!(fs::read(site.join("root.cer")).unwrap(), id.certificate);
}
