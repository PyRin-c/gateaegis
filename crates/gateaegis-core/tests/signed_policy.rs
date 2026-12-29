//! Signed startup, signed bytes, revision discipline, and key lifecycle.

#![allow(clippy::expect_used)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use gateaegis_core::admin::config_digest;
use gateaegis_core::signed_policy::{
    PolicyIdentity, RevisionState, SignedPolicyError, TrustStore, VerifiedPolicy, generate_keypair,
    sign_file,
};
use gateaegis_core::{Config, Error, ServerBuilder};
use serde_json::Value;

const POLICY: &str = "version=1\nmode=\"observe\"\nrequire_security_log=true\n";
const CONFIG: &str = r#"
[[listeners]]
id = "loopback"
protocol = "http"
bind = "127.0.0.1:0"
[[routes]]
listener = "loopback"
host = "*"
path_prefix = "/"
[routes.action]
type = "fixed_response"
status = 200
body = "safe"
content_type = "text/plain"
"#;

struct Fixture {
    dir: tempfile::TempDir,
    trust: TrustStore,
    state: RevisionState,
    policy: PathBuf,
    secret: PathBuf,
    public: PathBuf,
    key_id: String,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        let trust = TrustStore::new(root.join("trust"));
        let state = RevisionState::new(root.join("state"));
        fs::create_dir(root.join("trust")).expect("trust dir");
        fs::create_dir(root.join("state")).expect("state dir");
        trust.initialize().expect("trust");
        state.initialize("edge".into()).expect("state");
        let policy = root.join("policy.toml");
        fs::write(&policy, POLICY).expect("policy");
        let secret = root.join("private");
        let public = root.join("public");
        let key_id = generate_keypair(&secret, &public).expect("keypair");
        assert_eq!(trust.add(&public).expect("enroll").key_id, key_id);
        Self {
            dir,
            trust,
            state,
            policy,
            secret,
            public,
            key_id,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn sign(&self, key: &Path, name: &str, revision: u64) -> (PathBuf, PolicyIdentity) {
        let sig = self.path(name);
        let id = sign_file(&self.policy, key, &sig, "edge".into(), revision).expect("sign");
        (sig, id)
    }

    fn verify(&self, sig: &Path) -> Result<VerifiedPolicy, SignedPolicyError> {
        VerifiedPolicy::load(&self.policy, sig, self.trust.clone(), self.state.clone())
    }

    fn history(&self) -> Vec<u8> {
        fs::read(self.path("state/revisions.jsonl")).expect("state")
    }
}

fn reject<T>(result: Result<T, SignedPolicyError>, code: &str) {
    assert_eq!(result.err().expect("must reject").code, code);
}

#[test]
fn signatures_bind_raw_policy_identity_revision_and_key() {
    let fixture = Fixture::new();
    let (signature, identity) = fixture.sign(&fixture.secret, "signature.json", 12);
    let history = fixture.history();
    let verified = fixture.verify(&signature).expect("verified");
    assert_eq!(verified.identity(), &identity);
    assert_eq!(identity.sha256, config_digest(POLICY.as_bytes()));
    assert_eq!(identity.key_id, fixture.key_id);
    assert_eq!(fixture.history(), history);

    let original = fs::read(&signature).expect("envelope");
    for (field, new, expected) in [
        ("id", Value::from("another"), "policy_signature_invalid"),
        ("revision", Value::from(13), "policy_signature_invalid"),
        (
            "key_id",
            Value::from("0".repeat(64)),
            "policy_signature_untrusted_key",
        ),
        (
            "sha256",
            Value::from("0".repeat(64)),
            "policy_signature_invalid",
        ),
    ] {
        let mut envelope: Value = serde_json::from_slice(&original).expect("envelope");
        envelope["policy"][field] = new;
        fs::write(
            &signature,
            serde_json::to_vec(&envelope).expect("serialize"),
        )
        .expect("tamper");
        reject(fixture.verify(&signature), expected);
    }
    let mut envelope: Value = serde_json::from_slice(&original).expect("envelope");
    envelope["signature"] = Value::from("0".repeat(128));
    fs::write(
        &signature,
        serde_json::to_vec(&envelope).expect("serialize"),
    )
    .expect("tamper");
    reject(fixture.verify(&signature), "policy_signature_invalid");
    fs::write(&signature, &original).expect("restore");
    fs::write(&fixture.policy, format!("{POLICY}# byte change\n")).expect("tamper");
    reject(
        fixture.verify(&signature),
        "policy_signature_content_mismatch",
    );
    fs::write(&fixture.policy, POLICY).expect("restore");
    assert!(fixture.verify(&signature).is_ok());
    assert_eq!(fixture.history(), history);
}

#[test]
fn malformed_untrusted_and_wrong_stream_inputs_fail_closed() {
    let fixture = Fixture::new();
    let (signature, _) = fixture.sign(&fixture.secret, "signature.json", 1);
    let public2 = fixture.path("public2");
    let secret2 = fixture.path("private2");
    generate_keypair(&secret2, &public2).expect("another key");
    let (untrusted, _) = fixture.sign(&secret2, "unknown.json", 1);
    reject(fixture.verify(&untrusted), "policy_signature_untrusted_key");
    let unknown_stream = fixture.path("another.json");
    sign_file(
        &fixture.policy,
        &fixture.secret,
        &unknown_stream,
        "another".into(),
        1,
    )
    .expect("sign");
    reject(fixture.verify(&unknown_stream), "policy_state_id_mismatch");
    reject(
        fixture.verify(&fixture.path("missing")),
        "policy_signature_unreadable",
    );
    let original = fs::read(&signature).expect("original");
    let original_text = String::from_utf8(original.clone()).expect("utf8");
    for bytes in [
        b"{".to_vec(),
        format!("{{\"version\":1,{}", &original_text[1..]).into_bytes(),
        format!("{{\"unexpected\":1,{}", &original_text[1..]).into_bytes(),
    ] {
        fs::write(&signature, bytes).expect("malformed");
        reject(
            fixture.verify(&signature),
            "policy_signature_invalid_document",
        );
    }
    fs::write(&signature, vec![b' '; 2049]).expect("oversize signature");
    reject(fixture.verify(&signature), "policy_signature_unreadable");
    fs::write(&signature, original).expect("restore");
    fs::write(&fixture.policy, vec![b' '; 65537]).expect("oversize toml");
    reject(fixture.verify(&signature), "policy_too_large");
    fs::write(&fixture.policy, POLICY).expect("restore");
    fs::write(fixture.path("trust/keys.jsonl"), b"{\"version\":1}\n{").expect("torn key update");
    reject(fixture.verify(&signature), "policy_trust_invalid_document");
}

#[test]
fn a_valid_signature_cannot_enable_an_invalid_policy_document() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::fmt::Write as _;
    use zeroize::Zeroizing;

    let fixture = Fixture::new();
    let start = fixture.history();
    let invalid = b"version=1\nmode='observe'\nunknown_policy_setting=true\n";
    fs::write(&fixture.policy, invalid).expect("policy");
    let seed = Zeroizing::new(fs::read(&fixture.secret).expect("fixture key"));
    let signing = SigningKey::from_bytes(seed.as_slice().try_into().expect("seed length"));
    let digest = config_digest(invalid);
    let mut message = b"gateaegis:aegis-guard:ed25519:v1\0edge\0".to_vec();
    message.extend_from_slice(&9_u64.to_be_bytes());
    message.extend_from_slice(fixture.key_id.as_bytes());
    message.extend_from_slice(digest.as_bytes());
    let mut signature = String::new();
    for byte in signing.sign(&message).to_bytes() {
        write!(signature, "{byte:02x}").expect("encode");
    }
    let envelope = serde_json::json!({
        "version": 1,
        "policy": {"id":"edge","revision":9,"key_id":fixture.key_id,"sha256":digest},
        "signature": signature,
    });
    let path = fixture.path("invalid.json");
    fs::write(&path, serde_json::to_vec(&envelope).expect("envelope")).expect("write envelope");
    let error = fixture.verify(&path).err().expect("must reject");
    assert_eq!(error.code, "policy_invalid_toml_or_schema");
    assert_eq!(error.verified.expect("valid signature").revision, 9);
    assert_eq!(fixture.history(), start);
}

#[tokio::test]
async fn signed_revision_restarts_replays_conflicts_and_exclusive_activation() {
    let fixture = Fixture::new();
    let (one, _) = fixture.sign(&fixture.secret, "one.json", 1);
    let premature = fixture.verify(&one).expect("valid before activation");
    let (two, _) = fixture.sign(&fixture.secret, "two.json", 2);
    let config = || Config::from_toml_str(CONFIG).expect("config");
    let initial = fixture.history();
    let server = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&two).expect("v2"))
        .build()
        .expect("prepare");
    assert_eq!(fixture.history(), initial);
    let running = server.start().await.expect("start");
    assert_eq!(running.current_generation(), 1);
    let committed = fixture.history();
    assert_ne!(committed, initial);

    let concurrent = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&two).expect("inspect live revision"))
        .build()
        .expect("prepare concurrent")
        .start()
        .await;
    assert_eq!(
        concurrent.err().expect("concurrent blocked").log_code(),
        "policy_state_lock_unavailable"
    );
    running.shutdown_gracefully().await.expect("shutdown");

    let stale = ServerBuilder::new(config())
        .with_signed_aegis_policy(premature)
        .build()
        .expect("prepare stale snapshot")
        .start()
        .await;
    assert_eq!(
        stale.err().expect("stale blocked").log_code(),
        "policy_state_stale_revision"
    );
    reject(fixture.verify(&one), "policy_state_stale_revision");
    let restarted = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&two).expect("identical revision"))
        .build()
        .expect("prepare restart")
        .start()
        .await
        .expect("restart");
    restarted.shutdown_gracefully().await.expect("shutdown");
    assert_eq!(fixture.history(), committed);

    fs::write(&fixture.policy, format!("{POLICY}# different\n")).expect("different policy");
    let (conflict, _) = fixture.sign(&fixture.secret, "conflict.json", 2);
    reject(fixture.verify(&conflict), "policy_state_revision_conflict");
    assert_eq!(fixture.history(), committed);
}

#[tokio::test]
async fn failed_preparation_and_state_writes_do_not_activate_a_policy() {
    let fixture = Fixture::new();
    let (signature, _) = fixture.sign(&fixture.secret, "signature.json", 7);
    let initial = fixture.history();
    let occupied = TcpListener::bind("127.0.0.1:0").expect("port");
    let config = format!(
        "{CONFIG}\n[admin]\ntype='loopback_token'\nbind='{}'\ntoken_file='{}'\n",
        occupied.local_addr().expect("address"),
        fixture.path("unused-token").display()
    );
    let startup = ServerBuilder::new(Config::from_toml_str(&config).expect("config"))
        .with_signed_aegis_policy(fixture.verify(&signature).expect("verified"))
        .build()
        .expect("prepare")
        .start()
        .await;
    assert!(matches!(startup, Err(Error::Io { .. })));
    assert_eq!(fixture.history(), initial);

    let state_path = fixture.path("state/revisions.jsonl");
    let writable = state_path.metadata().expect("metadata").permissions();
    let mut readonly = writable.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&state_path, readonly).expect("restrict journal");
    let startup = ServerBuilder::new(Config::from_toml_str(CONFIG).expect("config"))
        .with_signed_aegis_policy(fixture.verify(&signature).expect("verified"))
        .build()
        .expect("prepare")
        .start()
        .await;
    fs::set_permissions(&state_path, writable).expect("restore journal access");
    assert_eq!(
        startup.err().expect("must fail startup").log_code(),
        "policy_state_write_failed"
    );
    assert_eq!(fixture.history(), initial);

    let mut file = OpenOptions::new()
        .append(true)
        .open(&state_path)
        .expect("append");
    file.write_all(b"{\"revision\":7").expect("torn entry");
    file.sync_all().expect("sync");
    reject(fixture.verify(&signature), "policy_state_invalid_document");
    fs::remove_file(&state_path).expect("remove corrupt state");
    reject(fixture.verify(&signature), "policy_state_unreadable");
    assert!(
        fixture.state.initialize("edge".into()).is_err(),
        "existing lock prevents reinitialization"
    );
}

#[tokio::test]
async fn key_rotation_revocation_and_forward_rollback_keep_revision_floor() {
    let fixture = Fixture::new();
    let config = || Config::from_toml_str(CONFIG).expect("config");
    let (first, _) = fixture.sign(&fixture.secret, "first.json", 1);
    let one = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&first).expect("first"))
        .build()
        .expect("prepare")
        .start()
        .await
        .expect("start");
    one.shutdown_gracefully().await.expect("shutdown");

    let public2 = fixture.path("new-public");
    let secret2 = fixture.path("new-private");
    let next_key = generate_keypair(&secret2, &public2).expect("new key");
    fixture
        .trust
        .add(&public2)
        .expect("register new key before revocation");
    let (same_revision, _) = fixture.sign(&secret2, "wrong-rotation.json", 1);
    reject(
        fixture.verify(&same_revision),
        "policy_state_revision_conflict",
    );

    fs::write(&fixture.policy, format!("{POLICY}# new approved content\n")).expect("update");
    let (update, _) = fixture.sign(&secret2, "rotated.json", 2);
    let next = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&update).expect("migration"))
        .build()
        .expect("prepare")
        .start()
        .await
        .expect("start");
    fixture
        .trust
        .revoke(&fixture.key_id)
        .expect("revoke previous key");
    assert!(
        fixture
            .trust
            .revoke(&fixture.key_id)
            .expect("idempotent")
            .revoked
    );
    assert!(
        fixture.trust.add(&fixture.public).is_err(),
        "revoked keys stay revoked"
    );
    assert_eq!(
        next.reload_config(config(), false)
            .await
            .expect("running policy fixed")
            .generation,
        2
    );
    next.shutdown_gracefully().await.expect("shutdown");

    fs::write(&fixture.policy, POLICY).expect("restore approved bytes");
    reject(fixture.verify(&first), "policy_signature_revoked_key");
    let (rollback, identity) = fixture.sign(&secret2, "rollback.json", 3);
    assert_eq!(identity.key_id, next_key);
    let active = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&rollback).expect("forward rollback"))
        .build()
        .expect("prepare")
        .start()
        .await
        .expect("start");
    active.shutdown_gracefully().await.expect("shutdown");
    fs::write(&fixture.policy, format!("{POLICY}# new approved content\n")).expect("v2 bytes");
    reject(fixture.verify(&update), "policy_state_stale_revision");

    let already_verified = {
        fs::write(&fixture.policy, POLICY).expect("rollback bytes");
        fixture
            .verify(&rollback)
            .expect("verified before key compromise")
    };
    fixture
        .trust
        .revoke(&next_key)
        .expect("revoke compromised current key");
    let start = ServerBuilder::new(config())
        .with_signed_aegis_policy(already_verified)
        .build()
        .expect("prepare")
        .start()
        .await;
    assert_eq!(
        start.err().expect("recheck trust at activation").log_code(),
        "policy_signature_revoked_key"
    );
    let recovery_key = fixture.path("recovery-private");
    let recovery_public = fixture.path("recovery-public");
    generate_keypair(&recovery_key, &recovery_public).expect("fresh key");
    fixture
        .trust
        .add(&recovery_public)
        .expect("register recovery key");
    let (recovered, _) = fixture.sign(&recovery_key, "recovery.json", 4);
    let server = ServerBuilder::new(config())
        .with_signed_aegis_policy(fixture.verify(&recovered).expect("recovery"))
        .build()
        .expect("prepare")
        .start()
        .await
        .expect("start");
    server.shutdown_gracefully().await.expect("shutdown");
}
