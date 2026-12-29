//! Fleet's signed-policy preconditions against an actual loopback Admin API.

#![allow(clippy::expect_used)]

use std::net::TcpListener;

use gateaegis_core::server::{ServerBuilder, ServerHandle};
use gateaegis_core::signed_policy::{
    RevisionState, TrustStore, VerifiedPolicy, generate_keypair, sign_file,
};

use super::*;

struct NodeFixture {
    _dir: tempfile::TempDir,
    agent: Agent,
    config: String,
    trust: TrustStore,
    state: RevisionState,
    policy: PathBuf,
    signature: PathBuf,
    identity: PolicyIdentity,
    audit: PathBuf,
}

impl NodeFixture {
    fn new() -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let trust = TrustStore::new(root.join("trust"));
        let state = RevisionState::new(root.join("protected-state"));
        fs::create_dir(root.join("trust"))?;
        fs::create_dir(root.join("protected-state"))?;
        trust.initialize().map_err(io::Error::other)?;
        state.initialize("edge".into()).map_err(io::Error::other)?;
        let private = root.join("private");
        let public = root.join("public");
        // Separate fixture-generated key files for the signature and the audit MAC.
        generate_keypair(&private, &public).map_err(io::Error::other)?;
        trust.add(&public).map_err(io::Error::other)?;
        let audit_key = root.join("audit-key");
        let audit = root.join("audit.jsonl");
        generate_keypair(&audit_key, &root.join("unused-public")).map_err(io::Error::other)?;
        let policy = root.join("policy.toml");
        let signature = root.join("signature.json");
        fs::write(
            &policy,
            "version=1\nmode='observe'\nrequire_audit_log=true\n",
        )?;
        let identity =
            sign_file(&policy, &private, &signature, "edge".into(), 8).map_err(io::Error::other)?;

        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let config = format!(
            r"
[server.audit_log]
path = '{}'
key_file = '{}'
[admin]
type = 'loopback_token'
bind = '127.0.0.1:{port}'
token_file = '{}'
[[listeners]]
id = 'local'
protocol = 'http'
bind = '127.0.0.1:0'
[[routes]]
listener = 'local'
host = '*'
path_prefix = '/'
[routes.action]
type = 'fixed_response'
status = 200
body = 'original'
content_type = 'text/plain'
",
            audit.display(),
            audit_key.display(),
            root.join("token").display()
        );
        let cfg = root.join("node.toml");
        fs::write(&cfg, &config)?;
        let agent = Agent {
            store: root.to_owned(),
            node: "edge".into(),
            cfg,
            journal: root.join("fleet-state"),
            backup: root.join("fleet-backup"),
            probe: None,
            healthy_seconds: 0,
        };
        Ok(Self {
            _dir: dir,
            agent,
            config,
            trust,
            state,
            policy,
            signature,
            identity,
            audit,
        })
    }

    async fn start(&self) -> io::Result<ServerHandle> {
        let policy = VerifiedPolicy::load(
            &self.policy,
            &self.signature,
            self.trust.clone(),
            self.state.clone(),
        )
        .map_err(io::Error::other)?;
        ServerBuilder::new(parse(self.config.as_bytes())?)
            .with_config_path(&self.agent.cfg)
            .with_signed_aegis_policy(policy)
            .build()
            .map_err(io::Error::other)?
            .start()
            .await
            .map_err(io::Error::other)
    }

    fn target(&self, revision: u64, expected_policy: PolicyIdentity) -> io::Result<Target> {
        let candidate = self.config.replace("original", "candidate-fixture-marker");
        let path = payload(&self.agent.store, revision, &self.agent.node);
        fs::create_dir(path.parent().expect("payload dir"))?;
        fs::write(&path, &candidate)?;
        let target = Target::new(revision, false, candidate.as_bytes(), Some(expected_policy));
        assert_ne!(
            target.sha256,
            digest(candidate.as_bytes()),
            "legacy watchers must reject a pinned target"
        );
        Ok(target)
    }
}

#[tokio::test]
async fn signed_fleet_refusal_restores_disk_and_reports_active_policy() -> io::Result<()> {
    let fixture = NodeFixture::new()?;
    let server = fixture.start().await?;
    let client = Agent::client(fixture.config.as_bytes())?;
    let original = active(&client).await?;
    assert_eq!(
        original.policy.as_ref().expect("signed status").identity,
        fixture.identity
    );

    let mut expected = fixture.identity.clone();
    expected.revision += 1;
    let target = fixture.target(1, expected)?;
    save(&desired(&fixture.agent.store, &fixture.agent.node), &target)?;
    let err = fixture
        .agent
        .sync(true)
        .await
        .expect_err("reject unexpected policy");
    assert!(matches!(
        err.get_ref()
            .and_then(|cause| cause.downcast_ref::<Refusal>()),
        Some(Refusal::PolicyIdentity)
    ));
    assert_eq!(active(&client).await?, original);
    assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
    let receipt: Receipt = load(&ack(&fixture.agent.store, &fixture.agent.node))?;
    assert_eq!(
        receipt.reason.as_deref(),
        Some("aegis_policy_identity_changed")
    );
    assert_eq!(receipt.verified_policy, Some(fixture.identity.clone()));
    assert_eq!(receipt.observed_generation, Some(original.generation));
    assert!(!receipt.ok);

    let target = fixture.target(2, fixture.identity.clone())?;
    assert_eq!(
        fixture.agent.reconcile(&target).await?,
        original.generation + 1
    );
    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;
    let journal = fs::read_to_string(&fixture.audit)?;
    assert!(!journal.contains("candidate-fixture-marker"));
    let target_id = format!("edge@8:{}", fixture.identity.key_id);
    let denied = journal
        .lines()
        .filter_map(|row| serde_json::from_str::<serde_json::Value>(row).ok())
        .any(|row| {
            row["record"]["reason"] == "aegis_policy_identity_changed"
                && row["record"]["generation"] == original.generation
                && row["record"]["target_id"] == target_id
        });
    assert!(denied);
    Ok(())
}

#[tokio::test]
async fn signed_fleet_does_not_resume_an_ambiguous_switch_after_restart() -> io::Result<()> {
    let fixture = NodeFixture::new()?;
    let server = fixture.start().await?;
    let client = Agent::client(fixture.config.as_bytes())?;
    let original = active(&client).await?;
    let target = fixture.target(1, fixture.identity.clone())?;
    let journal = Journal {
        target: target.clone(),
        previous_sha256: digest(fixture.config.as_bytes()),
        generation: original.generation,
        result: None,
        policy: original.policy.clone(),
        refusal: None,
    };
    atomic(&fixture.agent.backup, fixture.config.as_bytes())?;
    save(&fixture.agent.journal, &journal)?;
    let bytes = read(&payload(&fixture.agent.store, 1, &fixture.agent.node))?;
    atomic(&fixture.agent.cfg, &bytes)?;
    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;

    let server = fixture.start().await?;
    let current = active(&client).await?;
    assert_eq!(current.generation, original.generation);
    assert_ne!(current.policy, original.policy);
    assert!(matches!(
        client
            .reload_if_current_with_policy(
                current.generation,
                digest(&bytes),
                original.policy.expect("first signed instance"),
            )
            .await,
        Err(gateaegis_core::Error::PolicyIdentityChanged { .. })
    ));
    assert!(fixture.agent.reconcile(&target).await.is_err());
    assert_eq!(read(&fixture.agent.cfg)?, bytes);
    assert_eq!(active(&client).await?, current);
    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;
    Ok(())
}
