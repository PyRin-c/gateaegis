//! Fleet's signed-policy preconditions against an actual loopback Admin API.

#![allow(clippy::expect_used)]

use std::net::TcpListener;

use gateaegis_core::audit_log;
use gateaegis_core::server::{ServerBuilder, ServerHandle};
use gateaegis_core::signed_policy::{
    RevisionState, TrustStore, VerifiedPolicy, generate_keypair, sign_file,
};
use tokio::io::AsyncWriteExt;

use super::*;

struct NodeFixture {
    dir: tempfile::TempDir,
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
    fn new(node: &str, store: Option<&Path>) -> io::Result<Self> {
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
            store: store.unwrap_or(root).to_owned(),
            node: node.into(),
            cfg,
            journal: root.join("fleet-state"),
            backup: root.join("fleet-backup"),
            probe: None,
            healthy_seconds: 0,
            allow_legacy_server: false,
        };
        Ok(Self {
            dir,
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

    fn enable_managed_audit(&mut self) -> io::Result<PathBuf> {
        let root = self.dir.path();
        let journal_dir = root.join("audit");
        let checkpoint_dir = root.join("checkpoints");
        for dir in [&journal_dir, &checkpoint_dir] {
            super::audit_tests::restricted_dir(dir)?;
        }
        let checkpoint = checkpoint_dir.join("head");
        let journal = journal_dir.join("audit.jsonl");
        self.config = self
            .config
            .replace(
                &format!("path = '{}'", self.audit.display()),
                &format!("path = '{}'", journal.display()),
            )
            .replace(
                "[admin]",
                &format!(
                    "[server.audit_log.lifecycle]\nmax_segment_bytes = 16384\n\
                     max_age_seconds = 3600\ncheckpoint_file = '{}'\n[admin]",
                    checkpoint.display(),
                ),
            );
        self.audit = journal;
        let config = parse(self.config.as_bytes())?;
        audit_log::initialize(
            config.server.audit_log.as_ref().expect("audit config"),
            None,
        )?;
        fs::write(&self.agent.cfg, &self.config)?;
        Ok(checkpoint)
    }

    async fn start(&self) -> io::Result<ServerHandle> {
        let policy = VerifiedPolicy::load(
            &self.policy,
            &self.signature,
            self.trust.clone(),
            self.state.clone(),
        )
        .map_err(io::Error::other)?;
        ServerBuilder::from_config_file(&self.agent.cfg)
            .map_err(io::Error::other)?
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
    let fixture = NodeFixture::new("edge", None)?;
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
    assert!(
        !fixture.agent.journal.exists(),
        "known mismatch is refused before staging"
    );
    assert_staged_refusal_restores(&fixture, &client, &original, &target).await?;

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

async fn assert_staged_refusal_restores(
    fixture: &NodeFixture,
    client: &AdminClient,
    original: &Live,
    target: &Target,
) -> io::Result<()> {
    let candidate = read(&payload(&fixture.agent.store, 1, &fixture.agent.node))?;
    atomic(&fixture.agent.cfg, &candidate)?;
    let expected = PolicyPrecondition {
        identity: target.expected_policy.clone().expect("pinned target"),
        instance: original.policy.as_ref().expect("signed").instance.clone(),
    };
    assert!(matches!(
        client
            .reload_if_current_with_policy(original.generation, digest(&candidate), expected)
            .await,
        Err(gateaegis_core::Error::PolicyIdentityChanged { .. })
    ));
    fixture
        .agent
        .restore_rejected_candidate(
            client,
            original,
            original.generation,
            target.config_digest()?,
            fixture.config.as_bytes(),
        )
        .await?;
    assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
    assert_eq!(&active(client).await?, original);
    Ok(())
}

#[tokio::test]
async fn signed_fleet_audit_refusal_preserves_config_and_generation() -> io::Result<()> {
    let mut fixture = NodeFixture::new("edge", None)?;
    let checkpoint = fixture.enable_managed_audit()?;
    let server = fixture.start().await?;
    let client = Agent::client(fixture.config.as_bytes())?;
    let original = active(&client).await?;
    assert_eq!(
        original.policy.as_ref().expect("signed status").identity,
        fixture.identity,
    );
    fs::rename(&checkpoint, checkpoint.with_file_name("saved-head"))?;
    fs::create_dir(&checkpoint)?;

    let mut mismatched = fixture.identity.clone();
    mismatched.revision += 1;
    for (revision, expected) in [(1, mismatched), (2, fixture.identity.clone())] {
        let staged = expected == fixture.identity;
        let target = fixture.target(revision, expected)?;
        save(&desired(&fixture.agent.store, &fixture.agent.node), &target)?;
        let failure = fixture.agent.sync(true).await.expect_err("audit refusal");
        assert!(matches!(
            failure
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<Refusal>()),
            Some(Refusal::AuditUnavailable)
        ));
        assert_eq!(fs::read(&fixture.agent.cfg)?, fixture.config.as_bytes());
        assert_eq!(active(&client).await?, original);
        assert_eq!(server.current_generation(), original.generation);
        let receipt: Receipt = load(&ack(&fixture.agent.store, &fixture.agent.node))?;
        assert_eq!(receipt.target, target);
        assert!(!receipt.ok);
        assert_eq!(receipt.generation, None);
        assert_eq!(receipt.reason.as_deref(), Some("audit_unavailable"));
        assert_eq!(receipt.verified_policy, Some(fixture.identity.clone()));
        assert_eq!(receipt.observed_generation, Some(original.generation));
        if staged {
            let journal: Journal = load(&fixture.agent.journal)?;
            assert_eq!(journal.target, target);
            assert_eq!(journal.result, Some(false));
            assert!(matches!(journal.refusal, Some(Refusal::AuditUnavailable)));
            assert_eq!(journal.generation, original.generation);
            assert_eq!(journal.policy, original.policy);
            assert_eq!(fs::read(&fixture.agent.backup)?, fixture.config.as_bytes());
        } else {
            assert!(!fixture.agent.journal.exists(), "pre-staging refusal");
            assert!(!fixture.agent.backup.exists(), "pre-staging refusal");
        }
    }
    server.shutdown_gracefully().await.map_err(io::Error::other)
}

#[tokio::test]
async fn settled_signed_release_survives_restart_and_planned_rotation() -> io::Result<()> {
    let mut fixture = NodeFixture::new("edge", None)?;
    let server = fixture.start().await?;
    let wanted = desired(&fixture.agent.store, &fixture.agent.node);
    let ack_path = ack(&fixture.agent.store, &fixture.agent.node);
    let target = fixture.target(1, fixture.identity.clone())?;
    save(&wanted, &target)?;
    fixture.agent.sync(true).await?;
    let deployed: Journal = load(&fixture.agent.journal)?;
    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;

    // A fresh watcher invocation reads the existing journal and acknowledges
    // the same bytes under a fresh signed server instance.
    let server = fixture.start().await?;
    fixture.agent.sync(true).await?;
    let receipt: Receipt = load(&ack_path)?;
    assert!(receipt.ok);
    assert_eq!(receipt.observed_generation, Some(1));
    let rebound: Journal = load(&fixture.agent.journal)?;
    let client = Agent::client(fixture.config.as_bytes())?;
    assert_eq!(rebound.policy, active(&client).await?.policy);
    assert_ne!(rebound.policy, deployed.policy);
    assert_eq!(rebound.generation, 1);
    let rollback = Target {
        rollback: true,
        ..target
    };
    save(&wanted, &rollback)?;
    fixture.agent.sync(true).await?;
    assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
    let prior = fixture.target(2, fixture.identity.clone())?;
    save(&wanted, &prior)?;
    fixture.agent.sync(true).await?;
    let previous_key = fixture.identity.key_id.clone();
    let prior_journal = read(&fixture.agent.journal)?;
    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;

    let private = fixture.agent.store.join("rotated-private");
    let public = fixture.agent.store.join("rotated-public");
    generate_keypair(&private, &public).map_err(io::Error::other)?;
    fixture.trust.add(&public).map_err(io::Error::other)?;
    fixture.signature = fixture.agent.store.join("rotated.sig");
    fixture.identity = sign_file(
        &fixture.policy,
        &private,
        &fixture.signature,
        "edge".into(),
        9,
    )
    .map_err(io::Error::other)?;
    assert_ne!(fixture.identity.key_id, previous_key);
    let server = fixture.start().await?;
    fixture.agent.sync(true).await?;
    let receipt: Receipt = load(&ack_path)?;
    assert!(receipt.ok);
    assert_eq!(receipt.target, prior);
    assert_eq!(receipt.verified_policy, Some(fixture.identity.clone()));
    assert_eq!(read(&fixture.agent.journal)?, prior_journal);
    let next = fixture.target(3, fixture.identity.clone())?;
    save(&wanted, &next)?;
    fixture.agent.sync(true).await?;
    let receipt: Receipt = load(&ack_path)?;
    assert!(receipt.ok);
    assert_eq!(receipt.target, next);
    server.shutdown_gracefully().await.map_err(io::Error::other)
}

#[tokio::test]
async fn settled_signed_reobservation_does_not_authorize_rollback() -> io::Result<()> {
    for restart in [false, true] {
        let fixture = NodeFixture::new("edge", None)?;
        let mut server = fixture.start().await?;
        let client = Agent::client(fixture.config.as_bytes())?;
        let wanted = desired(&fixture.agent.store, &fixture.agent.node);
        let ack_path = ack(&fixture.agent.store, &fixture.agent.node);
        let target = fixture.target(1, fixture.identity.clone())?;
        save(&wanted, &target)?;
        fixture.agent.sync(true).await?;
        let deployed = active(&client).await?;
        let journal = read(&fixture.agent.journal)?;
        let config = read(&fixture.agent.cfg)?;
        let backup = read(&fixture.agent.backup)?;
        if restart {
            server
                .shutdown_gracefully()
                .await
                .map_err(io::Error::other)?;
            server = fixture.start().await?;
            assert_eq!(server.current_generation(), 1);
        }

        // Reload the byte-identical file outside Fleet. Content still matches,
        // but the later generation cannot acquire rollback authority.
        let reloaded = client.reload(false).await.map_err(io::Error::other)?;
        let live = active(&client).await?;
        assert_eq!(live.generation, reloaded.generation);
        assert_eq!(live.policy != deployed.policy, restart);
        assert_eq!(
            live.generation,
            if restart { 2 } else { deployed.generation + 1 }
        );

        fixture.agent.sync(true).await?;
        let receipt: Receipt = load(&ack_path)?;
        assert!(receipt.ok);
        assert_eq!(receipt.target, target);
        assert_eq!(receipt.generation, Some(live.generation));
        assert_eq!(receipt.observed_generation, Some(live.generation));
        assert_eq!(receipt.verified_policy, Some(fixture.identity.clone()));
        assert_eq!(read(&fixture.agent.journal)?, journal);

        let rollback = Target {
            rollback: true,
            ..target
        };
        save(&wanted, &rollback)?;
        let error = fixture
            .agent
            .sync(true)
            .await
            .expect_err("ambiguous rollback");
        assert_eq!(
            error.to_string(),
            if restart {
                "refusing to roll back under a different signed policy or instance"
            } else {
                "refusing to roll back an unexpected generation"
            }
        );
        let receipt: Receipt = load(&ack_path)?;
        assert_eq!(receipt.target, rollback);
        assert!(!receipt.ok);
        assert_eq!(receipt.observed_generation, Some(live.generation));
        assert_eq!(receipt.verified_policy, Some(fixture.identity.clone()));
        assert_eq!(active(&client).await?, live);
        assert_eq!(read(&fixture.agent.journal)?, journal);
        assert_eq!(read(&fixture.agent.cfg)?, config);
        assert_eq!(read(&fixture.agent.backup)?, backup);
        server
            .shutdown_gracefully()
            .await
            .map_err(io::Error::other)?;
    }
    Ok(())
}

#[tokio::test]
async fn signed_live_drift_blocks_reobservation_rollback_and_next_release() -> io::Result<()> {
    let fixture = NodeFixture::new("edge", None)?;
    let server = fixture.start().await?;
    let client = Agent::client(fixture.config.as_bytes())?;
    let wanted = desired(&fixture.agent.store, &fixture.agent.node);
    let ack_path = ack(&fixture.agent.store, &fixture.agent.node);
    let target = fixture.target(1, fixture.identity.clone())?;
    save(&wanted, &target)?;
    fixture.agent.sync(true).await?;
    let approved = read(&fixture.agent.cfg)?;
    let state = read(&fixture.agent.journal)?;
    let backup = read(&fixture.agent.backup)?;
    let before = active(&client).await?;

    let unmanaged = fixture
        .config
        .replace("original", "unmanaged-fixture-marker");
    atomic(&fixture.agent.cfg, unmanaged.as_bytes())?;
    let reloaded = server
        .reload_from_signal(&fixture.agent.cfg)
        .await
        .map_err(io::Error::other)?;
    atomic(&fixture.agent.cfg, &approved)?;
    let drift = active(&client).await?;
    assert_eq!(drift.generation, reloaded.generation);
    assert_eq!(drift.instance(), before.instance());
    assert!(matches!(
        client.reload_if_active_config(
            drift.generation,
            digest(&approved),
            before.active_precondition().expect("original config identity"),
            drift.policy.clone(),
        ).await,
        Err(gateaegis_core::Error::ActiveConfigChanged { active_generation })
            if active_generation == drift.generation
    ));

    let rollback = Target {
        rollback: true,
        ..target.clone()
    };
    let next = fixture.target(2, fixture.identity.clone())?;
    for target in [target, rollback, next] {
        save(&wanted, &target)?;
        let error = fixture
            .agent
            .sync(true)
            .await
            .expect_err("drift must halt Fleet");
        assert!(is_integrity_stop(&error));
        let receipt: Receipt = load(&ack_path)?;
        assert_eq!(receipt.target, target);
        assert!(!receipt.ok);
        assert_eq!(receipt.generation, None);
        assert_eq!(receipt.integrity, Integrity::Mismatch);
        assert_eq!(receipt.observed_generation, Some(drift.generation));
        assert_eq!(receipt.observed_instance.as_deref(), drift.instance());
        assert_eq!(receipt.reason.as_deref(), Some("active_config_mismatch"));
        assert_eq!(receipt.verified_policy, Some(fixture.identity.clone()));
        assert_eq!(read(&fixture.agent.cfg)?, approved);
        assert_eq!(read(&fixture.agent.journal)?, state);
        assert_eq!(read(&fixture.agent.backup)?, backup);
        assert_eq!(active(&client).await?, drift);
    }

    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;
    audit_log::verify(&fixture.audit, &fixture.dir.path().join("audit-key"), None)?;
    let audit = fs::read_to_string(&fixture.audit)?;
    assert!(!audit.contains("unmanaged-fixture-marker"));
    assert!(!audit.contains(&digest(unmanaged.as_bytes())));
    assert!(!audit.contains(&digest(&approved)));
    let records: Vec<_> = audit
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("audit record"))
        .collect();
    assert!(
        records
            .iter()
            .any(|row| row["record"]["endpoint"] == "signal_reload"
                && row["record"]["generation"] == drift.generation
                && row["record"]["result"] == "succeeded")
    );
    assert!(
        records
            .iter()
            .any(|row| row["record"]["reason"] == "active_config_mismatch"
                && row["record"]["generation"] == drift.generation
                && row["record"]["target_id"].as_str() == drift.instance())
    );
    Ok(())
}

#[tokio::test]
async fn signed_fleet_direct_rollback_records_the_restarted_instance() -> io::Result<()> {
    let fixture = NodeFixture::new("edge", None)?;
    let server = fixture.start().await?;
    let target = fixture.target(1, fixture.identity.clone())?;
    fixture.agent.reconcile(&target).await?;
    let deployed: Journal = load(&fixture.agent.journal)?;
    server
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)?;

    let restarted = fixture.start().await?;
    let rollback = Target {
        rollback: true,
        ..target
    };
    let restored = fixture.agent.reconcile(&rollback).await?;
    let rolled_back: Journal = load(&fixture.agent.journal)?;
    let client = Agent::client(fixture.config.as_bytes())?;
    let live = active(&client).await?;
    assert_eq!(rolled_back.policy, live.policy);
    assert_ne!(rolled_back.policy, deployed.policy);
    assert_eq!(rolled_back.generation, restored);
    assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
    assert_eq!(fixture.agent.reconcile(&rollback).await?, restored);
    restarted
        .shutdown_gracefully()
        .await
        .map_err(io::Error::other)
}

#[tokio::test]
async fn signed_fleet_canary_rolls_back_after_later_node_refuses() -> io::Result<()> {
    let store = tempfile::tempdir()?;
    let first = NodeFixture::new("canary", Some(store.path()))?;
    let second = NodeFixture::new("next", Some(store.path()))?;
    let live_first = first.start().await?;
    let live_second = second.start().await?;
    fs::write(
        store.path().join("canary.toml"),
        first.config.replace("original", "canary-next"),
    )?;
    fs::write(
        store.path().join("next.toml"),
        second.config.replace("original", "next-payload"),
    )?;
    let mut mismatch = second.identity.clone();
    mismatch.revision += 1;
    let plan = store.path().join("plan.toml");
    let table = |name: &str, policy: &PolicyIdentity| {
        format!(
            "[[nodes]]\nid='{name}'\ncandidate='{name}.toml'\n[nodes.expected_policy]\nid='{}'\nrevision={}\nkey_id='{}'\nsha256='{}'\n",
            policy.id, policy.revision, policy.key_id, policy.sha256
        )
    };
    fs::write(
        &plan,
        format!(
            "revision=1\ncanaries=1\nbatch=1\ntimeout_seconds=4\n{}{}",
            table("canary", &first.identity),
            table("next", &mismatch)
        ),
    )?;
    tokio::select! {
        result = deploy(store.path(), &plan, false) => assert!(result.is_err(), "later node rejects"),
        result = first.agent.sync(false) => return Err(result.err().unwrap_or_else(|| invalid("canary watcher stopped"))),
        result = second.agent.sync(false) => return Err(result.err().unwrap_or_else(|| invalid("later watcher stopped"))),
    }
    let release: Release = load(&current(store.path()))?;
    assert_eq!(release.phase, Phase::Reverted);
    for (fixture, server, expected_generation) in [(first, live_first, 3), (second, live_second, 1)]
    {
        let acknowledgement: Receipt = load(&ack(store.path(), &fixture.agent.node))?;
        assert!(acknowledgement.ok && acknowledgement.target.rollback);
        assert_eq!(
            acknowledgement.observed_generation,
            Some(expected_generation)
        );
        assert_eq!(server.current_generation(), expected_generation);
        assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
        server
            .shutdown_gracefully()
            .await
            .map_err(io::Error::other)?;
    }
    run(Action::Status {
        store: store.path().to_owned(),
    })
    .await
}

#[tokio::test]
async fn pinned_unsigned_node_reports_the_observed_generation() -> io::Result<()> {
    let fixture = NodeFixture::new("edge", None)?;
    let server = ServerBuilder::from_config_file(&fixture.agent.cfg)
        .map_err(io::Error::other)?
        .build()
        .map_err(io::Error::other)?
        .start()
        .await
        .map_err(io::Error::other)?;
    let target = fixture.target(1, fixture.identity.clone())?;
    save(&desired(&fixture.agent.store, &fixture.agent.node), &target)?;
    assert!(fixture.agent.sync(true).await.is_err());
    let receipt: Receipt = load(&ack(&fixture.agent.store, &fixture.agent.node))?;
    assert_eq!(receipt.observed_generation, Some(1));
    assert_eq!(receipt.verified_policy, None);
    assert_eq!(
        receipt.reason.as_deref(),
        Some("aegis_policy_identity_changed")
    );
    assert!(!receipt.ok);
    assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
    server.shutdown_gracefully().await.map_err(io::Error::other)
}

#[test]
fn bundled_signed_fleet_plan_references_a_valid_admin_candidate() -> io::Result<()> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let plan = read_plan(&examples.join("fleet-signed-policy.plan.toml"))?;
    for node in plan.nodes {
        assert!(node.expected_policy.is_some());
        assert!(
            parse(&read(&examples.join(node.candidate))?)?
                .admin
                .is_some()
        );
    }
    Ok(())
}

#[tokio::test]
async fn signed_receipt_observes_the_generation_after_compensation() -> io::Result<()> {
    let mut fixture = NodeFixture::new("edge", None)?;
    let server = fixture.start().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    fixture.agent.probe = Some(ReadinessProbe {
        addr: listener.local_addr()?,
        host: Authority::from_static("localhost"),
        expected_body: None,
    });
    let readiness = tokio::spawn(async move {
        for status in ["503 Service Unavailable", "200 OK"] {
            let (mut conn, _) = listener.accept().await?;
            let mut buffer = vec![0; 1024];
            let count = conn.read(&mut buffer).await?;
            if count == 0 {
                return Err(invalid("readiness request missing"));
            }
            let reply =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            conn.write_all(reply.as_bytes()).await?;
        }
        Ok::<_, io::Error>(())
    });
    let target = fixture.target(1, fixture.identity.clone())?;
    save(&desired(&fixture.agent.store, &fixture.agent.node), &target)?;
    assert!(fixture.agent.sync(true).await.is_err());
    timeout(Duration::from_secs(3), readiness).await???;
    let receipt: Receipt = load(&ack(&fixture.agent.store, &fixture.agent.node))?;
    assert!(!receipt.ok);
    assert_eq!(receipt.observed_generation, Some(3));
    assert_eq!(server.current_generation(), 3);
    assert_eq!(fs::read_to_string(&fixture.agent.cfg)?, fixture.config);
    server.shutdown_gracefully().await.map_err(io::Error::other)
}

#[tokio::test]
async fn signed_fleet_does_not_resume_an_ambiguous_switch_after_restart() -> io::Result<()> {
    let fixture = NodeFixture::new("edge", None)?;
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
        instance: original.instance().map(str::to_owned),
        pending: Some(PendingSwitch {
            from: digest(fixture.config.as_bytes()),
            to: target.config_digest()?.to_owned(),
        }),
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
