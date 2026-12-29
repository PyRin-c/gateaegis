//! CLI for independently administered Aegis Guard policy signing and verification.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use gateaegis_core::aegis_guard::{AegisPolicy, PolicyInputError};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::signed_policy::{
    RevisionState, SignedPolicyError, TrustStore, VerifiedPolicy, export_public_key,
    generate_keypair, sign_file,
};
use serde_json::json;

use super::print_json_report;

#[derive(Args, Debug)]
pub(super) struct PolicyArgs {
    /// Independently administered TOML policy, fixed for the server lifetime.
    #[arg(long)]
    aegis_policy: Option<PathBuf>,
    /// Require an Ed25519 signature, trusted key and protected revision state.
    #[arg(long, requires_all = ["aegis_policy", "aegis_policy_signature", "aegis_policy_trust", "aegis_policy_state"])]
    require_signed_policy: bool,
    /// Detached signature for the exact policy TOML bytes.
    #[arg(long, requires = "require_signed_policy")]
    aegis_policy_signature: Option<PathBuf>,
    /// Protected directory created by policy trust init.
    #[arg(long, requires = "require_signed_policy")]
    aegis_policy_trust: Option<PathBuf>,
    /// Protected per-service directory created by policy init-state.
    #[arg(long, requires = "require_signed_policy")]
    aegis_policy_state: Option<PathBuf>,
}

pub(super) enum LoadedPolicy {
    Unsigned(AegisPolicy),
    Signed(Box<VerifiedPolicy>),
}

pub(super) enum LoadError {
    Unsigned(PolicyInputError),
    Signed(SignedPolicyError),
    MissingSignatureInputs,
}

impl LoadedPolicy {
    pub(super) fn policy(&self) -> &AegisPolicy {
        match self {
            Self::Unsigned(policy) => policy,
            Self::Signed(policy) => policy.policy(),
        }
    }

    pub(super) fn apply(self, builder: ServerBuilder) -> ServerBuilder {
        match self {
            Self::Unsigned(policy) => builder.with_aegis_policy(policy),
            Self::Signed(policy) => builder.with_signed_aegis_policy(*policy),
        }
    }
}

impl PolicyArgs {
    pub(super) const fn is_configured(&self) -> bool {
        self.aegis_policy.is_some() || self.require_signed_policy
    }

    pub(super) fn is_output_conflict(&self, path: &Path) -> bool {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let resolved_parent = parent.canonicalize().ok();
        let destination = path.canonicalize().ok();
        [&self.aegis_policy, &self.aegis_policy_signature]
            .into_iter()
            .flatten()
            .any(|source| {
                source
                    .canonicalize()
                    .is_ok_and(|source| destination.as_ref() == Some(&source))
            })
            || [&self.aegis_policy_trust, &self.aegis_policy_state]
                .into_iter()
                .flatten()
                .any(|dir| {
                    dir.canonicalize().is_ok_and(|dir| {
                        resolved_parent
                            .as_ref()
                            .is_some_and(|p| p.starts_with(&dir))
                            || destination.as_ref().is_some_and(|p| p.starts_with(&dir))
                    })
                })
    }

    pub(super) fn load(&self, json: bool) -> Result<Option<LoadedPolicy>, ExitCode> {
        self.load_with_diagnostics(json, false)
    }

    pub(super) fn load_for_run(&self) -> Result<Option<LoadedPolicy>, ExitCode> {
        self.load_with_diagnostics(false, true)
    }

    fn load_with_diagnostics(
        &self,
        json: bool,
        startup: bool,
    ) -> Result<Option<LoadedPolicy>, ExitCode> {
        self.try_load().map_err(|err| match err {
            LoadError::Unsigned(err) => {
                if json {
                    let _ = print_json_report(&json!({"error": err}), "Aegis Guard");
                } else {
                    eprintln!("Aegis Guard policy FAILED ({err})");
                }
                ExitCode::FAILURE
            }
            LoadError::Signed(err) if startup => {
                tracing::error!(
                    reason = err.code,
                    verified = ?err.verified,
                    "Aegis Guard signature verification failed"
                );
                ExitCode::FAILURE
            }
            LoadError::Signed(err) => signed_error(&err, json),
            LoadError::MissingSignatureInputs => {
                eprintln!("Aegis Guard policy FAILED (policy_signature_inputs_required)");
                ExitCode::FAILURE
            }
        })
    }

    pub(super) fn try_load(&self) -> Result<Option<LoadedPolicy>, LoadError> {
        if self.require_signed_policy {
            let (Some(path), Some(signature), Some(trust), Some(state)) = (
                &self.aegis_policy,
                &self.aegis_policy_signature,
                &self.aegis_policy_trust,
                &self.aegis_policy_state,
            ) else {
                return Err(LoadError::MissingSignatureInputs);
            };
            return VerifiedPolicy::load(
                path,
                signature,
                TrustStore::new(trust),
                RevisionState::new(state),
            )
            .map(|policy| Some(LoadedPolicy::Signed(Box::new(policy))))
            .map_err(LoadError::Signed);
        }
        let Some(path) = &self.aegis_policy else {
            return Ok(None);
        };
        AegisPolicy::load_file(path)
            .map(|policy| Some(LoadedPolicy::Unsigned(policy)))
            .map_err(LoadError::Unsigned)
    }
}

#[derive(Debug, Subcommand)]
pub(super) enum Action {
    /// Generate new offline Ed25519 signing and public-key files.
    Keygen {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Export the public component of a protected Ed25519 private key.
    PublicKey {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Sign the exact bytes of a standalone policy TOML file.
    Sign {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        revision: u64,
    },
    /// Verify a signature and revision without updating the revision state.
    Verify {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        trust: PathBuf,
        #[arg(long)]
        state: PathBuf,
    },
    /// Initialize a directory for one service's revision history before deployment.
    InitState {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Manage local verification trust and revocations.
    Trust {
        #[arg(long)]
        trust: PathBuf,
        #[command(subcommand)]
        action: TrustAction,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum TrustAction {
    /// Initialize a new, empty trust directory.
    Init,
    /// Register a public key after checking its fingerprint out of band.
    Add {
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Revoke a key by its fingerprint.
    Revoke {
        #[arg(long)]
        key_id: String,
    },
    /// List the public verification keys and revocations.
    List,
}

pub(super) fn execute(action: Action) -> ExitCode {
    let result = match action {
        Action::Keygen {
            private_key,
            public_key,
        } => generate_keypair(&private_key, &public_key).map(|key_id| json!({"key_id": key_id})),
        Action::PublicKey {
            private_key,
            public_key,
        } => export_public_key(&private_key, &public_key).map(|key_id| json!({"key_id": key_id})),
        Action::Sign {
            policy,
            private_key,
            signature,
            id,
            revision,
        } => sign_file(&policy, &private_key, &signature, id, revision)
            .map(|identity| json!(identity)),
        Action::Verify {
            policy,
            signature,
            trust,
            state,
        } => VerifiedPolicy::load(
            &policy,
            &signature,
            TrustStore::new(trust),
            RevisionState::new(state),
        )
        .map(|policy| json!({"status": "verified", "verified_policy": policy.identity()})),
        Action::InitState { state, id } => RevisionState::new(state)
            .initialize(id)
            .map(|()| json!({"status": "initialized"})),
        Action::Trust { trust, action } => {
            let store = TrustStore::new(trust);
            match action {
                TrustAction::Init => store
                    .initialize()
                    .map(|()| json!({"status": "initialized"})),
                TrustAction::Add { public_key } => store.add(&public_key).map(|key| json!(key)),
                TrustAction::Revoke { key_id } => store.revoke(&key_id).map(|key| json!(key)),
                TrustAction::List => store.list().map(|keys| json!({"keys": keys})),
            }
        }
    };
    match result {
        Ok(report) => print_json_report(&report, "policy"),
        Err(err) => signed_error(&err, true),
    }
}

fn signed_error(err: &SignedPolicyError, json: bool) -> ExitCode {
    if json {
        let _ = print_json_report(&json!({"status": "rejected", "error": err}), "policy");
    } else {
        eprintln!("Aegis Guard policy FAILED ({err})");
        if let Some(identity) = &err.verified {
            eprintln!(
                "Verified policy {} revision={} key_id={}",
                identity.id, identity.revision, identity.key_id
            );
        }
    }
    ExitCode::FAILURE
}
