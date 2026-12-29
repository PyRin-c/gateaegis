//! Admission policy and lifecycle management for inference proxy routes.

mod config;
pub(crate) mod gateway;
pub(crate) mod kv;
pub(crate) mod policy;
pub(crate) mod quota;
pub(crate) mod routing;
pub(crate) mod scheduler;
pub(crate) mod stream;
pub(crate) mod telemetry;

pub(crate) use config::MAX_WORKERS_PER_POOL;
pub use config::{
    EstimatedTime, InferenceConfig, InferenceRoute, Routing, RoutingMode, Service, Tenant,
};
pub use quota::Budget;

/// Inference request and response protocol on a protected route.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Api {
    /// OpenAI-compatible Chat Completions.
    Chat,
    /// OpenAI-compatible Responses.
    Responses,
    /// Anthropic-compatible Messages.
    Messages,
    /// OpenAI-compatible Embeddings.
    Embeddings,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Completed,
    Incomplete,
    UpstreamError,
    Cancelled,
    Timeout,
    Rejected,
}
