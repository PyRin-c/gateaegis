//! Pure-Rust sandboxed WebAssembly (WASM) request/response plugin engine backed by `wasmi`
//! (`#![forbid(unsafe_code)]`, zero JIT / W^X pages, zero C dependencies).
//!
//! # Security Guarantees
//! - **Fuel metering**: Every invocation receives an explicit `max_fuel` instruction budget;
//!   infinite loops or runaway computations trap deterministically without starving worker threads.
//! - **Memory & table capping**: Every `Store` installs a `wasmi::ResourceLimiter` enforcing
//!   `max_memory_bytes`, single linear memory, and bounded tables so memory bombs trap cleanly.
//! - **Capability-based least privilege**: Host functions are fail-closed unless explicitly
//!   granted in `allowed_capabilities` (`read_request`, `mutate_request_headers`,
//!   `mutate_response_headers`, `short_circuit_response`).
//! - **Non-bypassable core security**: Plugins execute *after* TLS/SNI-421, path normalization,
//!   header sanitization, ACL, Auth, and GCRA rate limits, and are forbidden from mutating
//!   framing/smuggling headers (`host`, `content-length`, `transfer-encoding`, `connection`,
//!   `upgrade`, `te`).

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use wasmi::{
    Caller, Config as WasmiConfig, Engine, ExternType, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, ValType,
};

use crate::Error;
use crate::body::GateBody;

/// Maximum `.wasm` module binary size loaded from disk (16 MiB).
pub const MAX_WASM_MODULE_BYTES: usize = 16 * 1024 * 1024;
/// Default fuel budget per invocation.
const DEFAULT_MAX_FUEL: u64 = 100_000;
/// Maximum configurable fuel budget per invocation.
pub const MAX_WASM_FUEL: u64 = 100_000_000;
/// Default linear memory cap per plugin invocation (4 MiB).
const DEFAULT_MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024;
/// Minimum configurable linear memory cap (64 KiB = 1 WASM page).
pub const MIN_WASM_MEMORY_BYTES: usize = 64 * 1024;
/// Maximum configurable linear memory cap (64 MiB).
pub const MAX_WASM_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Default concurrent invocation cap per plugin.
const DEFAULT_MAX_CONCURRENT_INVOCATIONS: usize = 64;
/// Maximum short-circuit response body size returned by a WASM plugin (64 KiB).
const MAX_SHORT_CIRCUIT_BODY_BYTES: usize = 64 * 1024;
/// Maximum single header name/value bytes accepted from guest memory.
const MAX_PLUGIN_HEADER_NAME_BYTES: usize = 128;
const MAX_PLUGIN_HEADER_VALUE_BYTES: usize = 4096;
/// Maximum total header mutations permitted per plugin invocation.
const MAX_HEADER_MUTATIONS_PER_CALL: usize = 32;

const fn default_max_fuel() -> u64 {
    DEFAULT_MAX_FUEL
}
const fn default_max_memory_bytes() -> usize {
    DEFAULT_MAX_MEMORY_BYTES
}
const fn default_max_concurrent_invocations() -> usize {
    DEFAULT_MAX_CONCURRENT_INVOCATIONS
}

/// Fine-grained host capabilities granted to a sandboxed WASM plugin (default: none / fail-closed).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmCapability {
    /// Read request method, normalized path, and incoming request headers.
    ReadRequest,
    /// Add, overwrite, or remove non-framing request headers before route execution.
    MutateRequestHeaders,
    /// Add, overwrite, or remove non-framing response headers after route execution.
    MutateResponseHeaders,
    /// Short-circuit the HTTP request with a custom status code and UTF-8/binary response body.
    ShortCircuitResponse,
}

/// Declarative sandboxed WASM plugin configuration (`[wasm_plugins.<id>]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WasmPluginConfig {
    /// Path to the `.wasm` module binary on disk (may be empty when registered via
    /// [`crate::ServerBuilder::with_in_memory_wasm_module`]).
    #[serde(default)]
    pub module_path: Option<PathBuf>,
    /// Optional signature-verified plugin store root. When set, the active version pointer is
    /// read and verified against `plugin_trust_store` before the module is compiled.
    #[serde(default)]
    pub plugin_store: Option<PathBuf>,
    /// Trust-store JSON used with `plugin_store`.
    #[serde(default)]
    pub plugin_trust_store: Option<PathBuf>,
    /// Maximum `wasmi` instruction fuel per request/response invocation (default `100_000`).
    #[serde(default = "default_max_fuel")]
    pub max_fuel: u64,
    /// Maximum WASM linear memory in bytes per invocation (default 4 MiB; range 64 KiB..=64 MiB).
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: usize,
    /// Maximum concurrent invocations permitted for this plugin (default `64`).
    #[serde(default = "default_max_concurrent_invocations")]
    pub max_concurrent_invocations: usize,
    /// Explicit host API capabilities granted to this plugin (empty = deny all host APIs).
    #[serde(default)]
    pub allowed_capabilities: Vec<WasmCapability>,
    /// When `true`, continue request processing if the plugin traps, runs out of fuel, or hits
    /// concurrency saturation; when `false` (default, fail-closed), return `500 Internal Server Error`.
    #[serde(default)]
    pub fail_open: bool,
    /// Explicitly declare that this plugin is cache-pure. This is accepted only for read-only
    /// plugins; the default is conservative cache bypass for every plugin route.
    #[serde(default)]
    pub cache_pure: bool,
}

impl Default for WasmPluginConfig {
    fn default() -> Self {
        Self {
            module_path: None,
            plugin_store: None,
            plugin_trust_store: None,
            max_fuel: default_max_fuel(),
            max_memory_bytes: default_max_memory_bytes(),
            max_concurrent_invocations: default_max_concurrent_invocations(),
            allowed_capabilities: Vec::new(),
            fail_open: false,
            cache_pure: false,
        }
    }
}

/// Error returned when executing a sandboxed WASM plugin invocation fails.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WasmPluginError {
    /// Plugin reached `max_concurrent_invocations` saturation.
    Saturated,
    /// Plugin trapped during instantiation or execution (e.g. fuel exhaustion, OOM, unreachable).
    Trap(String),
}

impl WasmPluginError {
    pub(crate) const fn log_code(&self) -> &'static str {
        match self {
            Self::Saturated => "saturated",
            Self::Trap(_) => "trap",
        }
    }
}

/// Outcome of executing a plugin's `on_request` hook.
#[derive(Debug)]
pub enum WasmPluginOutcome {
    /// Continue normal request processing (request headers may have been mutated if permitted).
    Continue,
    /// Terminate request immediately with the plugin's synthesized response.
    ShortCircuit(Response<GateBody>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HookPhase {
    Request,
    Response,
    Stream,
}

struct PluginHostState {
    limits: StoreLimits,
    caps: HashSet<WasmCapability>,
    phase: HookPhase,
    method: String,
    path: String,
    req_headers: HeaderMap,
    resp_headers: HeaderMap,
    mutations: usize,
    short_circuit: Option<(StatusCode, Bytes)>,
}

/// Validates a `[wasm_plugins.<id>]` configuration block.
pub(crate) fn validate_wasm_plugin_config(
    id: &str,
    cfg: &WasmPluginConfig,
    has_in_memory_module: bool,
) -> Result<(), Error> {
    if id.trim().is_empty() {
        return Err(Error::ConfigValidation(
            "wasm_plugin id must not be empty".into(),
        ));
    }
    if cfg.module_path.is_some() && cfg.plugin_store.is_some() {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' must not specify both `module_path` and `plugin_store`"
        )));
    }
    if cfg.plugin_store.is_some() != cfg.plugin_trust_store.is_some() {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' requires both `plugin_store` and `plugin_trust_store`"
        )));
    }
    if cfg.module_path.is_none() && cfg.plugin_store.is_none() && !has_in_memory_module {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' must specify `module_path`, `plugin_store`, or be registered via ServerBuilder::with_in_memory_wasm_module"
        )));
    }
    if cfg.cache_pure
        && cfg
            .allowed_capabilities
            .iter()
            .any(|cap| !matches!(cap, WasmCapability::ReadRequest))
    {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' cache_pure requires read-only capabilities"
        )));
    }
    if cfg.max_fuel == 0 || cfg.max_fuel > MAX_WASM_FUEL {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' max_fuel must be within 1..={MAX_WASM_FUEL}"
        )));
    }
    if !(MIN_WASM_MEMORY_BYTES..=MAX_WASM_MEMORY_BYTES).contains(&cfg.max_memory_bytes) {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' max_memory_bytes must be within {MIN_WASM_MEMORY_BYTES}..={MAX_WASM_MEMORY_BYTES}"
        )));
    }
    if !(1..=4096).contains(&cfg.max_concurrent_invocations) {
        return Err(Error::ConfigValidation(format!(
            "wasm_plugin '{id}' max_concurrent_invocations must be within 1..=4096"
        )));
    }
    Ok(())
}

/// Compiled, immutable Pure-Rust WASM plugin runtime shared safely across worker tasks.
#[allow(clippy::struct_excessive_bools)]
pub struct WasmPluginRuntime {
    id: String,
    engine: Engine,
    module: Module,
    linker: Linker<PluginHostState>,
    caps: HashSet<WasmCapability>,
    has_on_request: bool,
    has_on_response: bool,
    has_on_stream_open: bool,
    has_on_stream_close: bool,
    max_fuel: u64,
    max_memory_bytes: usize,
    fail_open: bool,
    cache_pure: bool,
    concurrency: Arc<Semaphore>,
}

impl WasmPluginRuntime {
    /// Compiles and validates a `.wasm` module binary from bytes under `cfg`, strictly verifying
    /// exported hook ABI signatures (`on_request() -> i32`, `on_response(i32) -> i32`) at load
    /// time so signature mismatches fail fast instead of being silently ignored.
    pub fn from_bytes(
        id: String,
        cfg: &WasmPluginConfig,
        wasm_bytes: &[u8],
    ) -> Result<Self, Error> {
        if wasm_bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(Error::ConfigValidation(format!(
                "wasm_plugin '{id}' module exceeds maximum size ({MAX_WASM_MODULE_BYTES} bytes)"
            )));
        }
        let mut wcfg = WasmiConfig::default();
        wcfg.consume_fuel(true);
        let engine = Engine::new(&wcfg);
        let module = Module::new(&engine, wasm_bytes).map_err(|err| {
            Error::ConfigValidation(format!(
                "wasm_plugin '{id}' failed to compile/validate: {err}"
            ))
        })?;

        let mut has_on_request = false;
        let mut has_on_response = false;
        let mut has_on_stream_open = false;
        let mut has_on_stream_close = false;
        for export in module.exports() {
            match export.name() {
                "on_request" => match export.ty() {
                    ExternType::Func(ft)
                        if ft.params().is_empty() && ft.results() == [ValType::I32] =>
                    {
                        has_on_request = true;
                    }
                    _ => {
                        return Err(Error::ConfigValidation(format!(
                            "wasm_plugin '{id}' export `on_request` must have signature `() -> i32`"
                        )));
                    }
                },
                "on_response" => match export.ty() {
                    ExternType::Func(ft)
                        if ft.params() == [ValType::I32] && ft.results() == [ValType::I32] =>
                    {
                        has_on_response = true;
                    }
                    _ => {
                        return Err(Error::ConfigValidation(format!(
                            "wasm_plugin '{id}' export `on_response` must have signature `(i32) -> i32`"
                        )));
                    }
                },
                "on_stream_open" => match export.ty() {
                    ExternType::Func(ft)
                        if ft.params().is_empty() && ft.results() == [ValType::I32] =>
                    {
                        has_on_stream_open = true;
                    }
                    _ => {
                        return Err(Error::ConfigValidation(format!(
                            "wasm_plugin '{id}' export `on_stream_open` must have signature `() -> i32`"
                        )));
                    }
                },
                "on_stream_close" => match export.ty() {
                    ExternType::Func(ft)
                        if ft.params() == [ValType::I32] && ft.results() == [ValType::I32] =>
                    {
                        has_on_stream_close = true;
                    }
                    _ => {
                        return Err(Error::ConfigValidation(format!(
                            "wasm_plugin '{id}' export `on_stream_close` must have signature `(i32) -> i32`"
                        )));
                    }
                },
                _ => {}
            }
        }

        let linker = build_host_linker(&engine)?;
        let caps: HashSet<WasmCapability> = cfg.allowed_capabilities.iter().copied().collect();
        Ok(Self {
            id,
            engine,
            module,
            linker,
            caps,
            has_on_request,
            has_on_response,
            has_on_stream_open,
            has_on_stream_close,
            max_fuel: cfg.max_fuel,
            max_memory_bytes: cfg.max_memory_bytes,
            fail_open: cfg.fail_open,
            cache_pure: cfg.cache_pure,
            concurrency: Arc::new(Semaphore::new(cfg.max_concurrent_invocations.max(1))),
        })
    }

    /// Loads, compiles, and validates a `.wasm` module binary from disk (or optional in-memory bytes).
    pub fn load(
        id: String,
        cfg: &WasmPluginConfig,
        in_memory_bytes: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if let Some(bytes) = in_memory_bytes {
            if cfg.plugin_store.is_some() {
                return Err(Error::ConfigValidation(format!(
                    "wasm_plugin '{id}' cannot combine plugin_store with an in-memory module override"
                )));
            }
            return Self::from_bytes(id, cfg, bytes);
        }
        if let Some(store) = &cfg.plugin_store {
            let trust_store = cfg.plugin_trust_store.as_deref().ok_or_else(|| {
                Error::ConfigValidation(format!(
                    "wasm_plugin '{id}' plugin_store requires plugin_trust_store"
                ))
            })?;
            let (_, bytes) =
                crate::plugin_manager::read_verified_module(store, trust_store, &id, None)?;
            return Self::from_bytes(id, cfg, &bytes);
        }
        let path = cfg.module_path.clone().ok_or_else(|| {
            Error::ConfigValidation(format!(
                "wasm_plugin '{id}' has neither `module_path`, `plugin_store`, nor in-memory module bytes"
            ))
        })?;
        let meta = std::fs::metadata(&path).map_err(|source| Error::Io {
            context: format!("stat wasm_plugin '{id}' module '{}'", path.display()),
            source,
        })?;
        if meta.len() > MAX_WASM_MODULE_BYTES as u64 {
            return Err(Error::ConfigValidation(format!(
                "wasm_plugin '{id}' module '{}' exceeds {MAX_WASM_MODULE_BYTES} bytes",
                path.display()
            )));
        }
        let bytes = std::fs::read(&path).map_err(|source| Error::Io {
            context: format!("reading wasm_plugin '{id}' module '{}'", path.display()),
            source,
        })?;
        Self::from_bytes(id, cfg, &bytes)
    }

    /// Returns the plugin identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns whether this plugin is configured to fail open on traps/saturation.
    pub const fn fail_open(&self) -> bool {
        self.fail_open
    }

    fn new_store(&self, state: PluginHostState) -> Result<Store<PluginHostState>, WasmPluginError> {
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(self.max_fuel)
            .map_err(|e| WasmPluginError::Trap(e.to_string()))?;
        Ok(store)
    }

    fn build_limits(&self) -> StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .memories(1)
            .build()
    }

    /// Returns whether this plugin exports a validated `on_request` hook.
    pub const fn has_on_request(&self) -> bool {
        self.has_on_request
    }

    /// Returns whether this plugin exports a validated `on_response` hook.
    pub const fn has_on_response(&self) -> bool {
        self.has_on_response
    }

    /// Returns whether this plugin exports a validated stream-open hook.
    pub const fn has_on_stream_open(&self) -> bool {
        self.has_on_stream_open
    }

    /// Returns whether this plugin exports a validated stream-close hook.
    pub const fn has_on_stream_close(&self) -> bool {
        self.has_on_stream_close
    }

    /// Returns whether this plugin route must bypass shared HTTP cache lookup and storage.
    ///
    /// Plugins are unsafe by default because a hook can change response selection even when its
    /// currently declared capabilities appear read-only. `cache_pure = true` is an explicit,
    /// validated opt-in for read-only plugins.
    pub fn is_cache_unsafe(&self) -> bool {
        !self.cache_pure
    }

    /// Invokes `on_request() -> i32` off the Tokio async worker pool (`spawn_blocking`), bounded
    /// by `max_concurrent_invocations`, `max_fuel`, and `max_memory_bytes`.
    pub async fn invoke_on_request_async(
        self: &Arc<Self>,
        method: &str,
        normalized_path: &str,
        req_headers: &mut HeaderMap,
    ) -> Result<WasmPluginOutcome, WasmPluginError> {
        if !self.has_on_request {
            return Ok(WasmPluginOutcome::Continue);
        }
        let Ok(permit) = Arc::clone(&self.concurrency).try_acquire_owned() else {
            return Err(WasmPluginError::Saturated);
        };
        let plugin = Arc::clone(self);
        let method_owned = method.to_owned();
        let path_owned = normalized_path.to_owned();
        let headers_in = req_headers.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut hdrs = headers_in;
            let outcome = plugin.run_on_request_sync(&method_owned, &path_owned, &mut hdrs)?;
            Ok::<_, WasmPluginError>((outcome, hdrs))
        })
        .await
        .map_err(|e| WasmPluginError::Trap(format!("blocking pool error: {e}")))??;
        if matches!(result.0, WasmPluginOutcome::Continue)
            && self.caps.contains(&WasmCapability::MutateRequestHeaders)
        {
            *req_headers = result.1;
        }
        Ok(result.0)
    }

    /// Invokes `on_response(status: i32) -> i32` off the Tokio async worker pool
    /// (`spawn_blocking`), bounded by `max_concurrent_invocations`, `max_fuel`, and
    /// `max_memory_bytes`.
    pub async fn invoke_on_response_async(
        self: &Arc<Self>,
        method: &str,
        normalized_path: &str,
        req_headers: &HeaderMap,
        status: StatusCode,
        resp_headers: &mut HeaderMap,
    ) -> Result<(), WasmPluginError> {
        if !self.has_on_response {
            return Ok(());
        }
        let Ok(permit) = Arc::clone(&self.concurrency).try_acquire_owned() else {
            return Err(WasmPluginError::Saturated);
        };
        let plugin = Arc::clone(self);
        let method_owned = method.to_owned();
        let path_owned = normalized_path.to_owned();
        let req_hdrs = req_headers.clone();
        let resp_hdrs_in = resp_headers.clone();
        let updated = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut rh = resp_hdrs_in;
            plugin.run_on_response_sync(&method_owned, &path_owned, &req_hdrs, status, &mut rh)?;
            Ok::<_, WasmPluginError>(rh)
        })
        .await
        .map_err(|e| WasmPluginError::Trap(format!("blocking pool error: {e}")))??;
        if self.caps.contains(&WasmCapability::MutateResponseHeaders) {
            *resp_headers = updated;
        }
        Ok(())
    }

    /// Invokes the optional stream-open hook off the Tokio worker pool. A zero guest return value
    /// permits forwarding; any non-zero value rejects the stream before dialing an upstream.
    pub async fn invoke_on_stream_open_async(
        self: &Arc<Self>,
        sni: Option<&str>,
        alpn: Option<&str>,
        client_ip: &str,
    ) -> Result<bool, WasmPluginError> {
        if !self.has_on_stream_open {
            return Ok(true);
        }
        let Ok(permit) = Arc::clone(&self.concurrency).try_acquire_owned() else {
            return Err(WasmPluginError::Saturated);
        };
        let plugin = Arc::clone(self);
        let sni = sni.unwrap_or_default().to_owned();
        let alpn = alpn.unwrap_or_default().to_owned();
        let client_ip = client_ip.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            plugin.run_on_stream_open_sync(&sni, &alpn, &client_ip)
        })
        .await
        .map_err(|err| WasmPluginError::Trap(format!("blocking pool error: {err}")))?
    }

    /// Invokes the optional stream-close hook off the Tokio worker pool. Close hooks are
    /// observational only; their integer return value is intentionally ignored.
    pub async fn invoke_on_stream_close_async(
        self: &Arc<Self>,
        sni: Option<&str>,
        alpn: Option<&str>,
        client_ip: &str,
        status: i32,
    ) -> Result<(), WasmPluginError> {
        if !self.has_on_stream_close {
            return Ok(());
        }
        let Ok(permit) = Arc::clone(&self.concurrency).try_acquire_owned() else {
            return Err(WasmPluginError::Saturated);
        };
        let plugin = Arc::clone(self);
        let sni = sni.unwrap_or_default().to_owned();
        let alpn = alpn.unwrap_or_default().to_owned();
        let client_ip = client_ip.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            plugin.run_on_stream_close_sync(&sni, &alpn, &client_ip, status)
        })
        .await
        .map_err(|err| WasmPluginError::Trap(format!("blocking pool error: {err}")))?
    }

    /// Invokes the plugin's optional `on_request() -> i32` export synchronously with fuel & memory caps.
    pub fn invoke_on_request(
        &self,
        method: &str,
        normalized_path: &str,
        req_headers: &mut HeaderMap,
    ) -> Result<WasmPluginOutcome, WasmPluginError> {
        if !self.has_on_request {
            return Ok(WasmPluginOutcome::Continue);
        }
        let Ok(_permit) = self.concurrency.try_acquire() else {
            return Err(WasmPluginError::Saturated);
        };
        self.run_on_request_sync(method, normalized_path, req_headers)
    }

    fn run_on_request_sync(
        &self,
        method: &str,
        normalized_path: &str,
        req_headers: &mut HeaderMap,
    ) -> Result<WasmPluginOutcome, WasmPluginError> {
        let state = PluginHostState {
            limits: self.build_limits(),
            caps: self.caps.clone(),
            phase: HookPhase::Request,
            method: method.to_owned(),
            path: normalized_path.to_owned(),
            req_headers: req_headers.clone(),
            resp_headers: HeaderMap::new(),
            mutations: 0,
            short_circuit: None,
        };
        let mut store = self.new_store(state)?;
        let instance = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| WasmPluginError::Trap(e.to_string()))?;

        if let Ok(func) = instance.get_typed_func::<(), i32>(&store, "on_request") {
            let _code = func
                .call(&mut store, ())
                .map_err(|e| WasmPluginError::Trap(e.to_string()))?;
        }

        let final_state = store.into_data();
        if let Some((status, body)) = final_state.short_circuit {
            let mut resp = Response::new(GateBody::full(body));
            *resp.status_mut() = status;
            for (k, v) in &final_state.resp_headers {
                resp.headers_mut().append(k.clone(), v.clone());
            }
            return Ok(WasmPluginOutcome::ShortCircuit(resp));
        }

        if self.caps.contains(&WasmCapability::MutateRequestHeaders) {
            *req_headers = final_state.req_headers;
        }
        Ok(WasmPluginOutcome::Continue)
    }

    /// Invokes the plugin's optional `on_response(status: i32) -> i32` export synchronously with
    /// fuel & memory caps.
    pub fn invoke_on_response(
        &self,
        method: &str,
        normalized_path: &str,
        req_headers: &HeaderMap,
        status: StatusCode,
        resp_headers: &mut HeaderMap,
    ) -> Result<(), WasmPluginError> {
        if !self.has_on_response {
            return Ok(());
        }
        let Ok(_permit) = self.concurrency.try_acquire() else {
            return Err(WasmPluginError::Saturated);
        };
        self.run_on_response_sync(method, normalized_path, req_headers, status, resp_headers)
    }

    fn run_on_response_sync(
        &self,
        method: &str,
        normalized_path: &str,
        req_headers: &HeaderMap,
        status: StatusCode,
        resp_headers: &mut HeaderMap,
    ) -> Result<(), WasmPluginError> {
        let state = PluginHostState {
            limits: self.build_limits(),
            caps: self.caps.clone(),
            phase: HookPhase::Response,
            method: method.to_owned(),
            path: normalized_path.to_owned(),
            req_headers: req_headers.clone(),
            resp_headers: resp_headers.clone(),
            mutations: 0,
            short_circuit: None,
        };
        let mut store = self.new_store(state)?;
        let instance = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| WasmPluginError::Trap(e.to_string()))?;

        if let Ok(func) = instance.get_typed_func::<i32, i32>(&store, "on_response") {
            let _code = func
                .call(&mut store, i32::from(status.as_u16()))
                .map_err(|e| WasmPluginError::Trap(e.to_string()))?;
        }

        let final_state = store.into_data();
        if self.caps.contains(&WasmCapability::MutateResponseHeaders) {
            *resp_headers = final_state.resp_headers;
        }
        Ok(())
    }

    fn stream_state(&self, sni: &str, alpn: &str, client_ip: &str) -> PluginHostState {
        let mut req_headers = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str(sni) {
            req_headers.insert(HeaderName::from_static("x-gateaegis-stream-sni"), value);
        }
        if let Ok(value) = HeaderValue::from_str(alpn) {
            req_headers.insert(HeaderName::from_static("x-gateaegis-stream-alpn"), value);
        }
        if let Ok(value) = HeaderValue::from_str(client_ip) {
            req_headers.insert(
                HeaderName::from_static("x-gateaegis-stream-client-ip"),
                value,
            );
        }
        PluginHostState {
            limits: self.build_limits(),
            caps: self
                .caps
                .iter()
                .copied()
                .filter(|cap| *cap == WasmCapability::ReadRequest)
                .collect(),
            phase: HookPhase::Stream,
            method: "STREAM".into(),
            path: sni.into(),
            req_headers,
            resp_headers: HeaderMap::new(),
            mutations: 0,
            short_circuit: None,
        }
    }

    fn run_on_stream_open_sync(
        &self,
        sni: &str,
        alpn: &str,
        client_ip: &str,
    ) -> Result<bool, WasmPluginError> {
        let mut store = self.new_store(self.stream_state(sni, alpn, client_ip))?;
        let instance = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|err| WasmPluginError::Trap(err.to_string()))?;
        let func = instance
            .get_typed_func::<(), i32>(&store, "on_stream_open")
            .map_err(|err| WasmPluginError::Trap(err.to_string()))?;
        let code = func
            .call(&mut store, ())
            .map_err(|err| WasmPluginError::Trap(err.to_string()))?;
        Ok(code == 0)
    }

    fn run_on_stream_close_sync(
        &self,
        sni: &str,
        alpn: &str,
        client_ip: &str,
        status: i32,
    ) -> Result<(), WasmPluginError> {
        let mut store = self.new_store(self.stream_state(sni, alpn, client_ip))?;
        let instance = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|err| WasmPluginError::Trap(err.to_string()))?;
        let func = instance
            .get_typed_func::<i32, i32>(&store, "on_stream_close")
            .map_err(|err| WasmPluginError::Trap(err.to_string()))?;
        func.call(&mut store, status)
            .map_err(|err| WasmPluginError::Trap(err.to_string()))?;
        Ok(())
    }
}

fn is_forbidden_plugin_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

fn read_guest_bytes(
    caller: &mut Caller<'_, PluginHostState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<Vec<u8>> {
    let offset = usize::try_from(ptr).ok()?;
    let size = usize::try_from(len).ok()?;
    if size > max_len {
        return None;
    }
    let mem = caller.get_export("memory")?.into_memory()?;
    let mut out = vec![0u8; size];
    mem.read(&*caller, offset, &mut out).ok()?;
    Some(out)
}

fn write_guest_bytes(
    caller: &mut Caller<'_, PluginHostState>,
    ptr: i32,
    cap: i32,
    src: &[u8],
) -> i32 {
    let Ok(offset) = usize::try_from(ptr) else {
        return -1;
    };
    let Ok(capacity) = usize::try_from(cap) else {
        return -1;
    };
    let Some(mem) = caller
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory)
    else {
        return -1;
    };
    let to_write = src.len().min(capacity);
    if mem.write(&mut *caller, offset, &src[..to_write]).is_err() {
        return -1;
    }
    i32::try_from(to_write).unwrap_or(-1)
}

#[allow(clippy::too_many_lines)]
fn build_host_linker(engine: &Engine) -> Result<Linker<PluginHostState>, Error> {
    let mut linker = Linker::<PluginHostState>::new(engine);
    let map_err = |e: wasmi::errors::LinkerError| {
        Error::ConfigValidation(format!("initializing WASM host linker failed: {e}"))
    };

    linker
        .func_wrap(
            "env",
            "get_request_path",
            |mut caller: Caller<'_, PluginHostState>, ptr: i32, cap: i32| -> i32 {
                if !caller.data().caps.contains(&WasmCapability::ReadRequest) {
                    return -1;
                }
                let bytes = caller.data().path.as_bytes().to_vec();
                write_guest_bytes(&mut caller, ptr, cap, &bytes)
            },
        )
        .map_err(map_err)?;

    linker
        .func_wrap(
            "env",
            "get_request_method",
            |mut caller: Caller<'_, PluginHostState>, ptr: i32, cap: i32| -> i32 {
                if !caller.data().caps.contains(&WasmCapability::ReadRequest) {
                    return -1;
                }
                let bytes = caller.data().method.as_bytes().to_vec();
                write_guest_bytes(&mut caller, ptr, cap, &bytes)
            },
        )
        .map_err(map_err)?;

    linker
        .func_wrap(
            "env",
            "get_request_header",
            |mut caller: Caller<'_, PluginHostState>,
             name_ptr: i32,
             name_len: i32,
             val_ptr: i32,
             val_cap: i32|
             -> i32 {
                if !caller.data().caps.contains(&WasmCapability::ReadRequest) {
                    return -1;
                }
                let Some(name_bytes) = read_guest_bytes(
                    &mut caller,
                    name_ptr,
                    name_len,
                    MAX_PLUGIN_HEADER_NAME_BYTES,
                ) else {
                    return -1;
                };
                let Ok(hname) = HeaderName::from_bytes(&name_bytes) else {
                    return -1;
                };
                let Some(val) = caller
                    .data()
                    .req_headers
                    .get(&hname)
                    .map(|v| v.as_bytes().to_vec())
                else {
                    return 0;
                };
                write_guest_bytes(&mut caller, val_ptr, val_cap, &val)
            },
        )
        .map_err(map_err)?;

    linker
        .func_wrap(
            "env",
            "set_request_header",
            |mut caller: Caller<'_, PluginHostState>,
             name_ptr: i32,
             name_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> i32 {
                if caller.data().phase != HookPhase::Request
                    || !caller
                        .data()
                        .caps
                        .contains(&WasmCapability::MutateRequestHeaders)
                {
                    return -1;
                }
                if caller.data().mutations >= MAX_HEADER_MUTATIONS_PER_CALL {
                    return -1;
                }
                let Some(name_bytes) = read_guest_bytes(
                    &mut caller,
                    name_ptr,
                    name_len,
                    MAX_PLUGIN_HEADER_NAME_BYTES,
                ) else {
                    return -1;
                };
                let Ok(hname) = HeaderName::from_bytes(&name_bytes) else {
                    return -1;
                };
                if is_forbidden_plugin_header(&hname) {
                    return -1;
                }
                let Some(val_bytes) =
                    read_guest_bytes(&mut caller, val_ptr, val_len, MAX_PLUGIN_HEADER_VALUE_BYTES)
                else {
                    return -1;
                };
                let data = caller.data_mut();
                data.mutations += 1;
                if val_bytes.is_empty() {
                    data.req_headers.remove(&hname);
                    return 0;
                }
                let Ok(hval) = HeaderValue::from_bytes(&val_bytes) else {
                    return -1;
                };
                data.req_headers.insert(hname, hval);
                0
            },
        )
        .map_err(map_err)?;

    linker
        .func_wrap(
            "env",
            "set_response_header",
            |mut caller: Caller<'_, PluginHostState>,
             name_ptr: i32,
             name_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> i32 {
                if caller.data().phase != HookPhase::Response
                    || !caller
                        .data()
                        .caps
                        .contains(&WasmCapability::MutateResponseHeaders)
                {
                    return -1;
                }
                if caller.data().mutations >= MAX_HEADER_MUTATIONS_PER_CALL {
                    return -1;
                }
                let Some(name_bytes) = read_guest_bytes(
                    &mut caller,
                    name_ptr,
                    name_len,
                    MAX_PLUGIN_HEADER_NAME_BYTES,
                ) else {
                    return -1;
                };
                let Ok(hname) = HeaderName::from_bytes(&name_bytes) else {
                    return -1;
                };
                if is_forbidden_plugin_header(&hname) {
                    return -1;
                }
                let Some(val_bytes) =
                    read_guest_bytes(&mut caller, val_ptr, val_len, MAX_PLUGIN_HEADER_VALUE_BYTES)
                else {
                    return -1;
                };
                let data = caller.data_mut();
                data.mutations += 1;
                if val_bytes.is_empty() {
                    data.resp_headers.remove(&hname);
                    return 0;
                }
                let Ok(hval) = HeaderValue::from_bytes(&val_bytes) else {
                    return -1;
                };
                data.resp_headers.insert(hname, hval);
                0
            },
        )
        .map_err(map_err)?;

    linker
        .func_wrap(
            "env",
            "short_circuit",
            |mut caller: Caller<'_, PluginHostState>,
             status: i32,
             body_ptr: i32,
             body_len: i32|
             -> i32 {
                if caller.data().phase != HookPhase::Request
                    || !caller
                        .data()
                        .caps
                        .contains(&WasmCapability::ShortCircuitResponse)
                {
                    return -1;
                }
                let Ok(code_u16) = u16::try_from(status) else {
                    return -1;
                };
                if !(200..=599).contains(&code_u16) {
                    return -1;
                }
                let Ok(sc) = StatusCode::from_u16(code_u16) else {
                    return -1;
                };
                let Some(body) = read_guest_bytes(
                    &mut caller,
                    body_ptr,
                    body_len,
                    MAX_SHORT_CIRCUIT_BODY_BYTES,
                ) else {
                    return -1;
                };
                caller.data_mut().short_circuit = Some((sc, Bytes::from(body)));
                0
            },
        )
        .map_err(map_err)?;

    Ok(linker)
}
