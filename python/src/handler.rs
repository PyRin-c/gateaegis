//! Optional synchronous Python request decisions. Bodies stay on the Rust data path.

use std::sync::Arc;

use gateaegis_core::handler::BoxFuture;
use gateaegis_core::{
    ConnectionInfo, DefaultHandler, GateBody, ProxyHandler, RequestBody, RequestMeta,
    UpstreamPeerOverride,
};
use http::{HeaderValue, Request as HttpRequest, Response as HttpResponse, StatusCode, header};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use tokio::sync::Semaphore;

/// Snapshot of validated request metadata. Header names are lowercase, values are bytes.
#[pyclass(frozen, get_all, module = "gateaegis")]
pub(crate) struct Request {
    method: String,
    host: String,
    path: String,
    query: Option<String>,
    route_id: Option<String>,
    headers: Vec<(String, Vec<u8>)>,
}

/// Return a UTF-8 plain text response without forwarding this request.
#[pyclass(frozen, get_all, module = "gateaegis")]
pub(crate) struct Response {
    status: u16,
    body: String,
}

#[pymethods]
impl Response {
    #[new]
    fn new(status: u16, body: String) -> PyResult<Self> {
        if !(200..=599).contains(&status) {
            return Err(PyValueError::new_err(
                "expected a final HTTP status (200..599)",
            ));
        }
        Ok(Self { status, body })
    }
}

/// Choose a configured upstream by ID on a proxy route.
#[pyclass(frozen, get_all, module = "gateaegis")]
pub(crate) struct Upstream {
    name: String,
}

#[pymethods]
impl Upstream {
    #[new]
    fn new(name: String) -> PyResult<Self> {
        if name.is_empty() {
            return Err(PyValueError::new_err("empty upstream ID"));
        }
        Ok(Self { name })
    }
}

enum Decision {
    Continue,
    Reply(StatusCode, String),
    Route(String),
}

fn call_hook(callback: &Bound<'_, PyAny>, request: Request) -> PyResult<Decision> {
    let result = callback.call1((request,))?;
    if result.is_none() {
        Ok(Decision::Continue)
    } else if let Ok(response) = result.cast::<Response>() {
        let response = response.get();
        let status = StatusCode::from_u16(response.status)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Decision::Reply(status, response.body.clone()))
    } else if let Ok(upstream) = result.cast::<Upstream>() {
        Ok(Decision::Route(upstream.get().name.clone()))
    } else {
        Err(PyTypeError::new_err(
            "on_request must return None, Response or Upstream",
        ))
    }
}

pub(crate) struct PythonHandler {
    callback: Arc<Py<PyAny>>,
    slots: Arc<Semaphore>,
}

impl PythonHandler {
    pub(crate) fn new(callback: Py<PyAny>) -> Self {
        Self {
            callback: Arc::new(callback),
            // Leave Tokio's blocking pool available for core file and DNS operations.
            slots: Arc::new(Semaphore::new(16)),
        }
    }

    async fn decide(
        &self,
        meta: &RequestMeta,
        req: &mut HttpRequest<RequestBody>,
    ) -> Option<Decision> {
        let permit = self.slots.clone().acquire_owned().await.ok()?;
        let callback = self.callback.clone();
        let request = Request {
            method: req.method().to_string(),
            host: meta.host.clone(),
            path: meta.normalized_path.clone(),
            query: req.uri().query().map(str::to_owned),
            route_id: meta.matched_route_id.clone(),
            headers: req
                .headers()
                .iter()
                .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
                .collect(),
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Python::try_attach(|py| {
                let callback = callback.bind(py);
                match call_hook(callback, request) {
                    Ok(decision) => Some(decision),
                    Err(err) => {
                        err.write_unraisable(py, Some(callback));
                        None
                    }
                }
            })
            .flatten()
        })
        .await
        .ok()
        .flatten()
    }
}

impl ProxyHandler for PythonHandler {
    type Ctx = Option<String>;

    fn new_ctx(&self) -> Self::Ctx {
        None
    }

    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        req: &'a mut HttpRequest<RequestBody>,
    ) -> BoxFuture<'a, Option<HttpResponse<GateBody>>> {
        Box::pin(async move {
            let (status, body) = match self.decide(meta, req).await {
                Some(Decision::Continue) => return None,
                Some(Decision::Route(name)) => {
                    *ctx = Some(name);
                    return None;
                }
                Some(Decision::Reply(status, body)) => (status, body),
                None => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "request hook failed\n".to_owned(),
                ),
            };
            let mut response = HttpResponse::new(GateBody::full(body));
            *response.status_mut() = status;
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            Some(response)
        })
    }

    fn upstream_peer<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        _req: &'a HttpRequest<RequestBody>,
        _default: &'a str,
    ) -> BoxFuture<'a, Option<UpstreamPeerOverride>> {
        Box::pin(async move {
            ctx.take().map(|name| UpstreamPeerOverride {
                upstream: Some(name),
                preferred_endpoint: None,
            })
        })
    }

    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: HttpRequest<RequestBody>,
    ) -> BoxFuture<'a, HttpResponse<GateBody>> {
        Box::pin(async move {
            DefaultHandler
                .handle_request(conn, meta, &mut (), req)
                .await
        })
    }
}
