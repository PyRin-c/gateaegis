//! Native control of a GateAegis instance in the calling Python process.

#![forbid(unsafe_code)]

mod handler;

use std::collections::BTreeMap;
use std::path::PathBuf;

use gateaegis_core::{Config, Error, ServerBuilder, ServerHandle};
use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use tokio::runtime::Runtime;

fn server_error(error: &Error) -> PyErr {
    match error {
        Error::Io { .. } => PyOSError::new_err(error.to_string()),
        Error::ConfigParse(_) | Error::ConfigValidation(_) => {
            PyValueError::new_err(error.to_string())
        }
        _ => PyRuntimeError::new_err(error.to_string()),
    }
}

// The Python facade sends a JSON string for a dict, and a pathlib.Path for a file.
#[derive(FromPyObject)]
enum Source {
    Json(String),
    File(PathBuf),
}

fn parse_dict(json: &str) -> PyResult<Config> {
    let config: Config = serde_json::from_str(json)
        .map_err(|err| PyValueError::new_err(format!("invalid GateAegis config: {err}")))?;
    if !config.include.is_empty() {
        return Err(PyValueError::new_err("include requires a TOML file"));
    }
    Ok(config)
}

impl Source {
    fn builder(self) -> PyResult<ServerBuilder> {
        match self {
            Self::File(path) => {
                let config = Config::load_file(&path).map_err(|err| server_error(&err))?;
                Ok(ServerBuilder::new(config).with_config_path(path))
            }
            Self::Json(json) => Ok(ServerBuilder::new(parse_dict(&json)?)),
        }
    }
}

// Waiting for a drain from the request being drained would deadlock.
fn check_control_thread() -> PyResult<()> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(PyRuntimeError::new_err(
            "call server lifecycle methods outside request callbacks and Tokio runtimes",
        ));
    }
    Ok(())
}

// Python executor threads can have a 128 KiB stack on musl. Building the
// configuration and polling the lifecycle futures can exceed that even in
// release builds. Keep the caller's Tokio check and release the GIL before
// waiting for a scoped thread, without changing Python's global stack size.
fn lifecycle<T: Send>(py: Python<'_>, op: impl FnOnce() -> PyResult<T> + Send) -> PyResult<T> {
    py.detach(move || {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("gateaegis-control".into())
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, op)?
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
        })
    })
}

struct Running {
    handle: ServerHandle,
    runtime: Runtime,
}

#[pyclass]
#[derive(Default)]
struct NativeServer {
    running: Option<Running>,
}

impl NativeServer {
    fn active(&self) -> PyResult<&Running> {
        self.running
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("server is not running"))
    }
}

#[pymethods]
impl NativeServer {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn start(
        &mut self,
        py: Python<'_>,
        source: Source,
        callback: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        check_control_thread()?;
        if self.running.is_some() {
            return Err(PyRuntimeError::new_err("server is already running"));
        }
        lifecycle(py, move || {
            let mut builder = source.builder()?;
            if let Some(callback) = callback {
                builder = builder.with_handler(handler::PythonHandler::new(callback));
            }
            let runtime = Runtime::new()?;
            let handle = runtime
                .block_on(async { builder.build()?.start().await })
                .map_err(|err| server_error(&err))?;
            self.running = Some(Running { handle, runtime });
            Ok(())
        })
    }

    fn reload(&mut self, py: Python<'_>, source: Source) -> PyResult<u64> {
        check_control_thread()?;
        let running = self.active()?;
        lifecycle(py, move || {
            let result = match source {
                Source::File(path) => running
                    .runtime
                    .block_on(running.handle.reload_from_file(&path, false)),
                Source::Json(json) => running
                    .runtime
                    .block_on(running.handle.reload_config(parse_dict(&json)?, false)),
            };
            result
                .map(|outcome| outcome.generation)
                .map_err(|err| server_error(&err))
        })
    }

    fn stop(&mut self, py: Python<'_>) -> PyResult<()> {
        check_control_thread()?;
        lifecycle(py, move || {
            if let Some(Running { handle, runtime }) = self.running.take() {
                let result = runtime.block_on(handle.shutdown_gracefully());
                // A Python callback can outlive the core's graceful shutdown deadline.
                runtime.shutdown_background();
                result.map_err(|err| server_error(&err))?;
            }
            Ok(())
        })
    }

    #[getter]
    fn running(&self) -> bool {
        self.running.is_some()
    }

    #[getter]
    fn addresses(&self) -> PyResult<BTreeMap<String, (String, u16)>> {
        Ok(self
            .active()?
            .handle
            .bound_listeners()
            .iter()
            .map(|listener| {
                let addr = listener.local_addr;
                (listener.id.clone(), (addr.ip().to_string(), addr.port()))
            })
            .collect())
    }

    #[getter]
    fn generation(&self) -> PyResult<u64> {
        Ok(self.active()?.handle.current_generation())
    }
}

impl Drop for NativeServer {
    fn drop(&mut self) {
        // Never join threads which may be waiting to attach to Python during GC.
        if let Some(Running { handle, runtime }) = self.running.take() {
            drop(handle);
            runtime.shutdown_background();
        }
    }
}

#[pymodule(name = "_native")]
fn native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<NativeServer>()?;
    module.add_class::<handler::Request>()?;
    module.add_class::<handler::Response>()?;
    module.add_class::<handler::Upstream>()?;
    Ok(())
}
