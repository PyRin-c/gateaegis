//! One pending request per invitation. Approval and retrieval use separate capabilities.
use super::{
    Authority, Bytes, Device, GateBody, Instant, Mutex, Options, Path, Registry, Response, Result,
    StatusCode, Zeroizing, device_authority, error, fs, html, load_site, p12, page, token,
};
use crate::site::Password;
use gateaegis_core::acme::local::DeviceRequest;

enum Delivery {
    Export(Zeroizing<Vec<u8>>, Device),
    Sign,
}

struct Request {
    decision: String,
    ticket: String,
    code: String,
    approved: bool,
    filename: &'static str,
    csr: Option<DeviceRequest>,
}

impl Request {
    fn new(filename: &'static str, csr: Option<DeviceRequest>) -> Result<Self> {
        let mut bytes = [0; 4];
        gateaegis_tls::fill_os_random(&mut bytes)?;
        Ok(Self {
            decision: token()?,
            ticket: token()?,
            code: hex::encode_upper(bytes),
            approved: false,
            filename,
            csr,
        })
    }

    fn wait(&self) -> Response<GateBody> {
        let mut response = if self.csr.is_some() {
            Response::new(GateBody::full(format!("{} {}", self.ticket, self.code)))
        } else {
            html(page::pickup(&self.code, &self.ticket, self.filename).into())
        };
        *response.status_mut() = StatusCode::ACCEPTED;
        response
    }
}

struct State {
    delivery: Option<(Delivery, Authority)>,
    request: Option<Request>,
}

pub(super) struct Enrollment {
    name: String,
    trust: String,
    state: Mutex<State>,
    previous: Option<Device>,
}

pub(super) struct Claim {
    delivery: Delivery,
    signer: Authority,
    previous: Option<Device>,
    request: Request,
    name: String,
    trust: String,
}

pub(super) enum ClaimError {
    Status(StatusCode),
    Waiting(String),
}

impl From<StatusCode> for ClaimError {
    fn from(value: StatusCode) -> Self {
        Self::Status(value)
    }
}

impl Enrollment {
    pub(super) fn replaces(&self) -> bool {
        self.previous.is_some()
    }

    pub(super) fn prepare(opts: &Options, name: &str, pass: &Password) -> Result<Self> {
        let previous = Registry::check(&opts.dir, name, opts.replace)?;
        let trust = fs::read_to_string(opts.dir.join("devices.pem"))?;
        let signer = device_authority(&opts.dir, pass)?;
        signer.validate_device(name)?;
        let delivery = if opts.on_device {
            Delivery::Sign
        } else {
            let (data, device) = p12(&signer, name, opts.password_file.as_deref(), pass)?;
            Delivery::Export(Zeroizing::new(data), device)
        };
        Ok(Self {
            name: name.into(),
            trust,
            previous,
            state: Mutex::new(State {
                delivery: Some((delivery, signer)),
                request: None,
            }),
        })
    }

    pub(super) fn approval(&self, file: &str, read: bool) -> Response<GateBody> {
        let Ok(mut state) = self.state.lock() else {
            return error(StatusCode::SERVICE_UNAVAILABLE);
        };
        if read {
            if file != "approval" {
                return error(StatusCode::NOT_FOUND);
            }
            let details = state
                .request
                .as_ref()
                .map(|r| (r.code.as_str(), r.decision.as_str(), r.approved));
            return html(page::approval(&self.name, self.replaces(), details).into());
        }
        let Some((action, id)) = file.split_once('/') else {
            return error(StatusCode::NOT_FOUND);
        };
        let Some(req) = state.request.as_mut().filter(|r| r.decision == id) else {
            return error(StatusCode::CONFLICT);
        };
        match action {
            "approve" if !req.approved => req.approved = true,
            "deny" => state.request = None,
            _ => return error(StatusCode::CONFLICT),
        }
        let mut response = error(StatusCode::SEE_OTHER);
        response.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_static("../approval"),
        );
        response
    }

    pub(super) fn request(
        &self,
        filename: &'static str,
        csr: Option<DeviceRequest>,
    ) -> Response<GateBody> {
        let Ok(mut state) = self.state.lock() else {
            return error(StatusCode::SERVICE_UNAVAILABLE);
        };
        if state.request.is_some() || state.delivery.is_none() {
            return error(StatusCode::CONFLICT);
        }
        if matches!(state.delivery, Some((Delivery::Sign, _))) != csr.is_some() {
            return error(StatusCode::BAD_REQUEST);
        }
        let Ok(req) = Request::new(filename, csr) else {
            return error(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let response = req.wait();
        state.request = Some(req);
        response
    }

    pub(super) fn claim(
        &self,
        ticket: &str,
        filename: &str,
    ) -> std::result::Result<Claim, ClaimError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let req = state
            .request
            .as_ref()
            .filter(|r| r.ticket == ticket && r.filename == filename)
            .ok_or(StatusCode::GONE)?;
        if !req.approved {
            return Err(if req.csr.is_some() {
                StatusCode::TOO_EARLY.into()
            } else {
                ClaimError::Waiting(req.code.clone())
            });
        }
        let (delivery, signer) = state.delivery.take().ok_or(StatusCode::GONE)?;
        Ok(Claim {
            delivery,
            signer,
            previous: self.previous.clone(),
            request: state.request.take().ok_or(StatusCode::GONE)?,
            name: self.name.clone(),
            trust: self.trust.clone(),
        })
    }
}

impl Claim {
    // Register before replying. GETs, denied requests and unclaimed approvals cannot issue.
    pub(super) fn register(self, dir: &Path, generation: &str, expires: Instant) -> Result<Bytes> {
        let (data, device) = match self.delivery {
            Delivery::Export(data, device) => (Bytes::from_owner(data), device),
            Delivery::Sign => {
                let (der, serial) = self
                    .signer
                    .sign_device(&self.name, &self.request.csr.ok_or("missing CSR")?)?;
                (Bytes::from(der), Device::new(serial))
            }
        };
        let registry = Registry::open(dir)?;
        if load_site(dir)?.generation != generation
            || fs::read_to_string(dir.join("devices.pem"))? != self.trust
            || Instant::now() >= expires
        {
            return Err("device assignment changed or expired".into());
        }
        registry.register(self.name, device, self.previous, &self.signer)?;
        Ok(data)
    }
}
