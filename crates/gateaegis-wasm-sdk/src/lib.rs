#![doc = include_str!("../README.md")]
//!
//! ## Host interface
//!
//! The SDK keeps the guest API typed and bounded. A guest implements [`Host`] in its ABI glue,
//! then uses [`RequestContext`] and [`ResponseContext`] in exported `on_request` and
//! `on_response` functions. The host-side ABI names and return conventions are documented by the
//! trait methods, so guest business logic can be tested on the native target without importing
//! `std` or a WASM runtime.

#![no_std]
#![forbid(unsafe_code)]

/// Maximum bytes the SDK asks a host for in one request field.
pub const MAX_FIELD_BYTES: usize = 4096;
/// Pseudo-header containing the SNI observed by a TCP stream listener (empty when absent).
pub const STREAM_SNI_HEADER: &[u8] = b"x-gateaegis-stream-sni";
/// Pseudo-header containing the first ALPN value observed by a TCP stream listener (empty when absent).
pub const STREAM_ALPN_HEADER: &[u8] = b"x-gateaegis-stream-alpn";
/// Pseudo-header containing the effective client IP address.
pub const STREAM_CLIENT_IP_HEADER: &[u8] = b"x-gateaegis-stream-client-ip";

/// Guest-visible error returned by a bounded host operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The host denied the requested capability or operation.
    Denied,
    /// The output buffer was too small or the host returned malformed data.
    Invalid,
    /// The guest supplied a value outside the host ABI limits.
    TooLarge,
}

/// Capability-bounded host calls implemented by the guest ABI glue.
pub trait Host {
    /// Read the normalized request path into `out`, returning the number of bytes written.
    fn request_path(&self, out: &mut [u8]) -> Result<usize, Error>;
    /// Read the request method into `out`.
    fn request_method(&self, out: &mut [u8]) -> Result<usize, Error>;
    /// Read one request header into `out`.
    fn request_header(&self, name: &[u8], out: &mut [u8]) -> Result<usize, Error>;
    /// Mutate one non-framing request header. Empty `value` removes the header.
    fn set_request_header(&self, name: &[u8], value: &[u8]) -> Result<(), Error>;
    /// Mutate one non-framing response header. Empty `value` removes the header.
    fn set_response_header(&self, name: &[u8], value: &[u8]) -> Result<(), Error>;
    /// Short-circuit the request with a bounded response body.
    fn short_circuit(&self, status: u16, body: &[u8]) -> Result<(), Error>;
}

fn read_field(
    out: &mut [u8],
    operation: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<usize, Error> {
    let cap = out.len().min(MAX_FIELD_BYTES);
    let n = operation(&mut out[..cap])?;
    if n > cap {
        return Err(Error::Invalid);
    }
    Ok(n)
}

/// Safe request helper passed to guest request hooks.
pub struct RequestContext<'a, H: Host + ?Sized> {
    host: &'a H,
}

impl<'a, H: Host + ?Sized> RequestContext<'a, H> {
    /// Construct a request context around the host ABI.
    pub const fn new(host: &'a H) -> Self {
        Self { host }
    }

    /// Read the request path into a caller-owned buffer.
    pub fn path(&self, out: &mut [u8]) -> Result<usize, Error> {
        read_field(out, |buf| self.host.request_path(buf))
    }

    /// Read the request method into a caller-owned buffer.
    pub fn method(&self, out: &mut [u8]) -> Result<usize, Error> {
        read_field(out, |buf| self.host.request_method(buf))
    }

    /// Read one request header into a caller-owned buffer.
    pub fn header(&self, name: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if name.len() > 128 {
            return Err(Error::TooLarge);
        }
        read_field(out, |buf| self.host.request_header(name, buf))
    }

    /// Set or remove a request header through the capability gate.
    pub fn set_header(&self, name: &[u8], value: &[u8]) -> Result<(), Error> {
        if name.len() > 128 || value.len() > MAX_FIELD_BYTES {
            return Err(Error::TooLarge);
        }
        self.host.set_request_header(name, value)
    }

    /// Short-circuit with a bounded response body.
    pub fn respond(&self, status: u16, body: &[u8]) -> Result<(), Error> {
        if !(200..=599).contains(&status) {
            return Err(Error::Invalid);
        }
        if body.len() > 64 * 1024 {
            return Err(Error::TooLarge);
        }
        self.host.short_circuit(status, body)
    }
}

/// Safe metadata helper passed to TCP stream-open and stream-close hooks.
///
/// Stream hooks use the same bounded host ABI as HTTP request hooks. The three pseudo-header
/// constants above expose SNI, ALPN, and effective client IP without permitting stream hooks to
/// mutate request/response headers or synthesize an HTTP response.
pub struct StreamContext<'a, H: Host + ?Sized> {
    request: RequestContext<'a, H>,
}

impl<'a, H: Host + ?Sized> StreamContext<'a, H> {
    /// Construct a stream context around the host ABI.
    pub const fn new(host: &'a H) -> Self {
        Self {
            request: RequestContext::new(host),
        }
    }

    /// Read the SNI metadata into a caller-owned buffer.
    pub fn sni(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.request.header(STREAM_SNI_HEADER, out)
    }

    /// Read the first ALPN metadata into a caller-owned buffer.
    pub fn alpn(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.request.header(STREAM_ALPN_HEADER, out)
    }

    /// Read the effective client IP metadata into a caller-owned buffer.
    pub fn client_ip(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.request.header(STREAM_CLIENT_IP_HEADER, out)
    }
}

/// Safe response helper passed to guest response hooks.
pub struct ResponseContext<'a, H: Host + ?Sized> {
    host: &'a H,
}

impl<'a, H: Host + ?Sized> ResponseContext<'a, H> {
    /// Construct a response context around the host ABI.
    pub const fn new(host: &'a H) -> Self {
        Self { host }
    }

    /// Set or remove a response header through the capability gate.
    pub fn set_header(&self, name: &[u8], value: &[u8]) -> Result<(), Error> {
        if name.len() > 128 || value.len() > MAX_FIELD_BYTES {
            return Err(Error::TooLarge);
        }
        self.host.set_response_header(name, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHost;
    impl Host for MockHost {
        fn request_path(&self, out: &mut [u8]) -> Result<usize, Error> {
            Ok(out.len())
        }
        fn request_method(&self, out: &mut [u8]) -> Result<usize, Error> {
            Ok(out.len() + 1)
        }
        fn request_header(&self, name: &[u8], out: &mut [u8]) -> Result<usize, Error> {
            if name != STREAM_SNI_HEADER {
                return Err(Error::Denied);
            }
            out.get_mut(..4)
                .ok_or(Error::Invalid)?
                .copy_from_slice(b"edge");
            Ok(4)
        }
        fn set_request_header(&self, _: &[u8], _: &[u8]) -> Result<(), Error> {
            Err(Error::Denied)
        }
        fn set_response_header(&self, _: &[u8], _: &[u8]) -> Result<(), Error> {
            Err(Error::Denied)
        }
        fn short_circuit(&self, _: u16, _: &[u8]) -> Result<(), Error> {
            Ok(())
        }
    }

    #[test]
    fn checked_reads_and_stream_metadata() {
        let req = RequestContext::new(&MockHost);
        assert_eq!(req.path(&mut [0; MAX_FIELD_BYTES + 1]), Ok(MAX_FIELD_BYTES));
        assert_eq!(req.method(&mut [0; 3]), Err(Error::Invalid));
        let stream = StreamContext::new(&MockHost);
        let mut sni = [0; 4];
        assert_eq!(stream.sni(&mut sni), Ok(4));
        assert_eq!(&sni, b"edge");
        assert_eq!(stream.alpn(&mut sni), Err(Error::Denied));
        assert_eq!(req.respond(100, b""), Err(Error::Invalid));
        assert_eq!(req.respond(403, b"denied"), Ok(()));
        assert_eq!(
            ResponseContext::new(&MockHost).set_header(&[b'a'; 129], b""),
            Err(Error::TooLarge)
        );
    }
}
