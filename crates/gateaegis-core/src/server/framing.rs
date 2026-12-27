//! Observe only the message boundaries needed to enforce the single framing
//! field policy before Hyper normalizes HTTP/1 headers. No payload buffering,
//! no decoding, and no request dispatch here. Hyper still validates the wire.

use std::io;

#[derive(Default)]
pub(super) struct Framing {
    phase: Phase,
    field: Option<Field>,
    length: u64,
    name: [u8; 17], // longest relevant name is Transfer-Encoding
    pos: usize,
}

#[derive(Default)]
enum Phase {
    #[default]
    Request,
    Headers,
    Length,
    SkipValue,
    Fixed,
    ChunkSize,
    ChunkExtension,
    ChunkData,
    Trailers,
}

enum Field {
    Length,
    Transfer,
}

impl Framing {
    // Only valid HTTP/1 messages can reach a subsequent request in Hyper.
    // In particular, Hyper rejects invalid chunk delimiters and transfer
    // codings without a final chunked. Its parser owns all syntax decisions.
    pub(super) fn check(&mut self, mut input: &[u8]) -> io::Result<()> {
        while !input.is_empty() {
            if matches!(self.phase, Phase::Fixed | Phase::ChunkData) {
                let n = usize::try_from(self.length)
                    .unwrap_or(usize::MAX)
                    .min(input.len());
                input = &input[n..];
                self.length -= n as u64;
                if self.length == 0 {
                    self.phase = if matches!(self.phase, Phase::Fixed) {
                        Phase::Request
                    } else {
                        Phase::ChunkSize
                    };
                }
                continue;
            }
            let end = input.iter().position(|&b| b == b'\n');
            let part = &input[..end.unwrap_or(input.len())];
            let part = part.strip_suffix(b"\r").unwrap_or(part);
            self.line_part(part)?;
            let Some(end) = end else { break };
            input = &input[end + 1..];
            self.end_line()?;
            self.pos = 0;
        }
        Ok(())
    }

    fn line_part(&mut self, part: &[u8]) -> io::Result<()> {
        if part.is_empty() {
            return Ok(());
        }
        match self.phase {
            Phase::Request | Phase::Trailers => self.pos = 1,
            Phase::Headers => {
                // Ignore unrelated field values, including header-like text.
                let space = self.name.len() - self.pos;
                let prefix = &part[..part.len().min(space + 1)];
                let colon = prefix.iter().position(|&b| b == b':');
                let len = colon.unwrap_or(prefix.len());
                if len > space {
                    self.phase = Phase::SkipValue;
                    return Ok(());
                }
                self.name[self.pos..self.pos + len].copy_from_slice(&prefix[..len]);
                self.pos += len;
                if colon.is_none() {
                    return Ok(());
                }
                let name = &self.name[..self.pos];
                let field = if name.eq_ignore_ascii_case(b"content-length") {
                    self.phase = Phase::Length;
                    Field::Length
                } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                    self.phase = Phase::SkipValue;
                    Field::Transfer
                } else {
                    self.phase = Phase::SkipValue;
                    return Ok(());
                };
                if self.field.replace(field).is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ambiguous HTTP/1 body framing",
                    ));
                }
                if matches!(self.phase, Phase::Length) {
                    self.digits(&part[len + 1..], 10)?;
                }
            }
            Phase::Length => self.digits(part, 10)?,
            Phase::ChunkSize => {
                let n = part
                    .iter()
                    .position(|b| matches!(b, b';' | b' ' | b'\t'))
                    .unwrap_or(part.len());
                self.digits(&part[..n], 16)?;
                if n < part.len() {
                    self.phase = Phase::ChunkExtension;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn digits(&mut self, bytes: &[u8], radix: u32) -> io::Result<()> {
        for &b in bytes {
            if radix == 10 && matches!(b, b' ' | b'\t') {
                continue;
            }
            self.length = char::from(b)
                .to_digit(radix)
                .and_then(|v| {
                    self.length
                        .checked_mul(u64::from(radix))?
                        .checked_add(u64::from(v))
                })
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP/1 length")
                })?;
        }
        Ok(())
    }

    fn end_line(&mut self) -> io::Result<()> {
        match self.phase {
            Phase::Request if self.pos != 0 => self.phase = Phase::Headers,
            Phase::Headers if self.pos == 0 => {
                self.phase = match self.field.take() {
                    Some(Field::Transfer) => Phase::ChunkSize,
                    Some(Field::Length) if self.length > 0 => Phase::Fixed,
                    _ => Phase::Request,
                };
            }
            Phase::Length | Phase::SkipValue => self.phase = Phase::Headers,
            Phase::ChunkSize | Phase::ChunkExtension => {
                if self.length == 0 {
                    self.phase = Phase::Trailers;
                } else {
                    // Include the two bytes after each non-final chunk.
                    self.length = self.length.checked_add(2).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "oversized HTTP/1 chunk")
                    })?;
                    self.phase = Phase::ChunkData;
                }
            }
            Phase::Trailers if self.pos == 0 => self.phase = Phase::Request,
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(data: &[u8]) {
        for width in 1..=data.len() {
            let mut guard = Framing::default();
            for part in data.chunks(width) {
                assert!(guard.check(part).is_ok(), "valid message split at {width}");
            }
            assert!(matches!(guard.phase, Phase::Request));
            assert_eq!(guard.pos, 0);
            assert!(guard.field.is_none());
        }
    }

    #[test]
    fn framing_skips_body_extensions_and_trailers_across_reads() {
        let payload = "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n";
        let next = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let first = format!(
            "\r\nPOST / HTTP/1.1\r\nContent-Length:\t{} \r\nX-Test: Transfer-Encoding: test\r\n\r\n{payload}{next}",
            payload.len()
        );
        valid(first.as_bytes());
        let chunked = format!(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{:X};name=value\r\n{payload}\r\n1\r\n!\r\n0\r\nX-End: a\r\n\r\n{next}",
            payload.len()
        );
        valid(chunked.as_bytes());
        valid(b"GET / HTTP/1.1\nHost: example\nContent-Length: 0\n\n");
    }

    #[test]
    fn duplicate_framing_is_rejected_even_after_a_complete_request() {
        let prefix = "POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        let cl = "cOnTent-length: 5";
        let te = "Transfer-ENCODING: chunked";
        for (one, two) in [(cl, te), (te, cl), (cl, cl), (te, te)] {
            let data =
                format!("{prefix}POST / HTTP/1.1\r\n{one}\r\nX-Test: other\r\n{two}\r\n\r\n");
            for cut in 0..=data.len() {
                let mut guard = Framing::default();
                let (a, b) = data.as_bytes().split_at(cut);
                assert!(guard.check(a).and_then(|()| guard.check(b)).is_err());
            }
        }
    }
}
