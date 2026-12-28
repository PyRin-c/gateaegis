//! A send boundary for a single publication request on a dedicated HTTP/2 connection.

use std::{
    io,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll, ready},
};

use http::StatusCode;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::either::Either;

use super::{
    AttemptError, DialedTransport, H2Sender, PublicationDeadline, SendProgress, h2_client_builder,
};

pub(super) async fn handshake(
    dialed: DialedTransport,
    deadline: PublicationDeadline,
    progress: SendProgress,
    attempt_progress: SendProgress,
) -> Result<H2Sender, AttemptError> {
    let io = match dialed {
        DialedTransport::Plain(tcp) => Either::Left(tcp),
        DialedTransport::Tls { stream, .. } => Either::Right(stream),
    };
    let io = PublicationIo {
        inner: io,
        deadline,
        progress,
        attempt_progress,
        // RFC 9113 client connection preface, followed by length-prefixed frames.
        remaining: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len(),
        frame_header: [0; 9],
        header_written: 0,
        started: false,
    };
    let (sender, conn) = h2_client_builder()
        .initial_max_send_streams(0)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|_| AttemptError {
            status: StatusCode::BAD_GATEWAY,
            reason: "upstream HTTP/2 handshake failed",
            retryable_failure: true,
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

// Hyper accepts requests before the peer grants a stream slot. Gate the actual first HEADERS
// frame on a dedicated connection so an expired request can never interrupt other streams.
struct PublicationIo<T> {
    inner: T,
    deadline: PublicationDeadline,
    progress: SendProgress,
    attempt_progress: SendProgress,
    remaining: usize,
    frame_header: [u8; 9],
    header_written: usize,
    started: bool,
}

impl<T: AsyncRead + Unpin> AsyncRead for PublicationIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PublicationIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let io = self.get_mut();
        if io.started || bytes.is_empty() {
            return Pin::new(&mut io.inner).poll_write(cx, bytes);
        }
        if io
            .deadline
            .expired_at(time::OffsetDateTime::now_utc())
            .is_some()
        {
            return Poll::Ready(Err(io::Error::other("publication deadline elapsed")));
        }
        if io.remaining > 0 {
            let written = ready!(
                Pin::new(&mut io.inner).poll_write(cx, &bytes[..bytes.len().min(io.remaining)])
            )?;
            io.remaining -= written;
            return Poll::Ready(Ok(written));
        }

        let start = io.header_written;
        let limit = bytes.len().min(io.frame_header.len() - start);
        let written = ready!(Pin::new(&mut io.inner).poll_write(cx, &bytes[..limit]))?;
        let end = start + written;
        io.frame_header[start..end].copy_from_slice(&bytes[..written]);
        io.header_written = end;
        if end == io.frame_header.len() {
            let [a, b, c, frame_type, ..] = io.frame_header;
            io.header_written = 0;
            io.remaining = ((usize::from(a) << 16) | (usize::from(b) << 8)) | usize::from(c);
            if frame_type == 0x01 {
                io.started = true;
                io.attempt_progress.0.store(true, Ordering::Release);
                io.progress.0.store(true, Ordering::Release);
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publication::PublicationWindow;
    use time::{Duration, OffsetDateTime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const SETTINGS: &[u8; 15] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
    const HEADERS: &[u8; 10] = &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x82];

    fn bound(end: OffsetDateTime) -> Option<PublicationDeadline> {
        PublicationWindow {
            ends_at: Some(end),
            ..PublicationWindow::default()
        }
        .decide(&http::HeaderMap::new(), end - Duration::seconds(1))
        .ok()?
        .deadline
    }

    #[tokio::test]
    async fn control_frames_do_not_start_a_request_and_partial_headers_remain_gated() {
        let (wire, mut peer) = tokio::io::duplex(128);
        let now = OffsetDateTime::now_utc();
        let Some(open) = bound(now + Duration::hours(1)) else {
            unreachable!()
        };
        let Some(closed) = bound(now - Duration::hours(1)) else {
            unreachable!()
        };
        let mut io: PublicationIo<DuplexStream> = PublicationIo {
            inner: wire,
            deadline: open,
            progress: SendProgress::default(),
            attempt_progress: SendProgress::default(),
            remaining: PREFACE.len(),
            frame_header: [0; 9],
            header_written: 0,
            started: false,
        };
        for byte in PREFACE.iter().chain(SETTINGS).chain(&HEADERS[..8]) {
            assert!(io.write_all(std::slice::from_ref(byte)).await.is_ok());
        }
        assert!(!io.progress.started());
        io.deadline = closed;
        assert!(io.write_all(&HEADERS[8..]).await.is_err());
        io.deadline = open;
        assert!(io.write_all(&HEADERS[8..9]).await.is_ok());
        assert!(io.progress.started());
        io.deadline = closed;
        assert!(io.write_all(&HEADERS[9..]).await.is_ok());
        drop(io);

        let mut bytes = Vec::new();
        assert!(peer.read_to_end(&mut bytes).await.is_ok());
        assert_eq!(
            bytes,
            [PREFACE.as_slice(), SETTINGS.as_slice(), HEADERS.as_slice()].concat()
        );
    }
}
