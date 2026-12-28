//! Keeps empty DATA out of the upstream client's response body decoder.

use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::quic::{self, BidiStream as _, StreamErrorIncoming, StreamId};

tokio::task_local! {
    // Only active while reading DATA, after final response headers and before trailers.
    // The receive adapter yields at frame boundaries so h3 cannot prefetch a frame
    // that belongs to a different phase.
    pub(super) static DISCARD_EMPTY_DATA: ();
}

pub(super) struct ResponseBidi {
    send: h3_quinn::SendStream<Bytes>,
    recv: ResponseRecv,
}

impl ResponseBidi {
    pub(super) fn new(stream: h3_quinn::BidiStream<Bytes>, request_stream: bool) -> Self {
        let (send, recv) = stream.split();
        Self {
            send,
            recv: ResponseRecv {
                inner: recv,
                frames: request_stream.then(FrameBoundaries::default),
            },
        }
    }
}

impl quic::BidiStream<Bytes> for ResponseBidi {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = ResponseRecv;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl quic::SendStream<Bytes> for ResponseBidi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<quic::WriteBuf<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, error_code: u64) {
        self.send.reset(error_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl quic::RecvStream for ResponseBidi {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

pub(super) struct ResponseRecv {
    inner: h3_quinn::RecvStream,
    frames: Option<FrameBoundaries>,
}

impl quic::RecvStream for ResponseRecv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let Some(frames) = &mut self.frames else {
            return self.inner.poll_data(cx);
        };
        let discard_empty = DISCARD_EMPTY_DATA.try_with(|()| ()).is_ok();
        // Yield even when the peer has sent a large run of empty frames in one
        // QUIC chunk. The caller's idle and total deadlines still apply.
        for _ in 0..32 {
            match frames.next(discard_empty) {
                Segment::Bytes(bytes) => return Poll::Ready(Ok(Some(bytes))),
                Segment::Discarded => (),
                Segment::NeedInput if frames.eof => return Poll::Ready(Ok(None)),
                Segment::NeedInput => {
                    let Some(bytes) = ready!(self.inner.poll_data(cx))? else {
                        frames.eof = true;
                        return Poll::Ready(Ok(frames.incomplete_header()));
                    };
                    frames.chunk = bytes;
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

enum Segment {
    Bytes(Bytes),
    Discarded,
    NeedInput,
}

#[derive(Default)]
struct FrameBoundaries {
    chunk: Bytes,
    payload_left: u64,
    // One QUIC varint each for the frame type and length.
    partial_header: [u8; 16],
    partial_len: usize,
    eof: bool,
}

impl FrameBoundaries {
    fn next(&mut self, discard_empty: bool) -> Segment {
        if self.chunk.is_empty() {
            return Segment::NeedInput;
        }
        if self.payload_left != 0 {
            let count = self.take_payload(self.chunk.len());
            return Segment::Bytes(self.chunk.split_to(count));
        }

        // Common case: return a slice of the QUIC chunk without copying the header or payload.
        if self.partial_len == 0
            && let Some((frame_type, length, header_len)) = frame_header(&self.chunk)
        {
            if discard_empty && frame_type == 0 && length == 0 {
                self.chunk.advance(header_len);
                return Segment::Discarded;
            }
            self.payload_left = length;
            let payload = self.take_payload(self.chunk.len() - header_len);
            return Segment::Bytes(self.chunk.split_to(header_len + payload));
        }

        // Only a header split across QUIC chunks needs scratch storage.
        while self.chunk.has_remaining() {
            self.partial_header[self.partial_len] = self.chunk.get_u8();
            self.partial_len += 1;
            if let Some((frame_type, length, _)) =
                frame_header(&self.partial_header[..self.partial_len])
            {
                let size = std::mem::take(&mut self.partial_len);
                if discard_empty && frame_type == 0 && length == 0 {
                    return Segment::Discarded;
                }
                self.payload_left = length;
                return Segment::Bytes(Bytes::copy_from_slice(&self.partial_header[..size]));
            }
        }
        Segment::NeedInput
    }

    fn take_payload(&mut self, available: usize) -> usize {
        let count = available.min(usize::try_from(self.payload_left).unwrap_or(usize::MAX));
        self.payload_left -= count as u64;
        count
    }

    fn incomplete_header(&mut self) -> Option<Bytes> {
        // Give h3 any truncated header before EOF so it can reject it itself.
        let size = std::mem::take(&mut self.partial_len);
        (size > 0).then(|| Bytes::copy_from_slice(&self.partial_header[..size]))
    }
}

fn frame_header(bytes: &[u8]) -> Option<(u64, u64, usize)> {
    let (frame_type, type_len) = varint(bytes)?;
    let (length, length_len) = varint(&bytes[type_len..])?;
    Some((frame_type, length, type_len + length_len))
}

fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let size = 1usize << (first >> 6);
    let rest = bytes.get(1..size)?;
    let value = rest.iter().fold(u64::from(first & 0x3f), |value, byte| {
        (value << 8) | u64::from(*byte)
    });
    Some((value, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_type_and_length_and_preserve_payload_bytes() {
        let wire = [
            &[0x40, 0x21, 0x40, 0x04, 0x00, 0x00, b'x', b'y', 0, 0][..],
            &[0, 0, 0, 4, b'a', 0, 0, b'b', 0, 0],
        ]
        .concat();
        let expected = [&wire[..8], &wire[12..18]].concat();
        for split in 0..=wire.len() {
            let mut frames = FrameBoundaries::default();
            let mut actual = Vec::new();
            for chunk in [&wire[..split], &wire[split..]] {
                frames.chunk = Bytes::copy_from_slice(chunk);
                loop {
                    match frames.next(true) {
                        Segment::Bytes(bytes) => actual.extend_from_slice(&bytes),
                        Segment::Discarded => (),
                        Segment::NeedInput => break,
                    }
                }
            }
            assert_eq!(actual, expected, "chunk split at {split}");
            assert!(frames.incomplete_header().is_none());
        }
    }

    #[test]
    fn forwarding_stops_at_frame_boundaries_without_copying_payload() {
        let wire = Bytes::from_static(b"\x01\x01H\x00\x00\x00\x02ab\x01\x01T\x00\x00");
        let mut frames = FrameBoundaries {
            chunk: wire.clone(),
            ..FrameBoundaries::default()
        };
        let Segment::Bytes(headers) = frames.next(false) else {
            unreachable!()
        };
        assert_eq!(headers, wire.slice(..3));
        assert!(matches!(frames.next(true), Segment::Discarded));
        let Segment::Bytes(body) = frames.next(true) else {
            unreachable!()
        };
        assert_eq!(body, wire.slice(5..9));
        assert_eq!(body.as_ptr(), wire.slice(5..).as_ptr());
        let Segment::Bytes(trailers) = frames.next(true) else {
            unreachable!()
        };
        assert_eq!(trailers, wire.slice(9..12));
        let Segment::Bytes(invalid_after_trailers) = frames.next(false) else {
            unreachable!()
        };
        assert_eq!(invalid_after_trailers, wire.slice(12..));
        assert!(matches!(frames.next(false), Segment::NeedInput));
    }

    #[test]
    fn truncated_prefix_is_passed_to_the_protocol_decoder() {
        let mut frames = FrameBoundaries {
            chunk: Bytes::from_static(b"\x00\x40"),
            ..FrameBoundaries::default()
        };
        assert!(matches!(frames.next(true), Segment::NeedInput));
        assert_eq!(
            frames.incomplete_header(),
            Some(Bytes::from_static(b"\x00\x40"))
        );
        assert!(frames.incomplete_header().is_none());
    }
}
