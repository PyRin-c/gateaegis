use memchr::memchr2;

pub(super) const EVENT_BYTES: usize = 64 * 1024;
const NAME_BYTES: usize = 128;

// The parser holds at most one partial line and one event's data. Only the original HTTP
// frames are forwarded. An oversized event is skipped through the next blank line.
#[derive(Default)]
pub(super) struct Decoder {
    line: Vec<u8>,
    data: Vec<u8>,
    event: Vec<u8>,
    has_data: bool,
    past_first_line: bool,
    skip_lf: bool,
    state: State,
}

#[derive(Default, PartialEq, Eq)]
enum State {
    #[default]
    Collecting,
    DiscardingEvent,
    DiscardingLine,
}

pub(super) enum Item<'a> {
    Event { name: &'a [u8], data: &'a [u8] },
    Oversized,
}

impl Decoder {
    pub(super) fn push(&mut self, mut bytes: &[u8], mut accept: impl FnMut(Item<'_>)) {
        while !bytes.is_empty() {
            if self.skip_lf {
                self.skip_lf = false;
                if let Some(rest) = bytes.strip_prefix(b"\n") {
                    bytes = rest;
                    continue;
                }
            }
            let end = memchr2(b'\r', b'\n', bytes);
            let piece = &bytes[..end.unwrap_or(bytes.len())];
            if self.state != State::DiscardingLine && self.line.len() + piece.len() > EVENT_BYTES {
                self.overflow(&mut accept);
                self.state = State::DiscardingLine;
            }
            if self.state != State::DiscardingLine {
                self.line.extend_from_slice(piece);
            }
            let Some(end) = end else { break };
            if self.state == State::DiscardingLine {
                self.line.clear();
                self.state = State::DiscardingEvent;
            } else {
                // Move the buffer out temporarily so the decoder can update the event in place.
                let mut line = std::mem::take(&mut self.line);
                self.complete_line(&line, &mut accept);
                line.clear();
                self.line = line;
            }
            self.past_first_line = true;
            self.skip_lf = bytes[end] == b'\r';
            bytes = &bytes[end + 1..];
        }
    }

    fn complete_line(&mut self, mut line: &[u8], accept: &mut impl FnMut(Item<'_>)) {
        if !self.past_first_line {
            line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
        }
        if line.is_empty() {
            if self.has_data && self.state == State::Collecting {
                accept(Item::Event {
                    name: &self.event,
                    data: &self.data,
                });
            }
            self.event.clear();
            self.data.clear();
            self.has_data = false;
            self.state = State::Collecting;
            return;
        }
        if self.state != State::Collecting || line.starts_with(b":") {
            return;
        }
        let colon = memchr::memchr(b':', line).unwrap_or(line.len());
        let value = line.get(colon + 1..).unwrap_or_default();
        let value = value.strip_prefix(b" ").unwrap_or(value);
        match &line[..colon] {
            b"data" => {
                if self.data.len() + usize::from(self.has_data) + value.len() > EVENT_BYTES {
                    self.overflow(accept);
                    return;
                }
                if self.has_data {
                    self.data.push(b'\n');
                }
                self.has_data = true;
                self.data.extend_from_slice(value);
            }
            b"event" => {
                self.event.clear();
                if value.len() <= NAME_BYTES {
                    self.event.extend_from_slice(value);
                }
            }
            _ => {}
        }
    }

    fn overflow(&mut self, accept: &mut impl FnMut(Item<'_>)) {
        if self.state == State::Collecting {
            self.state = State::DiscardingEvent;
            accept(Item::Oversized);
        }
    }
}
