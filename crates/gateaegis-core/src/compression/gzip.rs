//! Large gzip input is owned by the response until encoding or fallback ends.
use bytes::Bytes;

const PAGE: usize = 1024 * 1024;

pub(super) enum Page {
    #[cfg(target_os = "linux")]
    Mapped(batch::Mapping),
    Heap(Vec<u8>),
}

impl Page {
    fn new(size: usize) -> Self {
        // Anonymous mappings return their pages on last drop, independently
        // of heap arena thresholds. Touch only the bytes actually received.
        #[cfg(target_os = "linux")]
        if size >= super::queue::PREFIX
            && let Some(map) = batch::Mapping::new(size)
        {
            return Self::Mapped(map);
        }
        Self::Heap(Vec::with_capacity(size))
    }

    fn append(&mut self, data: &[u8]) -> usize {
        match self {
            #[cfg(target_os = "linux")]
            Self::Mapped(map) => map.append(data),
            Self::Heap(buf) => {
                let n = (PAGE - buf.len()).min(data.len());
                buf.extend_from_slice(&data[..n]);
                n
            }
        }
    }

    pub(super) fn seal(self) -> Bytes {
        match self {
            #[cfg(target_os = "linux")]
            Self::Mapped(map) => map.seal(),
            Self::Heap(mut buf) => {
                if buf.capacity() - buf.len() >= super::queue::SMALL_LIMIT as usize {
                    buf.shrink_to_fit();
                }
                Bytes::from(buf)
            }
        }
    }
}

pub(super) fn append_gzip(
    frames: &mut Vec<Bytes>,
    tail: &mut Option<Page>,
    mut data: &[u8],
    mut remaining: usize,
) {
    while !data.is_empty() {
        let mut page = tail
            .take()
            .unwrap_or_else(|| Page::new(PAGE.min(remaining)));
        let n = page.append(data);
        remaining -= n;
        data = &data[n..];
        if data.is_empty() {
            *tail = Some(page);
        } else {
            frames.push(page.seal());
        }
    }
}

// Keep at most twelve spare mappings across overlapping responses. The last
// owner retires the whole batch. No thread-local storage or idle timer.
#[cfg(target_os = "linux")]
mod batch {
    use memmap2::MmapMut;
    use std::sync::{Arc, Mutex, Weak};

    const MAX_SPARES: usize = 12;
    type Cache = Mutex<Vec<MmapMut>>;
    static CURRENT: Mutex<Weak<Cache>> = Mutex::new(Weak::new());

    pub(in crate::compression) struct Mapping {
        pages: Arc<Cache>,
        data: Option<MmapMut>,
        used: usize,
    }

    impl Mapping {
        pub(super) fn new(size: usize) -> Option<Self> {
            let pages = {
                let mut current = CURRENT.try_lock().ok()?;
                current.upgrade().unwrap_or_else(|| {
                    let pages = Arc::default();
                    *current = Arc::downgrade(&pages);
                    pages
                })
            };
            let spare = pages.try_lock().ok().and_then(|mut pool| {
                let i = pool.iter().position(|p| p.len() == size)?;
                Some(pool.swap_remove(i))
            });
            let data = spare.or_else(|| MmapMut::map_anon(size).ok())?;
            Some(Self {
                pages,
                data: Some(data),
                used: 0,
            })
        }

        pub(super) fn append(&mut self, data: &[u8]) -> usize {
            let Some(map) = self.data.as_mut() else {
                return 0;
            };
            let n = (map.len() - self.used).min(data.len());
            map[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            n
        }

        pub(super) fn seal(self) -> bytes::Bytes {
            // A reused page can have resident bytes past the new end. Return
            // a short tail before the queue charge is shrunk to actual length.
            if self
                .data
                .as_ref()
                .is_some_and(|m| m.len() - self.used >= super::super::queue::SMALL_LIMIT as usize)
            {
                return bytes::Bytes::copy_from_slice(self.as_ref());
            }
            bytes::Bytes::from_owner(self)
        }
    }

    impl AsRef<[u8]> for Mapping {
        fn as_ref(&self) -> &[u8] {
            self.data.as_ref().map_or(&[], |m| &m[..self.used])
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            let others = Arc::strong_count(&self.pages) - 1;
            if others == 0 {
                return;
            }
            if let Ok(mut pages) = self.pages.try_lock() {
                // Do not leave a full cache pinned by one slow response.
                let limit = if others <= 4 { others } else { MAX_SPARES };
                pages.truncate(limit);
                if pages.len() < limit
                    && let Some(data) = self.data.take()
                {
                    pages.push(data);
                }
            }
        }
    }
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    #[test]
    fn only_written_bytes_escape_and_last_owner_releases_the_spares() {
        let pages: Arc<Cache> = Arc::default();
        let tracker = Arc::downgrade(&pages);
        let mut mappings = (0..20)
            .map(|_| Mapping {
                data: Some(MmapMut::map_anon(4096).expect("anonymous page")),
                pages: pages.clone(),
                used: 0,
            })
            .collect::<Vec<_>>();
        let mut current = mappings.pop().expect("active");
        for mut spare in mappings.drain(0..13) {
            spare.append(b"previous response");
        }
        assert_eq!(pages.lock().expect("spares").len(), MAX_SPARES);
        current.data = pages.lock().expect("spares").pop();
        current.append(b"new");
        let bytes = current.seal();
        assert_eq!(bytes.as_ref(), b"new");
        let clone = bytes.clone();
        drop(bytes);
        drop(mappings);
        assert!(pages.lock().expect("end of burst").len() <= 2);
        drop(pages);
        assert!(tracker.upgrade().is_some());
        drop(clone);
        assert!(tracker.upgrade().is_none());
    }
}

// The dynamic path knows the exact upper bound. Let flate2 append raw
// Deflate blocks directly to the final response, including across DATA frames.
// Static content still uses GzEncoder (including its representation validators).
pub(super) fn compress<'a>(
    parts: impl Iterator<Item = &'a [u8]>,
    original: usize,
) -> Option<Bytes> {
    use flate2::{Compress, Compression, Crc, FlushCompress, Status};

    // RFC 1952, no optional fields, MTIME=0, XFL=fast, OS=unknown.
    const HEADER: [u8; 10] = [31, 139, 8, 0, 0, 0, 0, 0, 4, 255];
    const TRAILER: usize = 8;
    let limit = original.checked_sub(1)?;
    if limit <= HEADER.len() + TRAILER {
        return None;
    }
    let mut out = Vec::with_capacity((original / 128).clamp(256, 32 * 1024).min(limit));
    out.extend_from_slice(&HEADER);
    let mut encoder = Compress::new(Compression::fast(), false);
    let mut crc = Crc::new();
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        let flush = if last {
            FlushCompress::Finish
        } else {
            FlushCompress::None
        };
        let mut rest = part;
        loop {
            let room = limit - out.len();
            if room <= TRAILER {
                return None;
            }
            if out.capacity() == out.len() {
                super::reserve_bounded(&mut out, room.min(8192), limit);
            }
            let read = encoder.total_in();
            let written = out.len();
            let status = encoder.compress_vec(rest, &mut out, flush).ok()?;
            let used = usize::try_from(encoder.total_in() - read).ok()?;
            rest = rest.get(used..)?;
            if status == Status::StreamEnd {
                if !last || !rest.is_empty() {
                    return None;
                }
                break;
            }
            if !last && rest.is_empty() {
                break;
            }
            if used == 0 && out.len() == written {
                return None;
            }
        }
        crc.update(part);
    }
    if encoder.total_in() != original as u64 || out.len() + TRAILER > limit {
        return None;
    }
    super::reserve_bounded(&mut out, TRAILER, limit);
    out.extend_from_slice(&crc.sum().to_le_bytes());
    out.extend_from_slice(&crc.amount().to_le_bytes());
    Some(Bytes::from(out))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn dynamic_gzip_finishes_one_member_and_validates_all_frames() {
        use std::fmt::Write;
        let mut rows = String::new();
        for i in 0..15_000 {
            writeln!(&mut rows, "<p id='{i}'>catalog entry {}</p>", i % 127).expect("row");
        }
        let raw = rows.as_bytes();
        for piece in [1, 8192, 262_144, raw.len()] {
            let compressed = compress(raw.chunks(piece), raw.len()).expect("gzip");
            assert!(compressed.len() > 32768 && compressed.len() < raw.len());
            let mut decoder = flate2::bufread::GzDecoder::new(&compressed[..]);
            let mut actual = Vec::new();
            decoder.read_to_end(&mut actual).expect("CRC and size");
            assert_eq!(actual, raw);
            assert_eq!(decoder.into_inner(), &[] as &[u8]);
        }
    }

    #[test]
    fn tiny_or_expanding_gzip_retains_the_original_response() {
        for n in 0..=20 {
            assert!(compress(std::iter::once(&[0; 20][..n]), n).is_none());
        }
        let mut x = 123_456_789u32;
        let random: Vec<_> = (0..262_144)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect();
        assert!(compress(random.chunks(8192), random.len()).is_none());
        assert!(compress(std::iter::once(&[0; 2048][..]), 2049).is_none());
    }

    #[test]
    fn heap_fallback_and_short_tail_keep_only_received_bytes() {
        let mut page = Page::Heap(Vec::with_capacity(PAGE));
        assert_eq!(page.append(b"short"), 5);
        assert_eq!(page.seal(), &b"short"[..]);
    }
}
