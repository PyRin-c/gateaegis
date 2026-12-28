//! Bounded sharing of a cacheable response while its leader is still reading.
//! Followers read independent offsets. A stalled follower holds one bounded
//! prefix buffer and a small pipe, never a permit on the upstream reader.

use super::{
    Arc, Bytes, GateBody, HeaderMap, HierarchicalCache, Response, ResponseCachePolicy,
    ResponsePipe, StatusCode, build_secondary_key, insert_x_cache, unix_now_secs, watch,
};
use crate::body::BodyError;
use http::header::{AGE, CONTENT_LENGTH};
use http_body::Frame;
use tokio::sync::OwnedSemaphorePermit;

pub(super) const MAX_FILLS: usize = 32;
const MAX_BYTES: usize = 1 << 20;
const MAX_READERS: usize = 64;
const CHUNK: usize = 16 << 10;

struct Prefix {
    data: Vec<u8>,
    complete: bool,
    _slot: OwnedSemaphorePermit,
}

pub(super) struct Stream {
    headers: HeaderMap,
    upstream: String,
    primary: String,
    secondary: String,
    vary: Vec<String>,
    tags: Vec<String>,
    leader_start_seq: u64,
    received: u64,
    initial_age: u64,
    ttl: u64,
    epoch: (u64, u64),
    readers: Arc<tokio::sync::Semaphore>,
    progress: watch::Receiver<Prefix>,
}

pub(super) struct Writer {
    progress: watch::Sender<Prefix>,
    length: usize,
}

impl Writer {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        cache: &HierarchicalCache,
        headers: &HeaderMap,
        upstream: &str,
        primary: &str,
        secondary: &str,
        policy: &ResponseCachePolicy,
        received: u64,
        initial_age: u64,
        epoch: (u64, u64),
        leader_start_seq: u64,
    ) -> Option<(Self, Arc<Stream>)> {
        let length = headers
            .get(CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .trim()
            .parse::<usize>()
            .ok()?;
        if !(2..=MAX_BYTES.min(cache.max_object_bytes)).contains(&length)
            || policy.max_age_secs <= initial_age
            || headers.contains_key("trailer")
            || headers.get_all(CONTENT_LENGTH).iter().count() != 1
        {
            return None;
        }
        let slot = Arc::clone(&cache.fill_slots).try_acquire_owned().ok()?;
        let (tx, rx) = watch::channel(Prefix {
            data: Vec::with_capacity(length),
            complete: false,
            _slot: slot,
        });
        let reader = Stream {
            headers: headers.clone(),
            upstream: upstream.to_owned(),
            primary: primary.to_owned(),
            secondary: secondary.to_owned(),
            vary: policy.vary_headers.clone(),
            tags: policy.tags.clone(),
            leader_start_seq,
            received,
            initial_age,
            ttl: policy.max_age_secs,
            epoch,
            readers: Arc::new(tokio::sync::Semaphore::new(MAX_READERS)),
            progress: rx,
        };
        Some((
            Self {
                progress: tx,
                length,
            },
            Arc::new(reader),
        ))
    }

    pub(super) fn append(&self, data: &[u8]) -> bool {
        self.progress.send_if_modified(|prefix| {
            if data.len() > self.length.saturating_sub(prefix.data.len()) {
                return false;
            }
            prefix.data.extend_from_slice(data);
            true
        })
    }

    pub(super) fn finish(self) -> bool {
        self.progress.send_if_modified(|prefix| {
            prefix.complete = prefix.data.len() == self.length;
            prefix.complete
        })
    }
}

impl Stream {
    pub(super) fn subscribe(
        &self,
        cache: &HierarchicalCache,
        upstream: &str,
        primary: &str,
        headers: &HeaderMap,
        mut shutdown: watch::Receiver<bool>,
    ) -> Option<Response<GateBody>> {
        let age = self
            .initial_age
            .saturating_add(unix_now_secs().saturating_sub(self.received));
        if age >= self.ttl
            || self.primary != primary
            || self.upstream != upstream
            || self.secondary != build_secondary_key(upstream, &self.vary, headers)
            || self.epoch.0
                != cache
                    .l2
                    .purge_epoch
                    .load(std::sync::atomic::Ordering::Acquire)
            || cache.has_conflicting_ext_op_since(
                self.epoch.1,
                upstream,
                primary,
                &self.secondary,
                &self.vary,
                &self.tags,
                self.leader_start_seq,
            )
            || headers.keys().any(|key| {
                matches!(
                    key.as_str(),
                    "cookie"
                        | "range"
                        | "if-range"
                        | "if-match"
                        | "if-none-match"
                        | "if-modified-since"
                        | "if-unmodified-since"
                        | "cache-control"
                        | "pragma"
                        | "authorization"
                )
            })
        {
            return None;
        }
        let permit = Arc::clone(&self.readers).try_acquire_owned().ok()?;
        let mut progress = self.progress.clone();
        let (pipe, body) = ResponsePipe::with_read_ahead(1);
        tokio::spawn(async move {
            let _permit = permit;
            let transfer = async {
                let mut offset = 0;
                loop {
                    let slot = pipe.reserve().await?;
                    let (next, done) = {
                        let prefix = progress.borrow_and_update();
                        // Withhold the final octet until a clean EOF. A short body,
                        // trailers, a failed origin or leader cancellation must
                        // never look like a complete Content-Length response.
                        let end = if prefix.complete {
                            prefix.data.len()
                        } else {
                            prefix.data.len().saturating_sub(1)
                        };
                        let chunk_end = end.min(offset + CHUNK);
                        (
                            Bytes::copy_from_slice(prefix.data.get(offset..chunk_end).ok_or_else(
                                || BodyError::Transport("cache fill offset out of bounds".into()),
                            )?),
                            prefix.complete,
                        )
                    };
                    if !next.is_empty() {
                        offset += next.len();
                        slot.send(Ok(Frame::data(next)));
                    } else if done {
                        return Ok(());
                    } else {
                        drop(slot);
                        progress
                            .changed()
                            .await
                            .map_err(|_| BodyError::Transport("cache fill interrupted".into()))?;
                    }
                }
            };
            pipe.forward(&mut shutdown, transfer).await;
        });
        let mut response = Response::new(body);
        *response.status_mut() = StatusCode::OK;
        *response.headers_mut() = self.headers.clone();
        response.headers_mut().insert(AGE, age.into());
        insert_x_cache(&mut response, "FILL");
        Some(response)
    }
}
