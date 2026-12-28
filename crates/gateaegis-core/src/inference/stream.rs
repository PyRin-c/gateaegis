//! Byte-transparent observation of inference responses. A single frame of lookahead keeps
//! deadline and cancellation handling live when the downstream transport has no write credit.

mod metrics;
mod sse;

pub(crate) use metrics::InferenceMetrics;

use std::future::Future as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use http::{HeaderMap, Response, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until};

use crate::{BodyError, GateBody, ServerMetrics};

use super::{Api, Outcome, Usage};

const JSON_BYTES: usize = 256 * 1024;
type Finish = Box<dyn FnOnce(Outcome, Option<Usage>) + Send + 'static>;

pub(crate) struct StreamContext {
    pub api: Api,
    pub streaming: bool,
    pub started: StdInstant,
    pub first_deadline: StdInstant,
    pub total_deadline: StdInstant,
    pub progress_timeout: Duration,
    pub metrics: Arc<ServerMetrics>,
    pub finish: Finish,
}

pub(crate) fn observe(response: Response<GateBody>, context: StreamContext) -> Response<GateBody> {
    context.metrics.inference.activate();
    let (parts, body) = response.into_parts();
    let event_stream = is_event_stream(&parts.headers);
    let payload = if !parts.status.is_success()
        || event_stream != context.streaming
        || !identity_encoded(&parts.headers)
    {
        Payload::Opaque
    } else if event_stream {
        Payload::Sse(sse::Decoder::default())
    } else {
        Payload::Json(Some(Vec::new()))
    };
    let mut tracker = Tracker {
        api: context.api,
        started: context.started.into(),
        first_deadline: context.first_deadline.into(),
        total_deadline: context.total_deadline.into(),
        progress_timeout: context.progress_timeout,
        metrics: context.metrics,
        finish: Some(context.finish),
        payload,
        signals: Signals::default(),
        first_body: false,
    };
    if body.is_end_stream() {
        let outcome = tracker.eof();
        tracker.close(outcome);
        return Response::from_parts(parts, body);
    }

    let size_hint = body.size_hint();
    let (send, frames) = mpsc::channel(1);
    let (status, completion) = oneshot::channel();
    tokio::spawn(pump(body, tracker, send, status));
    Response::from_parts(
        parts,
        GateBody::from_body(ForwardedBody {
            frames,
            completion,
            size_hint,
            ended: false,
        }),
    )
}

pub(crate) fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
}

fn identity_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .all(|encoding| encoding.trim().eq_ignore_ascii_case("identity"))
            })
        })
}

async fn pump(
    mut body: GateBody,
    mut tracker: Tracker,
    send: mpsc::Sender<Frame<Bytes>>,
    status: oneshot::Sender<Result<(), BodyError>>,
) {
    let timer = sleep_until(tracker.deadline());
    tokio::pin!(timer);
    let (outcome, result) = loop {
        let deadline = tracker.deadline();
        // Check the clock as well as polling Sleep so a continuously ready body cannot
        // starve deadline handling through cooperative scheduling.
        if Instant::now() >= deadline {
            break (Outcome::Timeout, Err(BodyError::Timeout));
        }
        if timer.deadline() != deadline {
            timer.as_mut().reset(deadline);
        }
        let next = tokio::select! {
            biased;
            () = send.closed() => break (Outcome::Cancelled, Ok(())),
            () = &mut timer => break (Outcome::Timeout, Err(BodyError::Timeout)),
            next = async {
                let permit = send.reserve().await.ok()?;
                Some((permit, body.frame().await))
            } => next,
        };
        let Some((permit, frame)) = next else {
            break (Outcome::Cancelled, Ok(()));
        };
        match frame {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref().filter(|data| !data.is_empty()) {
                    tracker.data(data, Instant::now());
                }
                let ended = body.is_end_stream();
                permit.send(frame);
                if ended {
                    break (tracker.eof(), Ok(()));
                }
            }
            Some(Err(error)) => {
                let outcome = if matches!(error, BodyError::Timeout) {
                    Outcome::Timeout
                } else {
                    Outcome::UpstreamError
                };
                break (outcome, Err(error));
            }
            None => break (tracker.eof(), Ok(())),
        }
    };
    drop(body);
    tracker.close(outcome);
    let _ = status.send(result);
}

struct ForwardedBody {
    frames: mpsc::Receiver<Frame<Bytes>>,
    completion: oneshot::Receiver<Result<(), BodyError>>,
    size_hint: SizeHint,
    ended: bool,
}

impl Body for ForwardedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        if let Some(frame) = ready!(self.frames.poll_recv(cx)) {
            if let Some(data) = frame.data_ref() {
                let len = data.len() as u64;
                let lower = self.size_hint.lower().saturating_sub(len);
                let upper = self.size_hint.upper().map(|n| n.saturating_sub(len));
                self.size_hint.set_lower(lower);
                if let Some(n) = upper {
                    self.size_hint.set_upper(n);
                }
            }
            return Poll::Ready(Some(Ok(frame)));
        }
        let status = ready!(Pin::new(&mut self.completion).poll(cx));
        self.ended = true;
        let result = status.unwrap_or_else(|_| {
            Err(BodyError::Stream(
                "inference response observer stopped".into(),
            ))
        });
        Poll::Ready(result.err().map(Err))
    }

    fn is_end_stream(&self) -> bool {
        self.ended
    }

    fn size_hint(&self) -> SizeHint {
        if self.ended {
            SizeHint::with_exact(0)
        } else {
            self.size_hint
        }
    }
}

enum Payload {
    Sse(sse::Decoder),
    Json(Option<Vec<u8>>),
    Opaque,
}

struct Tracker {
    api: Api,
    started: Instant,
    first_deadline: Instant,
    total_deadline: Instant,
    progress_timeout: Duration,
    metrics: Arc<ServerMetrics>,
    finish: Option<Finish>,
    payload: Payload,
    signals: Signals,
    first_body: bool,
}

impl Tracker {
    fn deadline(&self) -> Instant {
        let phase = match self.payload {
            Payload::Sse(_) => match self.signals.terminal.or(self.signals.last_output) {
                Some(time) => time
                    .checked_add(self.progress_timeout)
                    .unwrap_or(self.total_deadline),
                None => self.first_deadline,
            },
            Payload::Json(_) | Payload::Opaque if !self.first_body => self.first_deadline,
            _ => self.total_deadline,
        };
        self.total_deadline.min(phase)
    }

    fn data(&mut self, bytes: &[u8], now: Instant) {
        let elapsed = now.saturating_duration_since(self.started);
        let metrics = &self.metrics.inference;
        if !self.first_body {
            self.first_body = true;
            metrics.first_body.observe(elapsed);
        }
        match &mut self.payload {
            Payload::Sse(decoder) => decoder.push(bytes, |item| match item {
                sse::Item::Event { name, data } => self
                    .signals
                    .event(self.api, name, data, now, elapsed, metrics),
                sse::Item::Oversized => self.signals.limited = true,
            }),
            Payload::Json(buffer) => {
                if let Some(data) = buffer {
                    if bytes.len() <= JSON_BYTES - data.len() {
                        data.extend_from_slice(bytes);
                    } else {
                        self.signals.limited = true;
                        *buffer = None;
                    }
                }
            }
            Payload::Opaque => {}
        }
    }

    fn eof(&mut self) -> Outcome {
        match &self.payload {
            Payload::Sse(_) => self
                .signals
                .outcome(self.signals.terminal.is_some() && self.signals.protocol_started),
            Payload::Json(Some(data)) => {
                if let Ok(value) = serde_json::from_slice::<Value>(data)
                    && valid_json_result(self.api, &value)
                {
                    self.signals.apply_json(self.api, &value);
                } else {
                    self.signals.status = SemanticStatus::Failed;
                }
                self.signals.outcome(true)
            }
            Payload::Json(None) => Outcome::Incomplete,
            Payload::Opaque => Outcome::UpstreamError,
        }
    }

    fn close(&mut self, outcome: Outcome) {
        let Some(finish) = self.finish.take() else {
            return;
        };
        let metrics = &self.metrics.inference;
        let usage = match self.payload {
            Payload::Json(_) if matches!(outcome, Outcome::Completed | Outcome::Incomplete) => {
                self.signals.usage.get(self.api)
            }
            Payload::Sse(_)
                if self.signals.terminal.is_some()
                    && self.signals.protocol_started
                    && self.signals.status != SemanticStatus::Failed
                    && !self.signals.limited
                    && (!matches!(self.api, Api::Messages) || self.signals.final_message_usage) =>
            {
                self.signals.usage.get(self.api)
            }
            _ => None,
        };
        if self.signals.limited {
            metrics.observation_limited.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(first) = self.signals.first_output {
            if let Some(terminal) = self.signals.terminal {
                metrics
                    .generation_duration
                    .observe(terminal.saturating_duration_since(first));
            }
            if matches!(outcome, Outcome::Completed)
                && let Some(last) = self.signals.last_output.filter(|last| *last > first)
                && let Some(usage) = usage.as_ref().filter(|usage| usage.output_tokens > 1)
            {
                metrics.estimated_tpot.observe(mean_interval(
                    last.saturating_duration_since(first),
                    usage.output_tokens - 1,
                ));
            }
        }
        finish(outcome, usage);
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        self.close(Outcome::Cancelled);
    }
}

#[derive(Default)]
struct ReportedUsage {
    input: Option<u64>,
    output: Option<u64>,
    invalid: bool,
}

impl ReportedUsage {
    fn update(&mut self, api: Api, usage: &Value) {
        let (input, output) = match api {
            Api::Chat | Api::Embeddings => ("prompt_tokens", "completion_tokens"),
            Api::Responses | Api::Messages => ("input_tokens", "output_tokens"),
        };
        if let Some(value) = usage.get(input).filter(|value| !value.is_null()) {
            if let Some(count) = value.as_u64()
                && self.input.is_none_or(|previous| previous == count)
            {
                self.input = Some(count);
            } else {
                self.invalid = true;
            }
        }
        if let Some(value) = usage.get(output).filter(|value| !value.is_null()) {
            if let Some(count) = value.as_u64()
                && self.output.is_none_or(|previous| previous <= count)
            {
                self.output = Some(count);
            } else {
                self.invalid = true;
            }
        }
    }

    fn get(&self, api: Api) -> Option<Usage> {
        if self.invalid {
            return None;
        }
        Some(Usage {
            input_tokens: self.input?,
            output_tokens: if matches!(api, Api::Embeddings) {
                0
            } else {
                self.output?
            },
        })
    }
}

#[derive(Default)]
struct Signals {
    usage: ReportedUsage,
    terminal: Option<Instant>,
    first_output: Option<Instant>,
    last_output: Option<Instant>,
    last_counted_output: Option<(Instant, u64)>,
    last_visible: Option<Instant>,
    first_tool: Option<Instant>,
    protocol_started: bool,
    final_message_usage: bool,
    status: SemanticStatus,
    limited: bool,
}

#[derive(Default, PartialEq, Eq)]
enum SemanticStatus {
    #[default]
    Normal,
    Incomplete,
    Failed,
}

impl Signals {
    fn outcome(&self, terminal: bool) -> Outcome {
        if self.status == SemanticStatus::Failed {
            Outcome::UpstreamError
        } else if self.limited || self.status == SemanticStatus::Incomplete || !terminal {
            Outcome::Incomplete
        } else {
            Outcome::Completed
        }
    }

    fn mark_incomplete(&mut self, incomplete: bool) {
        if incomplete && self.status == SemanticStatus::Normal {
            self.status = SemanticStatus::Incomplete;
        }
    }

    fn event(
        &mut self,
        api: Api,
        name: &[u8],
        data: &[u8],
        now: Instant,
        elapsed: Duration,
        metrics: &InferenceMetrics,
    ) {
        let data = data.trim_ascii();
        if name == b"error" {
            self.status = SemanticStatus::Failed;
            self.terminal.get_or_insert(now);
        }
        if data.is_empty() {
            return;
        }
        if matches!(api, Api::Chat) && data == b"[DONE]" {
            self.terminal.get_or_insert(now);
            return;
        }
        // Named heartbeat events may use an application-specific, non-JSON payload.
        if matches!(name, b"ping" | b"keepalive" | b"heartbeat") {
            return;
        }
        let Ok(value) = serde_json::from_slice::<Value>(data) else {
            self.status = SemanticStatus::Failed;
            return;
        };
        if !value.is_object() {
            self.status = SemanticStatus::Failed;
            return;
        }
        let kind = value["type"]
            .as_str()
            .or_else(|| std::str::from_utf8(name).ok())
            .unwrap_or_default();
        if kind == "error" || value.get("error").is_some_and(|value| !value.is_null()) {
            self.status = SemanticStatus::Failed;
            self.terminal.get_or_insert(now);
            return;
        }
        if !matches!(api, Api::Responses) {
            self.apply_json(api, &value);
        }
        let (visible, tool, terminal) = match api {
            Api::Chat => self.chat_output(&value),
            Api::Responses => self.responses_output(kind, &value),
            Api::Messages => self.messages_output(kind, &value),
            Api::Embeddings => (false, false, false),
        };
        if self.terminal.is_none() {
            self.observe_output(
                (visible, tool),
                cumulative_output(api, &value).filter(|_| !self.usage.invalid),
                now,
                elapsed,
                metrics,
            );
            if terminal {
                self.terminal = Some(now);
            }
        }
    }

    fn chat_output(&mut self, value: &Value) -> (bool, bool, bool) {
        let mut visible = false;
        let mut tool = false;
        for choice in value["choices"].as_array().into_iter().flatten() {
            let delta = &choice["delta"];
            visible |= nonempty(&delta["content"])
                || nonempty(&delta["refusal"])
                || nonempty(&choice["text"]);
            tool |= function_delta(&delta["function_call"])
                || delta["tool_calls"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|call| function_delta(&call["function"]));
            self.protocol_started |= nonempty(&choice["finish_reason"]);
        }
        self.protocol_started |= visible || tool;
        (visible, tool, false)
    }

    fn responses_output(&mut self, kind: &str, value: &Value) -> (bool, bool, bool) {
        if kind == "response.failed" {
            self.status = SemanticStatus::Failed;
        }
        self.mark_incomplete(kind == "response.incomplete");
        let terminal = matches!(
            kind,
            "response.completed" | "response.incomplete" | "response.failed"
        );
        if terminal && self.terminal.is_none() {
            let response = &value["response"];
            self.protocol_started = response
                .as_object()
                .is_some_and(|response| !response.is_empty());
            self.apply_responses_result(response);
        }
        let delta = nonempty(&value["delta"]);
        let item = &value["item"];
        let visible = matches!(
            kind,
            "response.output_text.delta" | "response.refusal.delta"
        ) && delta;
        let tool = (matches!(
            kind,
            "response.function_call_arguments.delta"
                | "response.custom_tool_call_input.delta"
                | "response.mcp_call_arguments.delta"
        ) && delta)
            || (kind == "response.output_item.added"
                && matches!(
                    item["type"].as_str(),
                    Some("function_call" | "custom_tool_call" | "mcp_call")
                )
                && nonempty(&item["name"]));
        (visible, tool, terminal)
    }

    fn messages_output(&mut self, kind: &str, value: &Value) -> (bool, bool, bool) {
        self.protocol_started |= kind == "message_start"
            && value["message"]
                .as_object()
                .is_some_and(|message| !message.is_empty());
        self.final_message_usage |=
            kind == "message_delta" && value["usage"]["output_tokens"].is_u64();
        let (visible, tool) = match kind {
            "content_block_delta" => {
                let delta = &value["delta"];
                (
                    delta["type"] == "text_delta" && nonempty(&delta["text"]),
                    delta["type"] == "input_json_delta" && nonempty(&delta["partial_json"]),
                )
            }
            "content_block_start" => {
                let block = &value["content_block"];
                (
                    block["type"] == "text" && nonempty(&block["text"]),
                    matches!(block["type"].as_str(), Some("tool_use" | "server_tool_use"))
                        && nonempty(&block["name"]),
                )
            }
            _ => (false, false),
        };
        (visible, tool, kind == "message_stop")
    }

    fn apply_json(&mut self, api: Api, value: &Value) {
        if value.get("error").is_some_and(|error| !error.is_null()) {
            self.status = SemanticStatus::Failed;
        }
        if !matches!(api, Api::Responses) {
            self.usage.update(api, &value["usage"]);
        }
        match api {
            Api::Chat => {
                self.mark_incomplete(value["choices"].as_array().into_iter().flatten().any(
                    |choice| {
                        matches!(
                            choice["finish_reason"].as_str(),
                            Some("length" | "content_filter")
                        )
                    },
                ));
            }
            Api::Responses => self.apply_responses_result(value),
            Api::Messages => {
                self.usage.update(api, &value["message"]["usage"]);
                self.mark_incomplete(
                    incomplete_message_stop(&value["stop_reason"])
                        || incomplete_message_stop(&value["delta"]["stop_reason"]),
                );
            }
            Api::Embeddings => {}
        }
    }

    fn apply_responses_result(&mut self, response: &Value) {
        let status = response["status"].as_str();
        let pending = matches!(status, Some("queued" | "in_progress"));
        if status == Some("failed") || response.get("error").is_some_and(|error| !error.is_null()) {
            self.status = SemanticStatus::Failed;
        }
        self.mark_incomplete(pending || matches!(status, Some("incomplete" | "cancelled")));
        if !pending {
            self.usage.update(Api::Responses, &response["usage"]);
        }
    }

    fn observe_output(
        &mut self,
        (visible, tool): (bool, bool),
        output_tokens: Option<u64>,
        now: Instant,
        elapsed: Duration,
        metrics: &InferenceMetrics,
    ) {
        if visible || tool {
            let counted = output_tokens.map(|count| (now, count));
            if let (Some((earlier, previous)), Some((_, current))) =
                (self.last_counted_output, counted)
                && current > previous
                && now > earlier
            {
                metrics
                    .estimated_itl
                    .observe(mean_interval(now - earlier, current - previous));
            }
            self.last_counted_output = counted;
            if let Some(last) = self.last_output.replace(now) {
                metrics
                    .event_interval
                    .observe(now.saturating_duration_since(last));
            } else {
                self.first_output = Some(now);
                metrics.ttft.observe(elapsed);
            }
        }
        if visible {
            if let Some(last) = self.last_visible.replace(now) {
                metrics
                    .content_interval
                    .observe(now.saturating_duration_since(last));
            } else {
                metrics.first_visible.observe(elapsed);
            }
        }
        if tool && self.first_tool.is_none() {
            self.first_tool = Some(now);
            metrics.first_tool.observe(elapsed);
        }
    }
}

fn nonempty(value: &Value) -> bool {
    value.as_str().is_some_and(|text| !text.is_empty())
}

fn cumulative_output(api: Api, value: &Value) -> Option<u64> {
    match api {
        Api::Chat => value["usage"]["completion_tokens"].as_u64(),
        Api::Messages => value["usage"]["output_tokens"].as_u64(),
        Api::Responses | Api::Embeddings => None,
    }
}

fn mean_interval(span: Duration, count: u64) -> Duration {
    let nanos = span.as_nanos() / u128::from(count);
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

fn valid_json_result(api: Api, value: &Value) -> bool {
    if value.get("error").is_some_and(|error| !error.is_null()) {
        return true;
    }
    match api {
        Api::Chat => value["choices"].as_array().is_some_and(|choices| {
            !choices.is_empty()
                && choices
                    .iter()
                    .all(|choice| choice["message"].is_object() || choice["text"].is_string())
        }),
        Api::Responses => {
            value["output"].is_array()
                && matches!(
                    value["status"].as_str(),
                    Some(
                        "completed"
                            | "incomplete"
                            | "cancelled"
                            | "failed"
                            | "queued"
                            | "in_progress"
                    )
                )
        }
        Api::Messages => value["content"].is_array() && value["type"] == "message",
        Api::Embeddings => value["data"].as_array().is_some_and(|items| {
            !items.is_empty()
                && items
                    .iter()
                    .all(|item| item["embedding"].is_array() || item["embedding"].is_string())
        }),
    }
}

fn function_delta(value: &Value) -> bool {
    nonempty(&value["name"]) || nonempty(&value["arguments"])
}

fn incomplete_message_stop(reason: &Value) -> bool {
    matches!(
        reason.as_str(),
        Some("max_tokens" | "model_context_window_exceeded")
    )
}

#[cfg(test)]
mod tests;
