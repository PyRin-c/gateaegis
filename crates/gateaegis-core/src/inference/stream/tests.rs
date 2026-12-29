#![allow(clippy::unwrap_used)]

use super::*;

type TestResult = (Outcome, Option<Usage>);

struct Source {
    frames: mpsc::UnboundedReceiver<Result<Frame<Bytes>, BodyError>>,
    dropped: Option<oneshot::Sender<()>>,
}

impl Body for Source {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.frames.poll_recv(cx)
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        if let Some(signal) = self.dropped.take() {
            let _ = signal.send(());
        }
    }
}

struct Fixture {
    tx: mpsc::UnboundedSender<Result<Frame<Bytes>, BodyError>>,
    dropped: oneshot::Receiver<()>,
    body: GateBody,
    completion: oneshot::Receiver<TestResult>,
    metrics: Arc<ServerMetrics>,
}

impl Fixture {
    fn new(api: Api, streaming: bool, first_ms: u64, progress_ms: u64, total_ms: u64) -> Self {
        let (tx, frames) = mpsc::unbounded_channel();
        let (drop_signal, dropped) = oneshot::channel();
        let mut response = Response::new(GateBody::from_body(Source {
            frames,
            dropped: Some(drop_signal),
        }));
        if streaming {
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                "Text/Event-Stream; charset=utf-8".parse().unwrap(),
            );
        }
        let clock = Instant::now();
        let (finish, completion) = oneshot::channel();
        let metrics = Arc::new(ServerMetrics::default());
        let record = metrics.clone();
        let response = observe(
            response,
            StreamContext {
                api,
                streaming,
                started: clock.into_std(),
                first_deadline: (clock + Duration::from_millis(first_ms)).into_std(),
                total_deadline: (clock + Duration::from_millis(total_ms)).into_std(),
                progress_timeout: Duration::from_millis(progress_ms),
                metrics: metrics.clone(),
                finish: Box::new(move |outcome, usage| {
                    record
                        .inference
                        .record_outcome(outcome, clock.elapsed(), usage.as_ref());
                    finish.send((outcome, usage)).unwrap();
                }),
            },
        );
        Self {
            tx,
            dropped,
            body: response.into_body(),
            completion,
            metrics,
        }
    }

    async fn send(&mut self, bytes: impl Into<Bytes>) {
        let bytes = bytes.into();
        self.tx.send(Ok(Frame::data(bytes.clone()))).unwrap();
        let observed = self
            .body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(observed, bytes);
    }

    async fn finish(mut self, expected: TestResult) {
        drop(self.tx);
        assert!(self.body.frame().await.is_none());
        assert_eq!(self.completion.await.unwrap(), expected);
        self.dropped.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn chat_passes_partial_data_and_trailers_with_separate_milestones() {
    let mut f = Fixture::new(Api::Chat, true, 100, 100, 800);
    f.send(Bytes::from_static(b"\xef\xbb")).await;
    f.send(Bytes::from_static(b"\xbf: ping\r")).await;
    f.send(
        "\n\r\ndata: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}],\"usage\":null}\r\n\r\n",
    )
    .await;
    tokio::time::advance(Duration::from_millis(30)).await;
    f.send("data: {\"choices\":\r\ndata: [{\"delta\":{\"content\":\"")
        .await;
    let unicode = "雪".as_bytes();
    f.send(Bytes::copy_from_slice(&unicode[..1])).await;
    f.send(Bytes::copy_from_slice(&unicode[1..])).await;
    f.send("\"}}]}\r\n\r").await;
    tokio::time::advance(Duration::from_millis(40)).await;
    f.send("\ndata: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n")
        .await;
    tokio::time::advance(Duration::from_millis(20)).await;
    f.send("data: {\"choices\":[{\"delta\":{\"content\":\" finish\"}}]}\n\n")
        .await;
    tokio::time::advance(Duration::from_millis(10)).await;
    f.send("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n").await;
    let mut trailers = HeaderMap::new();
    trailers.append("x-test", "one".parse().unwrap());
    trailers.append("x-test", "two".parse().unwrap());
    f.tx.send(Ok(Frame::trailers(trailers.clone()))).unwrap();
    assert_eq!(
        f.body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap(),
        trailers
    );
    let metrics = f.metrics.clone();
    f.finish((
        Outcome::Completed,
        Some(Usage {
            input_tokens: 8,
            output_tokens: 3,
        }),
    ))
    .await;
    let text = metrics.render_prometheus();
    for (name, value) in [
        ("ttft_seconds_sum", "0.030000"),
        ("first_visible_output_seconds_sum", "0.030000"),
        ("first_tool_output_seconds_sum", "0.070000"),
        ("event_interval_seconds_count", "2"),
        ("content_interval_seconds_sum", "0.060000"),
        ("generation_duration_seconds_sum", "0.070000"),
        ("estimated_tpot_seconds_sum", "0.030000"),
        ("estimated_itl_seconds_count", "0"),
        ("output_tokens_total", "3"),
        ("requests_total{outcome=\"completed\"}", "1"),
    ] {
        assert!(
            text.contains(&format!("gateaegis_inference_{name} {value}\n")),
            "{name}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn continuous_upstream_usage_yields_a_mean_inter_token_interval() {
    let mut f = Fixture::new(Api::Chat, true, 100, 100, 800);
    for (content, count) in [("one", 1), (" two three", 3)] {
        f.send(format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"{content}\"}}}}],\"usage\":{{\"prompt_tokens\":8,\"completion_tokens\":{count}}}}}\n\n")).await;
        tokio::time::advance(Duration::from_millis(20)).await;
    }
    f.send("data: [DONE]\n\n").await;
    let metrics = f.metrics.clone();
    f.finish((
        Outcome::Completed,
        Some(Usage {
            input_tokens: 8,
            output_tokens: 3,
        }),
    ))
    .await;
    assert!(
        metrics
            .render_prometheus()
            .contains("gateaegis_inference_estimated_itl_seconds_sum 0.010000")
    );
}

#[tokio::test(start_paused = true)]
async fn first_output_deadline_ignores_role_and_pings() {
    let mut f = Fixture::new(Api::Chat, true, 50, 100, 500);
    f.send("data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\n")
        .await;
    for _ in 0..4 {
        tokio::time::advance(Duration::from_millis(10)).await;
        f.send("event: ping\ndata: heartbeat\n\n").await;
    }
    tokio::time::advance(Duration::from_millis(11)).await;
    assert!(matches!(
        f.body.frame().await,
        Some(Err(BodyError::Timeout))
    ));
    assert_eq!(f.completion.await.unwrap(), (Outcome::Timeout, None));
    assert!(f.body.frame().await.is_none());
    assert!(
        f.metrics
            .render_prometheus()
            .contains("gateaegis_inference_ttft_seconds_count 0")
    );
}

#[tokio::test(start_paused = true)]
async fn blocked_downstream_expires_with_only_one_buffered_frame() {
    for (progress, total) in [(45, 900), (900, 55)] {
        let mut f = Fixture::new(Api::Chat, true, 100, progress, total);
        f.send("data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n")
            .await;
        f.tx.send(Ok(Frame::data(Bytes::from_static(b": next\n\n"))))
            .unwrap();
        f.tx.send(Ok(Frame::data(Bytes::from_static(b": unpolled\n\n"))))
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(60)).await;
        f.dropped.await.unwrap();
        assert_eq!(f.completion.await.unwrap(), (Outcome::Timeout, None));
        let frame = f.body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(frame, ": next\n\n");
        assert!(matches!(
            f.body.frame().await,
            Some(Err(BodyError::Timeout))
        ));
        assert!(f.body.frame().await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn drop_cancels_a_silent_upstream_or_a_full_pump() {
    for full in [false, true] {
        let f = Fixture::new(Api::Chat, true, 100, 200, 800);
        if full {
            f.tx.send(Ok(Frame::data(Bytes::from_static(b": ready\n\n"))))
                .unwrap();
        }
        tokio::task::yield_now().await;
        let now = Instant::now();
        drop(f.body);
        assert_eq!(f.completion.await.unwrap(), (Outcome::Cancelled, None));
        f.dropped.await.unwrap();
        assert_eq!(Instant::now(), now);
    }
}

#[tokio::test(start_paused = true)]
async fn upstream_body_error_keeps_its_variant_and_drops_body() {
    let mut f = Fixture::new(Api::Chat, true, 100, 200, 800);
    f.tx.send(Err(BodyError::Transport("synthetic".into())))
        .unwrap();
    assert!(
        matches!(f.body.frame().await, Some(Err(BodyError::Transport(message))) if message == "synthetic")
    );
    assert_eq!(f.completion.await.unwrap(), (Outcome::UpstreamError, None));
    f.dropped.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn responses_and_messages_track_terminal_and_usage() {
    let mut f = Fixture::new(Api::Responses, true, 100, 200, 800);
    f.send("event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\",\"usage\":null}}\n\n")
        .await;
    f.send("event: response.function_call_arguments.delta\ndata: {\"delta\":\"{}\"}\n\n")
        .await;
    f.send("event: response.incomplete\ndata: {\"response\":{\"status\":\"incomplete\",\"usage\":{\"input_tokens\":9,\"output_tokens\":4}}}\n\n").await;
    f.finish((
        Outcome::Incomplete,
        Some(Usage {
            input_tokens: 9,
            output_tokens: 4,
        }),
    ))
    .await;

    for stop in [false, true] {
        let mut f = Fixture::new(Api::Messages, true, 100, 200, 800);
        f.send("event: message_start\ndata: {\"message\":{\"stop_reason\":null,\"usage\":{\"input_tokens\":7,\"output_tokens\":1}}}\n\n").await;
        f.send("event: content_block_delta\ndata: {\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"ignored\"}}\n\n").await;
        f.send("event: content_block_delta\ndata: {\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n").await;
        if stop {
            f.send("event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":6}}\n\nevent: message_stop\ndata: {}\n\n").await;
            f.finish((
                Outcome::Completed,
                Some(Usage {
                    input_tokens: 7,
                    output_tokens: 6,
                }),
            ))
            .await;
        } else {
            f.finish((Outcome::Incomplete, None)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn responses_startup_cannot_override_terminal_outcome_or_usage() {
    for terminal in [false, true] {
        let mut f = Fixture::new(Api::Responses, true, 100, 200, 800);
        f.send("event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\",\"usage\":null}}\n\n").await;
        f.send("event: response.in_progress\ndata: {\"type\":\"response.in_progress\",\"response\":{\"status\":\"in_progress\",\"usage\":{\"input_tokens\":1,\"output_tokens\":null}}}\n\n").await;
        f.send("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n").await;
        if terminal {
            f.send("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":9,\"output_tokens\":4}}}\n\n").await;
            f.finish((
                Outcome::Completed,
                Some(Usage {
                    input_tokens: 9,
                    output_tokens: 4,
                }),
            ))
            .await;
        } else {
            f.finish((Outcome::Incomplete, None)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn nonstream_responses_pending_status_does_not_confirm_usage() {
    let mut f = Fixture::new(Api::Responses, false, 100, 200, 800);
    f.send("{\"status\":\"in_progress\",\"output\":[],\"usage\":{\"input_tokens\":9,\"output_tokens\":4}}")
        .await;
    f.finish((Outcome::Incomplete, None)).await;
}

#[tokio::test(start_paused = true)]
async fn malformed_and_oversized_sse_are_not_counted_as_completed() {
    for (data, expected) in [
        ("data: [DONE]\n\n", Outcome::Incomplete),
        (
            "data: {\"choices\":[{\"delta\":{\"content\":\"text\"}}]}\n\ndata: [DONE]\n",
            Outcome::Incomplete,
        ),
        (
            "event: error\ndata: {\"type\":\"error\"}\n\n",
            Outcome::UpstreamError,
        ),
        ("data: invalid\n\ndata: [DONE]\n\n", Outcome::UpstreamError),
    ] {
        let mut f = Fixture::new(Api::Chat, true, 100, 200, 800);
        f.send(data).await;
        f.finish((expected, None)).await;
    }

    let mut f = Fixture::new(Api::Chat, true, 100, 200, 800);
    f.send("data: ").await;
    f.send(vec![b'x'; sse::EVENT_BYTES]).await;
    f.send("\n\ndata: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
        .await;
    let metrics = f.metrics.clone();
    f.finish((Outcome::Incomplete, None)).await;
    assert!(
        metrics
            .render_prometheus()
            .contains("gateaegis_inference_observation_limited_total 1")
    );
}

#[tokio::test(start_paused = true)]
async fn nonstream_has_a_first_body_deadline_and_bounded_result_validation() {
    let mut f = Fixture::new(Api::Chat, false, 50, 100, 1000);
    tokio::time::advance(Duration::from_millis(55)).await;
    assert!(matches!(
        f.body.frame().await,
        Some(Err(BodyError::Timeout))
    ));
    assert_eq!(f.completion.await.unwrap(), (Outcome::Timeout, None));

    let mut f = Fixture::new(Api::Embeddings, false, 50, 100, 1000);
    f.send("{\"data\":[{\"embedding\":[0.01,0.02]}],").await;
    tokio::time::advance(Duration::from_millis(55)).await;
    f.send("\"usage\":{\"prompt_tokens\":5}}").await;
    f.finish((
        Outcome::Completed,
        Some(Usage {
            input_tokens: 5,
            output_tokens: 0,
        }),
    ))
    .await;

    let mut f = Fixture::new(Api::Chat, false, 50, 100, 1000);
    f.send("{}").await;
    f.finish((Outcome::UpstreamError, None)).await;

    let mut f = Fixture::new(Api::Chat, false, 50, 100, 1000);
    f.send(vec![b' '; JSON_BYTES + 1]).await;
    f.finish((Outcome::Incomplete, None)).await;
}
