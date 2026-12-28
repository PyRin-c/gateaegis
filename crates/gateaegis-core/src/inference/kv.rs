//! Bounded per-request prefix hints from the trusted tokenizer.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::de::{self, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use super::MAX_WORKERS_PER_POOL;

pub(super) const MAX_HINT_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Default)]
pub(crate) struct KvHints(HashMap<String, ReusablePrefix>);

struct ReusablePrefix {
    process_start_seconds: f64,
    cached_tokens: u64,
    expires_at: Instant,
}

impl KvHints {
    pub(crate) fn reusable_tokens(
        &self,
        endpoint: &str,
        process_start_seconds: Option<f64>,
        now: Instant,
    ) -> u64 {
        let Some(hint) = self.0.get(endpoint) else {
            return 0;
        };
        if now < hint.expires_at
            && process_start_seconds
                .is_some_and(|epoch| epoch.to_bits() == hint.process_start_seconds.to_bits())
        {
            hint.cached_tokens
        } else {
            0
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct KvQuery<'a> {
    pub(super) tenant: &'a str,
    pub(super) revision: &'a str,
    pub(super) block_tokens: u32,
    pub(super) max_age: Duration,
}

impl KvQuery<'_> {
    pub(super) fn parse_reply(
        self,
        body: &[u8],
        request_id: &str,
        started_at: Instant,
        eligible: impl Fn(&str) -> bool,
    ) -> Result<(u64, KvHints), serde_json::Error> {
        // Parse the required count independently. An invalid optional field must not affect admission.
        let Object(Count { input_tokens }) = serde_json::from_slice(body)?;
        let hints = serde_json::from_slice::<Object<HintReply>>(body)
            .ok()
            .and_then(|Object(reply)| {
                self.validate(reply.kv.0, request_id, input_tokens, started_at, eligible)
            })
            .unwrap_or_default();
        Ok((input_tokens, hints))
    }

    fn validate(
        self,
        hints: WireHints,
        request_id: &str,
        input_tokens: u64,
        started_at: Instant,
        eligible: impl Fn(&str) -> bool,
    ) -> Option<KvHints> {
        if hints.request_id != request_id
            || hints.tenant != self.tenant
            || hints.revision != self.revision
        {
            return None;
        }
        let block = u64::from(self.block_tokens);
        let mut seen = HashSet::with_capacity(hints.workers.0.len());
        let mut reusable = HashMap::with_capacity(hints.workers.0.len());
        for worker in hints.workers.0 {
            let address: SocketAddr = worker.endpoint.parse().ok()?;
            // The token must round identically to the epoch read from Prometheus.
            let process_start_seconds: f64 =
                worker.process_start_time_seconds.get().parse().ok()?;
            if address.port() == 0
                || !eligible(&worker.endpoint)
                || !seen.insert(address)
                || !process_start_seconds.is_finite()
                || process_start_seconds <= 0.0
                || worker.cached_tokens == 0
                || worker.cached_tokens > input_tokens
                || worker.cached_tokens.checked_rem(block) != Some(0)
            {
                return None;
            }
            let remaining = self
                .max_age
                .checked_sub(Duration::from_millis(worker.age_ms));
            if let Some(expires_at) = remaining.and_then(|ttl| started_at.checked_add(ttl)) {
                reusable.insert(
                    worker.endpoint,
                    ReusablePrefix {
                        process_start_seconds,
                        cached_tokens: worker.cached_tokens,
                        expires_at,
                    },
                );
            }
        }
        Some(KvHints(reusable))
    }
}

#[derive(Deserialize)]
struct Count {
    input_tokens: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HintReply {
    #[serde(rename = "input_tokens")]
    _input_tokens: u64,
    kv: Object<WireHints>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHints {
    request_id: String,
    tenant: String,
    revision: String,
    workers: Workers,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireWorker {
    endpoint: String,
    process_start_time_seconds: Box<RawValue>,
    cached_tokens: u64,
    age_ms: u64,
}

// Derived structs also accept field sequences. Require named JSON objects for all bindings.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with named fields")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

struct Workers(Vec<WireWorker>);

impl<'de> Deserialize<'de> for Workers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct WorkerVisitor;

        impl<'de> Visitor<'de> for WorkerVisitor {
            type Value = Workers;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "at most {MAX_WORKERS_PER_POOL} worker hints")
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut workers = Vec::new();
                while workers.len() < MAX_WORKERS_PER_POOL {
                    match seq.next_element::<Object<WireWorker>>()? {
                        Some(Object(worker)) => workers.push(worker),
                        None => return Ok(Workers(workers)),
                    }
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(MAX_WORKERS_PER_POOL + 1, &self));
                }
                Ok(Workers(workers))
            }
        }

        deserializer.deserialize_seq(WorkerVisitor)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const FIRST: &str = "127.0.0.1:8000";
    const SECOND: &str = "[::1]:8001";
    const QUERY: KvQuery<'_> = KvQuery {
        tenant: "verified-tenant",
        revision: "deployment-v2",
        block_tokens: 16,
        max_age: Duration::from_millis(100),
    };

    fn worker(endpoint: &str, age_ms: u64) -> Value {
        json!({"endpoint": endpoint, "age_ms": age_ms, "cached_tokens": 256, "process_start_time_seconds": 123.5})
    }

    fn reply(workers: &[Value]) -> Value {
        json!({"input_tokens": 512, "kv": {"request_id": "gateway-id", "tenant": QUERY.tenant,
            "revision": QUERY.revision, "workers": workers}})
    }

    fn parse_raw(body: &str, started: Instant) -> (u64, KvHints) {
        QUERY
            .parse_reply(body.as_bytes(), "gateway-id", started, |endpoint| {
                matches!(endpoint, FIRST | SECOND | "[0:0:0:0:0:0:0:1]:8001")
            })
            .expect("valid count")
    }

    #[test]
    fn freshness_includes_full_exchange_and_wait_for_selection() {
        let started = Instant::now();
        let (count, hints) = parse_raw(
            &reply(&[worker(FIRST, 10), worker(SECOND, 100)]).to_string(),
            started,
        );
        assert_eq!(count, 512);
        assert_eq!(
            hints.reusable_tokens(FIRST, Some(123.5), started + Duration::from_millis(89)),
            256
        );
        assert_eq!(
            hints.reusable_tokens(FIRST, Some(123.5), started + Duration::from_millis(90)),
            0
        );
        assert_eq!(hints.reusable_tokens(SECOND, Some(123.5), started), 0);
        assert_eq!(hints.reusable_tokens(FIRST, None, started), 0);
        assert_eq!(hints.reusable_tokens(FIRST, Some(123.500_001), started), 0);
    }

    #[test]
    fn decimal_epoch_uses_the_same_rounding_as_prometheus() {
        let started = Instant::now();
        let epoch: f64 = "1735341234.1000001".parse().expect("epoch");
        let adjacent = f64::from_bits(epoch.to_bits() - 1);
        let body = reply(&[worker(FIRST, 0)])
            .to_string()
            .replace("123.5", "1735341234.1000001");
        let (_, hints) = parse_raw(&body, started);
        assert_eq!(hints.reusable_tokens(FIRST, Some(epoch), started), 256);
        assert_eq!(hints.reusable_tokens(FIRST, Some(adjacent), started), 0);
    }

    #[test]
    fn malformed_or_ambiguous_hints_preserve_only_the_exact_count() {
        let started = Instant::now();
        let valid = reply(&[worker(FIRST, 0)]);
        let assert_ignored = |body: &str| {
            let (count, hints) = parse_raw(body, started);
            assert_eq!(count, 512);
            assert!(hints.0.is_empty());
        };
        for body in [
            r#"{"input_tokens":512}"#,
            r#"{"input_tokens":512,"kv":false}"#,
            r#"{"input_tokens":512,"kv":{"process_start_time_seconds":1e999}}"#,
        ] {
            assert_ignored(body);
        }
        let body = valid.to_string();
        assert_ignored(&body.replacen("\"kv\":", "\"kv\":null,\"kv\":", 1));
        assert_ignored(&body.replacen(
            "\"request_id\":",
            "\"request_id\":\"other-request\",\"request_id\":",
            1,
        ));
        assert_ignored(&body.replacen("123.5", "1e999", 1));
        for key in ["request_id", "tenant", "revision"] {
            let mut invalid = valid.clone();
            invalid["kv"][key] = json!("wrong");
            assert_ignored(&invalid.to_string());
        }
        for (field, value) in [
            ("cached_tokens", json!(0)),
            ("cached_tokens", json!(17)),
            ("cached_tokens", json!(528)),
            ("cached_tokens", json!("256")),
            ("endpoint", json!("localhost:8000")),
            ("endpoint", json!("127.0.0.1:8002")),
            ("process_start_time_seconds", json!(0)),
            ("process_start_time_seconds", json!("123.5")),
            ("process_start_time_seconds", json!("NaN")),
            ("age_ms", json!(-1)),
        ] {
            let mut invalid = valid.clone();
            invalid["kv"]["workers"][0][field] = value;
            assert_ignored(&invalid.to_string());
        }
        assert_ignored(&reply(&[worker(FIRST, 0), worker(FIRST, 1)]).to_string());
        assert_ignored(
            &reply(&[worker(SECOND, 0), worker("[0:0:0:0:0:0:0:1]:8001", 0)]).to_string(),
        );
        assert_ignored(&reply(&[worker(FIRST, 0), worker("127.0.0.1:8002", 0)]).to_string());
        assert_ignored(&reply(&[json!([FIRST, 123.5, 256, 0])]).to_string());

        for body in [
            r#"{"input_tokens":512,"kv":foo}"#,
            r#"{"input_tokens":512,"input_tokens":512}"#,
            r#"{"input_tokens":"512"}"#,
            "[512]",
        ] {
            assert!(
                QUERY
                    .parse_reply(body.as_bytes(), "gateway-id", started, |_| true)
                    .is_err()
            );
        }
    }

    #[test]
    fn all_workers_fit_the_opt_in_bound_with_long_identifiers_and_ipv6() {
        let tenant = "t".repeat(256);
        let revision = "r".repeat(256);
        let query = KvQuery {
            tenant: &tenant,
            revision: &revision,
            ..QUERY
        };
        let endpoints = (0..=MAX_WORKERS_PER_POOL)
            .map(|index| {
                format!(
                    "[aaaa:bbbb:cccc:dddd:eeee:ffff:abcd:1234]:{}",
                    65000 + index
                )
            })
            .collect::<Vec<_>>();
        let started = Instant::now();
        let mut workers = endpoints
            .iter()
            .map(|endpoint| worker(endpoint, 0))
            .collect::<Vec<_>>();
        let excess = workers.pop().expect("extra worker");
        let mut response = reply(&workers);
        response["kv"]["tenant"] = json!(tenant);
        response["kv"]["revision"] = json!(revision);
        let body = response.to_string();
        assert!(body.len() > 4096 && body.len() <= MAX_HINT_RESPONSE_BYTES);
        let parse = |body: &str| {
            query
                .parse_reply(body.as_bytes(), "gateway-id", started, |_| true)
                .expect("valid count")
        };
        let (_, hints) = parse(&body);
        assert_eq!(hints.0.len(), MAX_WORKERS_PER_POOL);
        response["kv"]["workers"]
            .as_array_mut()
            .expect("worker array")
            .push(excess);
        let (_, hints) = parse(&response.to_string());
        assert!(hints.0.is_empty());
    }
}
