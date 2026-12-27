import http from "k6/http";
import { Counter, Trend } from "k6/metrics";

const base = __ENV.BENCH_URL;
const mode = __ENV.BENCH_MODE || "h2"; // "h2" | "cold"
const preflightOnly = __ENV.BENCH_PREFLIGHT_ONLY === "1";

const bodies = {
  small: "6761746561656769732d6f73732d7631".repeat(128),
  large: "6761746561656769732d6f73732d7631".repeat(2048),
};

const samples = new Counter("verified");
const invalid = new Counter("invalid_response");
const latency = new Trend("verified_latency", true);
const tlsHandshake = new Trend("verified_tls_ms", true);

const stages = mode === "cold"
  ? [
      { name: "tls_cold_400", size: "small", rate: 400, duration: 5, vus: 64 },
    ]
  : [
      { name: "h2_4k_2000", size: "small", rate: 2000, duration: 5, vus: 96 },
      { name: "h2_64k_1000", size: "large", rate: 1000, duration: 5, vus: 96 },
    ];

const thresholds = {};
const scenarios = {};

function scenario(name, size, rate, start, duration, vus) {
  return {
    executor: "constant-arrival-rate",
    startTime: start + "s",
    duration: duration + "s",
    gracefulStop: "1s",
    rate,
    preAllocatedVUs: vus,
    maxVUs: vus,
    tags: { stage: name },
    env: { PAYLOAD_SIZE: size, STAGE: name },
  };
}

if (mode === "cold") {
  scenarios.warmup = scenario("warmup", "small", 100, 0, 2, 16);
} else {
  scenarios.warmup = scenario("warmup", "small", 1000, 0, 3, 32);
}

let offset = mode === "cold" ? 3 : 4;
for (const stage of stages) {
  scenarios[stage.name] = scenario(stage.name, stage.size, stage.rate, offset, stage.duration, stage.vus);
  offset += stage.duration + 1;
  for (const metric of ["verified", "invalid_response"]) {
    thresholds[metric + "{stage:" + stage.name + "}"] = ["count>=0"];
  }
  thresholds["dropped_iterations{scenario:" + stage.name + "}"] = ["count>=0"];
  thresholds["verified_latency{stage:" + stage.name + "}"] = ["p(99)>=0"];
  thresholds["verified_tls_ms{stage:" + stage.name + "}"] = ["p(99)>=0"];
}

export const options = preflightOnly
  ? { vus: 1, iterations: 1, insecureSkipTLSVerify: true, noConnectionReuse: mode === "cold" }
  : {
      insecureSkipTLSVerify: true,
      noConnectionReuse: mode === "cold",
      scenarios,
      thresholds,
      systemTags: ["scenario", "method", "status", "proto", "expected_response"],
      summaryTrendStats: ["avg", "med", "p(95)", "p(99)", "max"],
    };

let negotiatedMeta = {};

function valid(response, size) {
  return (
    response.status === 200 &&
    response.proto === "HTTP/2.0" &&
    response.tls_version === http.TLS_1_3 &&
    response.headers["Content-Type"] === "application/octet-stream" &&
    response.body === bodies[size]
  );
}

export function setup() {
  let meta = {};
  for (const [size, path] of [["small", "4k"], ["large", "64k"]]) {
    const response = http.get(base + "/" + path, { redirects: 0, timeout: "3s" });
    if (!valid(response, size)) {
      throw new Error(
        `Preflight ${path} failed: status=${response.status} proto=${response.proto} ` +
        `tls=${response.tls_version} cipher=${response.tls_cipher_suite} err=${response.error} bytes=${(response.body || "").length}`
      );
    }
    meta = {
      proto: response.proto,
      tls_version: response.tls_version,
      tls_cipher_suite: response.tls_cipher_suite,
    };
  }
  return meta;
}

export default function (meta) {
  if (preflightOnly) {
    negotiatedMeta = meta;
    return;
  }
  const size = __ENV.PAYLOAD_SIZE;
  const path = size === "small" ? "4k" : "64k";
  const tags = { stage: __ENV.STAGE };
  const response = http.get(base + "/" + path, { redirects: 0, timeout: "2s", tags });
  const ok = valid(response, size);
  invalid.add(ok ? 0 : 1, tags);
  samples.add(ok ? 1 : 0, tags);
  if (ok) {
    latency.add(response.timings.duration, tags);
    tlsHandshake.add(response.timings.tls_handshaking, tags);
  }
}

export function handleSummary(data) {
  if (preflightOnly) {
    return { stdout: JSON.stringify({ preflight: "ok", mode }) + "\n" };
  }
  const result = {};
  for (const stage of stages) {
    const metric = (name) => data.metrics[name + "{stage:" + stage.name + "}"]?.values ?? {};
    result[stage.name] = {
      target_rps: stage.rate,
      duration_s: stage.duration,
      good: metric("verified").count ?? 0,
      invalid: metric("invalid_response").count ?? 0,
      dropped: data.metrics["dropped_iterations{scenario:" + stage.name + "}"]?.values.count ?? 0,
      latency_ms: metric("verified_latency"),
      tls_ms: metric("verified_tls_ms"),
    };
  }
  return { stdout: JSON.stringify(result) + "\n" };
}
