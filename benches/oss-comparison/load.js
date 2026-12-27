import http from "k6/http";
import { Counter, Trend } from "k6/metrics";

const base = __ENV.BENCH_URL;
const preflightOnly = __ENV.BENCH_PREFLIGHT_ONLY === "1";
const bodies = {
  small: "6761746561656769732d6f73732d7631".repeat(128),
  large: "6761746561656769732d6f73732d7631".repeat(2048),
};
const samples = new Counter("verified");
const invalid = new Counter("invalid_response");
const latency = new Trend("verified_latency", true);
const thresholds = {};
const scenarios = {};
const stages = [
  { name: "small_2000", size: "small", rate: 2000 },
  { name: "small_6000", size: "small", rate: 6000 },
  { name: "small_12000", size: "small", rate: 12000 },
  { name: "large_1000", size: "large", rate: 1000 },
];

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

scenarios.warmup = scenario("warmup", "small", 1000, 0, 3, 32);
for (const [index, stage] of stages.entries()) {
  scenarios[stage.name] = scenario(stage.name, stage.size, stage.rate, 4 + index * 6, 5, 96);
  for (const metric of ["verified", "invalid_response"]) {
    thresholds[metric + "{stage:" + stage.name + "}"] = ["count>=0"];
  }
  thresholds["dropped_iterations{scenario:" + stage.name + "}"] = ["count>=0"];
  thresholds["verified_latency{stage:" + stage.name + "}"] = ["p(99)>=0"];
}

export const options = preflightOnly ? { vus: 1, iterations: 1 } : {
  scenarios,
  thresholds,
  systemTags: ["scenario", "method", "status", "proto", "expected_response"],
  summaryTrendStats: ["avg", "med", "p(95)", "p(99)", "max"],
};

export function setup() {
  for (const [size, path] of [["small", "4k"], ["large", "64k"]]) {
    const response = http.get(base + "/" + path, { redirects: 0, timeout: "2s" });
    if (!valid(response, size)) {
      throw new Error("Preflight " + path + " failed with HTTP " + response.status + " (" +
        response.error + "), bytes " + (response.body || "").length);
    }
  }
}

function valid(response, size) {
  return response.status === 200 &&
    response.proto === "HTTP/1.1" &&
    response.headers["Content-Type"] === "application/octet-stream" &&
    response.body === bodies[size];
}

export default function () {
  if (preflightOnly) return;
  const size = __ENV.PAYLOAD_SIZE;
  const path = size === "small" ? "4k" : "64k";
  const tags = { stage: __ENV.STAGE };
  const response = http.get(base + "/" + path, { redirects: 0, timeout: "1s", tags });
  const ok = valid(response, size);
  invalid.add(ok ? 0 : 1, tags);
  samples.add(ok ? 1 : 0, tags);
  if (ok) {
    latency.add(response.timings.duration, tags);
  }
}

export function handleSummary(data) {
  if (preflightOnly) return { stdout: "{}" + "\n" };
  const result = {};
  for (const stage of stages) {
    const metric = (name) => data.metrics[name + "{stage:" + stage.name + "}"]?.values ?? {};
    result[stage.name] = {
      target_rps: stage.rate,
      duration_s: 5,
      good: metric("verified").count ?? 0,
      invalid: metric("invalid_response").count ?? 0,
      dropped: data.metrics["dropped_iterations{scenario:" + stage.name + "}"]?.values.count ?? 0,
      latency_ms: metric("verified_latency"),
    };
  }
  return { stdout: JSON.stringify(result) + "\n" };
}
