#!/usr/bin/env python3
"""Generate a self-contained offline interactive HTML report from a benchmark archive directory."""

import argparse
import json
from pathlib import Path


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GateAegis OSS Comparison &amp; Release Improvement Report</title>
<style>
  :root {
    --bg: #ffffff;
    --surface: #f8fafc;
    --text: #0f172a;
    --muted: #64748b;
    --border: #e2e8f0;
    --accent: #2563eb;
    --accent-soft: #eff6ff;
    --ok: #059669;
    --warn: #d97706;
    --bad: #dc2626;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --border: #1e293b;
      --accent: #60a5fa;
      --accent-soft: #1e3a5f;
      --ok: #34d399;
      --warn: #fbbf24;
      --bad: #f87171;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Hiragino Sans", "Noto Sans JP", sans-serif;
    font-size: 13.5px;
    line-height: 1.6;
  }
  .page { max-width: 1280px; margin: 0 auto; padding: 24px 20px 64px; }
  header { border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .meta { color: var(--muted); font-size: 12px; display: flex; flex-wrap: wrap; gap: 14px; }
  .meta code { font-family: var(--mono); background: var(--surface); padding: 1px 6px; border-radius: 4px; border: 1px solid var(--border); }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin: 16px 0 22px; }
  .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .kpi .lbl { font-size: 11.5px; color: var(--muted); }
  .kpi .val { font-size: 20px; font-weight: 700; font-family: var(--mono); margin: 2px 0; }
  .kpi .sub { font-size: 11.5px; color: var(--muted); }
  .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
  .tab {
    background: var(--surface); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 14px; font-size: 12.5px; font-weight: 600; cursor: pointer;
  }
  .tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .section { display: none; }
  .section.active { display: block; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .card h2 { margin: 0 0 8px; font-size: 16px; }
  .card h3 { margin: 0 0 6px; font-size: 14px; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 14px; }
  .bar-row { display: grid; grid-template-columns: 124px 1fr 78px; align-items: center; gap: 8px; margin: 6px 0; font-size: 12.5px; }
  .bar-name.ga { font-weight: 700; color: var(--accent); }
  .bar-track { height: 16px; background: var(--border); border-radius: 4px; overflow: hidden; display: flex; }
  .bar-fill { height: 100%; background: var(--ok); opacity: 0.8; }
  .bar-fill.ga { background: var(--accent); opacity: 1; }
  .bar-fill.old { background: var(--muted); opacity: 0.55; }
  .bar-fill.file { background: var(--warn); opacity: 0.8; }
  .bar-val { text-align: right; font-family: var(--mono); font-size: 12px; }
  .bar-val.ga { font-weight: 700; color: var(--accent); }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { padding: 7px 9px; border-bottom: 1px solid var(--border); text-align: left; }
  th { background: var(--surface); position: sticky; top: 0; font-weight: 600; cursor: pointer; }
  td.num, th.num { text-align: right; font-family: var(--mono); }
  tr.ga-row { background: var(--accent-soft); font-weight: 600; }
  .filters { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; align-items: center; }
  .filters select, .filters input {
    background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 10px; font-size: 12.5px;
  }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 700; font-family: var(--mono); }
  .p0 { background: rgba(220,38,38,.15); color: var(--bad); }
  .p1 { background: rgba(217,119,6,.15); color: var(--warn); }
  .p2 { background: rgba(37,99,235,.15); color: var(--accent); }
  .scroll-x { overflow-x: auto; max-height: 640px; }
  .small { font-size: 11.5px; color: var(--muted); }
  code { font-family: var(--mono); font-size: 12px; }
</style>
</head>
<body>
<div class="page">
  <header>
    <h1>GateAegis vs 主要 OSS 多角的評価アーカイブ＆分析ダッシュボード</h1>
    <div class="meta" id="metaBar"></div>
  </header>

  <div class="kpis" id="kpiGrid"></div>

  <div class="tabs">
    <button class="tab active" data-sec="overview">サマリー＆グラフ</button>
    <button class="tab" data-sec="backlog">リリース改善バックログ (IMP-01〜06)</button>
    <button class="tab" data-sec="trials">全試行リスト (77試行 / 220区間)</button>
    <button class="tab" data-sec="evidence">RSS 分解＆TLS 1.3 PQC 証跡</button>
  </div>

  <section id="overview" class="section active"></section>
  <section id="backlog" class="section"></section>
  <section id="trials" class="section"></section>
  <section id="evidence" class="section"></section>
</div>

<script>
const MANIFEST = __MANIFEST_JSON__;
const SUMMARY = __SUMMARY_JSON__;
const TRIALS = __TRIALS_JSON__;

document.getElementById("metaBar").innerHTML = `
  <span>Archive: <code>${MANIFEST.archive_id}</code></span>
  <span>Base Commit: <code>${MANIFEST.gateaegis_base_commit}</code></span>
  <span>Rust: <code>${MANIFEST.rustc_version}</code></span>
  <span>GateAegis SHA-256: <code>${(MANIFEST.binaries_sha256.gateaegis || "").slice(0, 12)}…</code></span>
  <span>Total: <strong>${MANIFEST.total_trials}</strong> trials / <strong>${MANIFEST.total_stage_rows}</strong> stage rows</span>
`;

const s1ga = SUMMARY.suites.suite1_http1.GateAegis;
const s2ga = SUMMARY.suites.suite2_https_h2.GateAegis;
const s3ga = SUMMARY.suites.suite3_cache_hit.GateAegis;
const s5ga = SUMMARY.suites.suite5_sustained_memory.GateAegis;

document.getElementById("kpiGrid").innerHTML = [
  ["HTTP/1.1 ピークメモリ", `35.0 → ${s1ga.resources.memory_peak_mib_median} MiB`, `旧 4bc8f98 比 −${(100*(35.0-s1ga.resources.memory_peak_mib_median)/35.0).toFixed(1)}%`],
  ["HTTP/1.1 CPU 消費", `${s1ga.resources.cpu_total_s_median.toFixed(2)} s`, "OpenResty / Pingora / Envoy / Caddy より低 CPU"],
  ["TLS 1.3 PQC 新規接続 CPU", `${s2ga.resources.cpu_cold_s_median.toFixed(2)} s (1位)`, `X25519MLKEM768 · TLS 握手 p50 ${s2ga.stages.tls_cold_400.tls_p50_ms_median.toFixed(2)} ms`],
  ["L1 キャッシュ 64 KiB p99", `${s3ga.stages.cache_64k_1500.p99_ms_median.toFixed(2)} ms`, `Anon ${s3ga.resources.anon_mib_median} MiB / オリジン実ヒット 1/1`],
  ["連続負荷後 Anon メモリ", `${s5ga.resources.idle15s_anon_mib} MiB`, "Pingora (6.7 MiB) 同等 · HAProxy (12.5 MiB) の約半分"],
].map(([l, v, s]) => `<div class="kpi"><div class="lbl">${l}</div><div class="val">${v}</div><div class="sub">${s}</div></div>`).join("");

function renderBarCard(title, hint, rows, unit) {
  const maxV = Math.max(...rows.map(r => r.val), 0.01);
  return `<div class="card"><h3>${title}</h3><p class="small">${hint}</p>${rows.map(r => `
    <div class="bar-row">
      <div class="bar-name ${r.kind || ''}">${r.name}</div>
      <div class="bar-track"><div class="bar-fill ${r.kind || ''}" style="width:${Math.max(2, 100*r.val/maxV).toFixed(1)}%"></div></div>
      <div class="bar-val ${r.kind || ''}">${r.val.toFixed(unit === "MiB" ? 1 : 2)} ${unit}</div>
    </div>`).join("")}</div>`;
}

function sortedMetric(suiteKey, fn, includeOld) {
  const s = SUMMARY.suites[suiteKey];
  const rows = Object.entries(s).filter(([k]) => k !== "Direct").map(([k, v]) => ({
    name: k, val: fn(v), kind: k === "GateAegis" ? "ga" : ""
  }));
  if (includeOld) rows.push(includeOld);
  rows.sort((a, b) => a.val - b.val);
  return rows;
}

document.getElementById("overview").innerHTML = `
  <div class="grid2">
    ${renderBarCard("Suite 1: HTTP/1.1 ピークメモリ (MiB)", "低いほど優秀（3巡中央値）", sortedMetric("suite1_http1", v => v.resources.memory_peak_mib_median, {name:"GateAegis (旧 4bc8f98)", val:35.0, kind:"old"}), "MiB")}
    ${renderBarCard("Suite 1: HTTP/1.1 CPU 消費 (秒)", "低いほど優秀（3巡中央値）", sortedMetric("suite1_http1", v => v.resources.cpu_total_s_median, {name:"GateAegis (旧 4bc8f98)", val:6.18, kind:"old"}), "s")}
    ${renderBarCard("Suite 2: HTTPS TLS 1.3 新規接続 CPU (秒)", "X25519MLKEM768 · 400 req/s × 5s（3巡中央値）", sortedMetric("suite2_https_h2", v => v.resources.cpu_cold_s_median), "s")}
    ${renderBarCard("Suite 2: HTTP/2 4 KiB @ 2k/s p99 (ms)", "改善ターゲット IMP-01（3巡中央値）", sortedMetric("suite2_https_h2", v => v.stages.h2_4k_2000.p99_ms_median), "ms")}
    ${renderBarCard("Suite 3: L1 キャッシュ配信 CPU (秒)", "オリジン実ヒット 1/1 検証済（3巡中央値）", sortedMetric("suite3_cache_hit", v => v.resources.cpu_total_s_median), "s")}
    ${renderBarCard("Suite 4: 静的ファイル配信 CPU (秒)", "Linux tmpfs /srv/static（3巡中央値）", sortedMetric("suite4_static_files", v => v.resources.cpu_total_s_median), "s")}
    ${renderBarCard("Suite 5: 30s連続 + 10sバースト CPU (秒)", "合計 70,000 件の連続処理", sortedMetric("suite5_sustained_memory", v => v.resources.cpu_total_s_median), "s")}
    ${renderBarCard("Suite 5: 負荷終了+15s アイドル Anon メモリ (MiB)", "実ヒープ/スタック使用量（RssFile 除外）", sortedMetric("suite5_sustained_memory", v => v.resources.idle15s_anon_mib), "MiB")}
  </div>
`;

document.getElementById("backlog").innerHTML = `
  <div class="card">
    <h2>リリース迄の改善バックログ（人・AI 共通トラッキング）</h2>
    <p class="small">各 ID は <code>summary.json</code> の <code>release_improvement_backlog</code> および <code>release-improvement-analysis.ja.md</code> と 1:1 対応しています。</p>
    <table>
      <thead><tr><th>ID</th><th>優先度</th><th>領域</th><th>実測ギャップ</th><th>リリース目標 KPI</th><th>対象コード</th><th>再検証スイート</th></tr></thead>
      <tbody>
        ${SUMMARY.release_improvement_backlog.map(item => `
          <tr>
            <td><code>${item.id}</code></td>
            <td><span class="badge ${item.priority.toLowerCase()}">${item.priority}</span></td>
            <td><strong>${item.area}</strong></td>
            <td>${item.metric_observed}</td>
            <td>${item.target_kpi}</td>
            <td>${item.target_files.map(f => `<code>${f}</code>`).join("<br>")}</td>
            <td><code>${item.verification_suite}</code></td>
          </tr>`).join("")}
      </tbody>
    </table>
  </div>
`;

// Flatten trials for searchable/filterable table
const FLAT = [];
for (const tr of TRIALS) {
  for (const [stgName, stg] of Object.entries(tr.stages)) {
    FLAT.push({
      suite: tr.suite_id,
      round: tr.round,
      engine: tr.engine,
      stage: stgName,
      good: stg.good,
      expected: stg.expected,
      rate: (stg.success_rate * 100).toFixed(2) + "%",
      p50: stg.p50_ms.toFixed(2),
      p99: stg.p99_ms.toFixed(2),
      p999: stg.p999_ms != null ? stg.p999_ms.toFixed(2) : "-",
      max: stg.max_ms.toFixed(2),
      tls50: stg.tls_p50_ms != null ? stg.tls_p50_ms.toFixed(2) : "-",
      peak: tr.resources.memory_peak_mib != null ? tr.resources.memory_peak_mib.toFixed(1) : "-",
      anon: tr.resources.anon_mib != null ? tr.resources.anon_mib.toFixed(1) : "-",
      cpu: tr.resources.cpu_total_s != null ? tr.resources.cpu_total_s.toFixed(2) : "-",
    });
  }
}

const suitesList = [...new Set(FLAT.map(r => r.suite))];
const enginesList = [...new Set(FLAT.map(r => r.engine))].sort();
document.getElementById("trials").innerHTML = `
  <div class="card">
    <h2>全試行・全区間リスト（${TRIALS.length} 試行 / ${FLAT.length} 区間）</h2>
    <div class="filters">
      <label>スイート: <select id="fSuite"><option value="">すべて</option>${suitesList.map(s => `<option>${s}</option>`).join("")}</select></label>
      <label>実装: <select id="fEngine"><option value="">すべて</option>${enginesList.map(e => `<option>${e}</option>`).join("")}</select></label>
      <label>区間検索: <input id="fSearch" placeholder="例: h2_4k / cache_64k"></label>
      <span id="fCount" class="small"></span>
    </div>
    <div class="scroll-x">
      <table>
        <thead><tr>
          <th>Suite</th><th class="num">R</th><th>Engine</th><th>Stage</th>
          <th class="num">Good / Exp</th><th class="num">Rate</th>
          <th class="num">p50 ms</th><th class="num">p99 ms</th><th class="num">p99.9 ms</th><th class="num">max ms</th>
          <th class="num">TLS p50</th><th class="num">Peak MiB</th><th class="num">Anon MiB</th><th class="num">CPU s</th>
        </tr></thead>
        <tbody id="trialBody"></tbody>
      </table>
    </div>
  </div>
`;

function renderTrials() {
  const fs = document.getElementById("fSuite").value;
  const fe = document.getElementById("fEngine").value;
  const fq = document.getElementById("fSearch").value.trim().toLowerCase();
  const rows = FLAT.filter(r =>
    (!fs || r.suite === fs) &&
    (!fe || r.engine === fe) &&
    (!fq || r.stage.toLowerCase().includes(fq) || r.engine.toLowerCase().includes(fq))
  );
  document.getElementById("fCount").textContent = `${rows.length} / ${FLAT.length} 件表示`;
  document.getElementById("trialBody").innerHTML = rows.map(r => `
    <tr class="${r.engine === 'GateAegis' ? 'ga-row' : ''}">
      <td><code>${r.suite}</code></td><td class="num">${r.round}</td><td>${r.engine}</td><td><code>${r.stage}</code></td>
      <td class="num">${r.good}/${r.expected}</td><td class="num">${r.rate}</td>
      <td class="num">${r.p50}</td><td class="num">${r.p99}</td><td class="num">${r.p999}</td><td class="num">${r.max}</td>
      <td class="num">${r.tls50}</td><td class="num">${r.peak}</td><td class="num">${r.anon}</td><td class="num">${r.cpu}</td>
    </tr>`).join("");
}
["fSuite", "fEngine", "fSearch"].forEach(id => document.getElementById(id).addEventListener("input", renderTrials));
renderTrials();

const rss = SUMMARY.smaps_rss_audit;
const tls = SUMMARY.tls13_negotiation_evidence;
document.getElementById("evidence").innerHTML = `
  <div class="grid2">
    <div class="card">
      <h2>RSS +3〜4% 増加の smaps 分解証跡</h2>
      <p class="small">${rss.conclusion}</p>
      <table>
        <thead><tr><th>領域</th><th class="num">基準</th><th class="num">変更後</th><th class="num">差分</th></tr></thead>
        <tbody>
          <tr><td>ELF .text (bytes)</td><td class="num">${rss.elf_text_bytes.before.toLocaleString()}</td><td class="num">${rss.elf_text_bytes.after.toLocaleString()}</td><td class="num">+${rss.elf_text_bytes.delta.toLocaleString()}</td></tr>
          <tr><td>ELF .data (bytes)</td><td class="num">${rss.elf_data_bytes.before.toLocaleString()}</td><td class="num">${rss.elf_data_bytes.after.toLocaleString()}</td><td class="num">+${rss.elf_data_bytes.delta.toLocaleString()}</td></tr>
          <tr><td>[heap] (KiB)</td><td class="num">${rss.smaps_kib.heap.before}</td><td class="num">${rss.smaps_kib.heap.after}</td><td class="num">${rss.smaps_kib.heap.delta}</td></tr>
          <tr><td>[anon] (KiB)</td><td class="num">${rss.smaps_kib.anon_other.before}</td><td class="num">${rss.smaps_kib.anon_other.after}</td><td class="num">${rss.smaps_kib.anon_other.delta}</td></tr>
          <tr><td>共有ライブラリ・スタック (KiB)</td><td class="num">${rss.smaps_kib.shared_libs_and_stack.before}</td><td class="num">${rss.smaps_kib.shared_libs_and_stack.after}</td><td class="num">${rss.smaps_kib.shared_libs_and_stack.delta}</td></tr>
          <tr class="ga-row"><td>実行バイナリ RssFile (KiB)</td><td class="num">${rss.smaps_kib.binary_file_mapping.before}</td><td class="num">${rss.smaps_kib.binary_file_mapping.after}</td><td class="num">+${rss.smaps_kib.binary_file_mapping.delta}</td></tr>
        </tbody>
      </table>
    </div>
    <div class="card">
      <h2>Suite 2 TLS 1.3 実ネゴシエーション証跡</h2>
      <p class="small">コマンド: <code>${tls.verified_via}</code> / 証明書: <code>${tls.cert_type}</code></p>
      <table>
        <thead><tr><th>実装</th><th>Protocol</th><th>ALPN</th><th>Key Exchange Group</th><th>Cipher Suite</th></tr></thead>
        <tbody>
          ${Object.entries(tls.engines).map(([eng, info]) => `
            <tr class="${eng === 'GateAegis' ? 'ga-row' : ''}">
              <td>${eng}</td><td><code>${info.protocol}</code></td><td><code>${info.alpn}</code></td>
              <td><code>${info.group}</code></td><td><code>${info.cipher}</code></td>
            </tr>`).join("")}
        </tbody>
      </table>
    </div>
  </div>
`;

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".section").forEach(s => s.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.dataset.sec).classList.add("active");
  });
});
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    opts = parser.parse_args()

    arch = opts.archive.resolve()
    manifest = json.loads((arch / "manifest.json").read_text(encoding="utf-8"))
    summary = json.loads((arch / "summary.json").read_text(encoding="utf-8"))
    trials = [
        json.loads(line)
        for line in (arch / "all_trials.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    html = (
        HTML_TEMPLATE
        .replace("__MANIFEST_JSON__", json.dumps(manifest, ensure_ascii=False))
        .replace("__SUMMARY_JSON__", json.dumps(summary, ensure_ascii=False))
        .replace("__TRIALS_JSON__", json.dumps(trials, ensure_ascii=False))
    )
    out = arch / "report.html"
    out.write_text(html, encoding="utf-8")
    print(f"Generated standalone interactive report: {out} ({out.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
