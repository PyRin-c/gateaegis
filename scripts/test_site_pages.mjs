// Exercise the actual HTML emitted by the CLI with the browser APIs it consumes.
import test from "node:test";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {createHash, webcrypto} from "node:crypto";
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, resolve} from "node:path";
import {runInNewContext} from "node:vm";

const exe = resolve(process.env.CARGO_TARGET_DIR || "target", "debug",
  process.platform === "win32" ? "gateaegis.exe" : "gateaegis");
const work = mkdtempSync(join(tmpdir(), "site-pages-"));
function emit(...args) {
  execFileSync(exe, ["site", ...args], {cwd: work});
}
function page(name) {
  emit(name, "--out", name + ".html");
  return readFileSync(join(work, name + ".html"), "utf8").replaceAll("\r\n", "\n");
}
const fixture = (() => {
  try {
    writeFileSync(join(work, "pass"), "temporary-site-page-test", {mode: 0o600});
    emit("init", "--dir", "ca", "--ca-password-file", "pass");
    return {receiver: page("receiver"), wizard: page("wizard"), der: readFileSync(join(work, "ca/root.cer"))};
  } finally {
    rmSync(work, {recursive: true, force: true});
  }
})();
const script = html => html.match(/<script>([\s\S]*?)<\/script>/)[1];
const sha = value => createHash("sha256").update(value).digest();
const fingerprint = sha(fixture.der).toString("hex").toUpperCase();
const b64 = fixture.der.toString("base64url");
const clock = 1790000000;
const fragment = (delta = 300, encoded = b64) => "#GA1R." + (clock + delta) + "." + fingerprint + "." + encoded;
const text = "GA1." + fingerprint + "." + b64;
const local = new Set(["content:", "file:"]);

async function receive({protocol = "https:", hash = fragment(), frame = false, subtle = true, direct = false} = {}) {
  const document = {addEventListener() {}, getElementById: id => elements[id] || null};
  const elements = {};
  for (const id of ["entry", "verified", "status", "hash", "cer", "crt", "pem", "read", "direct"]) {
    elements[id] = {hidden: true, removeAttribute(key) { delete this[key]; }};
  }
  if (!direct) elements.input = {};
  const window = {addEventListener() {}};
  window.self = window;
  window.top = frame ? {} : window;
  const blobs = new Map();
  let replacement, timer, now = clock * 1000;
  const context = {
    document, window, Blob, atob, btoa, Uint8Array, DataView, ArrayBuffer,
    location: {protocol, hash, pathname: "/setup/receiver.html"},
    history: {replaceState(_s, _title, url) { replacement = url; }},
    URL: {
      createObjectURL(blob) {
        const url = "blob:" + blobs.size;
        blobs.set(url, blob);
        return url;
      },
      revokeObjectURL(url) { blobs.delete(url); }
    },
    Date: {now: () => now},
    setTimeout(fn, delay) { timer = () => { now += delay; fn(); }; },
    fetch: async path => {
      assert.ok(direct);
      assert.equal(path, "root.cer");
      return {ok: true, arrayBuffer: async () => fixture.der};
    }
  };
  if (subtle) context.crypto = webcrypto;
  await runInNewContext(script(fixture.receiver), context);
  if (local.has(protocol) && !hash) {
    elements.input.value = text;
    await elements.read.onclick();
  }
  return {elements, blobs, replacement, timer, context};
}

test("CSP matches the script, hosted QR is erased, links expire and release every blob", async () => {
  const digest = sha(script(fixture.receiver)).toString("base64");
  assert.ok(fixture.receiver.includes("script-src 'sha256-" + digest + "'"));
  assert.match(fixture.receiver, /connect-src 'none'/);
  const {elements, blobs, replacement, timer} = await receive();
  assert.equal(replacement, "/setup/receiver.html");
  assert.equal(elements.verified.hidden, false);
  assert.match(elements.status.textContent, /配布元の PC.*SHA-256/);
  assert.equal(elements.hash.textContent.replaceAll(" ", ""), fingerprint);
  assert.deepEqual(Buffer.from(await blobs.get(elements.cer.href).arrayBuffer()), fixture.der);
  assert.equal(elements.direct.hidden, true);
  assert.equal(blobs.size, 3);
  timer();
  assert.equal(elements.verified.hidden, true);
  assert.equal(elements.cer.href, undefined);
  assert.equal(blobs.size, 0);
});

for (const [label, options, message] of [
  ["expired", {hash: fragment(0)}, /期限/],
  ["clock skew", {hash: fragment(961)}, /時計/],
  ["different DER", {hash: fragment(90, Buffer.concat([fixture.der, Buffer.of(0)]).toString("base64url"))}, /一致しません/],
  ["malformed fragment", {hash: "#GA1R.bad"}, /開き直して/],
  ["HTTP", {protocol: "http:"}, /HTTPS/],
  ["embedded", {frame: true}, /HTTPS/],
  ["no WebCrypto on HTTPS", {subtle: false}, /検証できる/],
]) {
  test("receiver rejects " + label, async () => {
    const {elements, blobs} = await receive(options);
    assert.equal(elements.verified.hidden, true);
    assert.match(elements.status.textContent, message);
    assert.equal(blobs.size, 0);
  });
}

test("direct HTTPS installation is offered only after the pin matches", async () => {
  const ok = await receive({hash: "#sha256=" + fingerprint, direct: true});
  assert.equal(ok.elements.direct.hidden, false);
  const bad = await receive({hash: "#sha256=" + "0".repeat(64), direct: true});
  assert.equal(bad.elements.direct.hidden, true);
  assert.equal(bad.blobs.size, 0);
});

test("file and content viewers can verify a local certificate and reject changes without WebCrypto", async () => {
  for (const protocol of local) {
    const {elements, blobs, context} = await receive({protocol, hash: "", subtle: false});
    assert.equal(elements.verified.hidden, false);
    assert.equal(elements.hash.textContent.replaceAll(" ", ""), fingerprint);
    elements.input.value = text.replace(fingerprint, "0".repeat(64));
    await elements.read.onclick();
    assert.equal(elements.verified.hidden, true);
    assert.equal(blobs.size, 0);
    for (const size of [0, 1, 55, 56, 63, 64, 65, 127, 128, 4096]) {
      const bytes = Buffer.alloc(size, 0x61);
      assert.deepEqual(Buffer.from(context.offlineSha256(bytes)), sha(bytes));
    }
  }
});

test("wizard warns on loopback, refuses mismatches, and accepts IPv4, IPv6 and DNS together", () => {
  let validation, saved = 0;
  const form = {
    elements: {bind: {setCustomValidity(text) { validation = text; }}, root: {}, address: {}},
    reportValidity: () => !validation
  };
  const fields = {mode: "proxy", owner: "local", bind: "127.0.0.1:8443", host: "192.168.1.10, home.test",
    dir: "private", address: "127.0.0.1:8000", mtls: "on"};
  const ui = {form};
  const document = {
    querySelector: id => ui[id] ??= {},
    createElement: () => ({click: () => saved++})
  };
  runInNewContext(script(fixture.wizard), {
    document, Blob, URL, FormData: class { constructor() { return Object.entries(fields); } },
    setTimeout: fn => fn()
  });
  const save = () => form.onsubmit({preventDefault() {}});
  save();
  assert.equal(saved, 0);
  assert.match(validation, /一致しません/);
  fields.host = "home.test";
  form.oninput();
  assert.match(ui["#bind-note"].textContent, /この PC/);
  fields.bind = "[::1]:8443";
  fields.host = "192.168.1.10, [::1], home.test";
  save();
  assert.equal(saved, 0);
  fields.bind = "[fd00::1]:8443";
  fields.host = "192.168.1.10, [fd00::1], home.test";
  save();
  assert.equal(saved, 1);
  const data = JSON.parse(ui["#preview"].textContent);
  assert.deepEqual(data.host, ["192.168.1.10", "[fd00::1]", "home.test"]);
  assert.equal(data.mtls, true);
  assert.equal(data.upstream, fields.address);
  assert.equal(data.root, undefined);
  fields.bind = "0.0.0.0:8443";
  fields.host = "192.168.1.10, home.test";
  save();
  assert.equal(saved, 2);
  fields.bind = "[fe80::1%4]:8443";
  fields.host = "fe80::1, home.test";
  save();
  assert.equal(saved, 3);
});
