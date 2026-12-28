"use strict";
const el = id => document.getElementById(id);
const links = [];
let revision = 0;
function reset() {
  revision++;
  el("direct").hidden = true;
  for (const id of ["cer", "crt", "pem"]) el(id).removeAttribute("href");
  el("verified").hidden = true;
  el("status").textContent = "";
  for (const url of links.splice(0)) URL.revokeObjectURL(url);
}
function link(id, data, type) {
  const url = URL.createObjectURL(new Blob([data], {type}));
  links.push(url);
  el(id).href = url;
}
async function check(der, hash) {
  const current = revision;
  if (der.length < 128 || der.length > 4096 || der[0] !== 0x30)
    throw Error("証明書を確認できません。対応ブラウザーで開いてください。");
  let digest;
  if (typeof crypto !== "undefined" && crypto.subtle) {
    digest = new Uint8Array(await crypto.subtle.digest("SHA-256", der));
  } else if (["file:", "content:"].includes(location.protocol)) {
    digest = offlineSha256(der);
  } else {
    throw Error("指紋を検証できるブラウザーで開いてください。");
  }
  if (revision !== current) return;
  const actual = Array.from(digest, b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  if (actual !== hash) throw Error("指紋が一致しません。インストールを中止してください。");
  const base64 = btoa(String.fromCharCode(...der));
  const pem = "-----BEGIN CERTIFICATE-----\n" + base64.match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n";
  reset();
  link("cer", der, "application/x-x509-ca-cert");
  link("crt", pem, "application/x-x509-ca-cert");
  link("pem", pem, "application/x-pem-file");
  el("hash").textContent = actual.match(/.{8}/g).join(" ");
  el("verified").hidden = false;
  el("direct").hidden = !!el("input");
  el("status").textContent = "保存する前に、配布元の PC に表示された SHA-256 と下の値がすべて一致することを確認してください。異なる場合は中止してください。";
}
function failed(error) {
  reset();
  el("status").textContent = error.message || "検証できません。配布元に確認してください。";
}
async function offline(text) {
  reset();
  try {
    if (!["file:", "content:"].includes(location.protocol) || window.top !== window.self)
      throw Error("受信ページを端末上で直接開いてください。");
    const data = text.trim().split(".", 3);
    if (text.length > 4096 || data[0] !== "GA1" || !/^[A-F0-9]{64}$/.test(data[1]) ||
        !/^[A-Za-z0-9_-]+$/.test(data[2]))
      throw Error("オフライン受信用の QR コードを使用してください。HTTPS 必須または端末内発行の場合は site receive を使います。");
    const bytes = atob(data[2].replace(/-/g, "+").replace(/_/g, "/"));
    await check(Uint8Array.from(bytes, c => c.charCodeAt(0)), data[1]);
  } catch (error) { failed(error); }
}
async function receiveLink() {
  el("entry").hidden = true;
  reset();
  try {
    if (location.protocol !== "https:" || window.top !== window.self)
      throw Error("信頼できる HTTPS ページを直接開いてください。");
    const fragment = location.hash;
    history.replaceState(null, "", location.pathname);
    const match = /^#GA1R\.([0-9]{10,11})\.([A-F0-9]{64})\.([A-Za-z0-9_-]{1,3000})$/.exec(fragment);
    if (!match) throw Error("配布元のルート用 QR コードから開き直してください。");
    const remaining = Number(match[1]) * 1000 - Date.now();
    if (remaining <= 0) throw Error("QR の有効期限が切れました。配布元で再発行してください。");
    if (remaining > 960000) throw Error("配布元と端末の時計を確認してください。");
    const bytes = atob(match[3].replace(/-/g, "+").replace(/_/g, "/"));
    await check(Uint8Array.from(bytes, c => c.charCodeAt(0)), match[2]);
    const until = Number(match[1]) * 1000;
    const expire = () => { if (Date.now() >= until) failed(Error("QR の有効期限が切れました。")); };
    expire();
    setTimeout(expire, Math.max(0, until - Date.now()));
    window.addEventListener("pageshow", expire);
    document.addEventListener("visibilitychange", expire);
  } catch (error) { failed(error); }
}
if (el("input") && (location.hash || /^https?:$/.test(location.protocol))) {
  receiveLink();
} else if (el("input")) {
  el("read").onclick = () => offline(el("input").value);
  el("input").oninput = reset;
  if ("BarcodeDetector" in window && "createImageBitmap" in window) {
    el("photo").hidden = false;
    el("image").onchange = async event => {
      reset();
      try {
        const file = event.target.files[0];
        if (!file || file.size > 16000000) throw Error("16 MB 以内の写真を選んでください。");
        const detector = new BarcodeDetector({formats: ["qr_code"]});
        const image = await createImageBitmap(file);
        const codes = await detector.detect(image);
        image.close();
        const roots = codes.filter(c => c.rawValue.startsWith("GA1."));
        if (roots.length !== 1) throw Error("ルート用の QR を 1 個だけ撮影してください。");
        await offline(roots[0].rawValue);
      } catch (error) { failed(error); }
    };
  }
} else {
  (async () => {
    const pin = location.hash.match(/^#sha256=([0-9A-F]{64})$/);
    if (!pin || location.protocol !== "https:" || window.top !== window.self) throw Error("配布元の QR コードから開き直してください。");
    const response = await fetch("root.cer", {cache:"no-store", redirect:"error", credentials:"omit"});
    if (!response.ok) throw Error("取得に失敗しました。配布の有効期限を確認してください。");
    await check(new Uint8Array(await response.arrayBuffer()), pin[1]);
  })().catch(failed);
}
