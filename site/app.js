"use strict";
// Is your base image post-quantum? Static front end. Reads data/results.json (written by harness/run.py).
// Statuses are shown exactly as stored; this file only arranges them for display.
// The page markup is built here so the same file serves this repository's page and the page on yuvalbloch.com,
// which sets window.PQTLS = {base: "https://…/", back: [[href, label], …]} and loads only this script.

const CFG = window.PQTLS || {};
const BASE = CFG.base || "";
const REPO = "https://github.com/yuvalbloch/pq-tls-readiness";
let D, ROWS = [];
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// status -> [symbol text, css class, plain-language meaning]
const SYM = {
  pq: ["✓ PQ", "pass", "Post-quantum key exchange with default settings, offered in the client's first message"],
  pq_hrr: ["◐ PQ on retry", "partial", "Post-quantum after one extra round trip: the client offers it only when the server asks. Servers that ask (all 8 we test do) get post-quantum; a server that takes the first offer would get classical"],
  classical: ["✗ classical", "fail", "Connects, but with classical key exchange: not quantum-safe, and nothing warns you"],
  yes: ["✓ works", "pass", "Negotiated exactly the requested post-quantum group"],
  fallback: ["⚠ fallback", "fb", "Asked for a post-quantum group, silently connected with a classical one"],
  no: ["– refused", "na", "The requested group is not supported: the connection fails with an error (you find out)"],
  error: ["! error", "fail", "Could not connect with default settings"],
  untested: ["· not tested", "none", "Not tested: this runtime has no setting to request this group"],
  infra_error: ["?", "infra", "Our test setup had a problem; it will be retried"],
  none: ["·", "none", "Not tested"],
};
const VARIANTS = ["default", "hybrid1024", "mlkem1024"];
const SVARIANTS = ["default", "hybrid1024", "mlkem1024", "pq_cfg", "hybrid1024_cfg", "mlkem1024_cfg"];
const slug = s => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
const pageOf = img => `${BASE}images/${slug(img)}/`;
const VLABEL = { default: "Default settings", hybrid1024: "P-384 + ML-KEM-1024 hybrid", mlkem1024: "Pure ML-KEM-1024 (CNSA 2.0)",
  pq_cfg: "With one line: post-quantum on", hybrid1024_cfg: "With one line: P-384 + ML-KEM-1024", mlkem1024_cfg: "With one line: pure ML-KEM-1024" };
const SHORT = { default: "Default settings", hybrid1024: "CNSA hybrid, no config", mlkem1024: "Pure ML-KEM-1024, no config",
  pq_cfg: "+1 line: PQ on", hybrid1024_cfg: "+1 line: CNSA hybrid", mlkem1024_cfg: "+1 line: pure ML-KEM-1024" };
const SETTING_HOW = {
  python: v => `OpenSSL config file (OPENSSL_CONF) with <code>Groups = ${esc(v)}</code>`,
  curl: v => `<code>curl --curves ${esc(v)}</code>`,
  node: v => `<code>tls.connect({ecdhCurve: "${esc(v)}"})</code>`,
  java: v => `<code>-Djdk.tls.namedGroups=${esc(v)}</code>`,
  go: v => `<code>tls.Config.CurvePreferences</code> = CurveID(s) ${esc(v)}`,
  ruby: v => `<code>OpenSSL::SSL::SSLContext#groups = "${esc(v)}"</code>`,
  php: v => `<code>CURLOPT_SSL_EC_CURVES = "${esc(v)}"</code>`,
  dotnet: v => `OpenSSL config file (OPENSSL_CONF) with <code>Groups = ${esc(v)}</code>`,
};
const howOf = r => {
  if (!r.setting) return r.variant.endsWith("_cfg") ? "no configuration setting known for this server" : "none (image defaults)";
  if (r.kind === "server") return r.variant.endsWith("_cfg") ? `add this line to the server config: <code>${esc(r.setting)}</code>` : `server config unchanged; reference client offers only CurveID(s) ${esc(r.setting)}`;
  return (SETTING_HOW[r.runtime.split("-")[0]] || (v => esc(v)))(r.setting);
};

function renderShell() {
  const back = CFG.back ? `<div class="backbar"><div class="wrap">${CFG.back.map(([h, l]) => `<a href="${h}">${l}</a>`).join("<span>·</span>")}</div></div>` : "";
  $("#app").innerHTML = back + `<header class="top">
  <div class="wrap">
    <h1>Is your base image post-quantum?</h1>
    <p class="lede">For popular official Docker images: does TLS use <b>post-quantum key exchange (ML-KEM)</b> out of the box,
      can it do the <b>CNSA 2.0</b> groups, and which ones <b>silently fall back</b> to classical crypto, where the connection works and nothing warns you.
      Every cell is a real TLS handshake, re-run every night — click it to see the log.
      <span class="made">A side project, built with AI as an experiment. <a href="#about" data-goto="made">How this was made</a> · <a href="${BASE}feed.xml">Changes feed (RSS)</a> <span id="updated"></span></span></p>
    <div id="stats" class="stats"></div>
    <nav class="tabs" role="tablist">
      <button data-tab="clients" class="active">Client images</button>
      <button data-tab="servers">Server images</button>
      <button data-tab="traps">Traps</button>
      <button data-tab="check">Check your Dockerfile</button>
      <button data-tab="ci">Test your own image</button>
      <button data-tab="about">How we test</button>
    </nav>
  </div>
</header>
<main class="wrap">
  <section id="tab-clients" class="tab active">
    <div id="news" class="news" hidden></div>
    <p class="note">Each image makes an HTTPS request with its own runtime and TLS library to our reference server, which supports every post-quantum group.
      <b>Default settings</b> is what you get with no TLS configuration at all. The other two columns ask for one CNSA 2.0 group using the runtime's own documented setting.</p>
    <div class="controls">
      <input id="cq" type="search" placeholder="Filter images, e.g. python or 21-jre" aria-label="Filter images">
      <label><input type="checkbox" id="conlybad"> Only images that are not post-quantum by default</label>
    </div>
    <div class="legend" id="legend"></div>
    <div class="tablewrap"><table id="cgrid"></table></div>
  </section>
  <section id="tab-servers" class="tab">
    <p class="note">Each server image runs with a minimal config and <b>its TLS settings left at the defaults</b>. Our reference client (Go) offers post-quantum groups;
      the cell shows what the server picked. The CNSA columns: the client offers <i>only</i> that group.
      The “+1 line” columns add <b>one line</b> to the server's config; click a ✓ to see the exact line. A line is shown only if the handshake with it worked.</p>
    <div class="tablewrap"><table id="sgrid"></table></div>
  </section>
  <section id="tab-traps" class="tab">
    <p class="note">Common ways post-quantum gets lost without any error. Each one is re-tested every night like the tables;
      a red card means the trap still happens on the current image.</p>
    <div id="traps"></div>
  </section>
  <section id="tab-check" class="tab check">
    <p class="note">Paste a Dockerfile, a docker-compose file or a list of images. We look up every <code>FROM</code> and <code>image:</code> line in tonight's results.
      Nothing is sent anywhere: this runs in your browser.</p>
    <textarea id="dock" spellcheck="false" placeholder="FROM python:3.12-slim-bookworm&#10;...&#10;image: eclipse-temurin:21-jre"></textarea>
    <div class="row"><button class="btn primary" id="dockgo">Check</button><button class="btn" id="dockex">Try an example</button></div>
    <div id="dockout"></div>
  </section>
  <section id="tab-ci" class="tab prose">
    <h2>Test your own image in CI</h2>
    <p>The same test as the table, run on <b>your</b> image in your own GitHub Actions workflow. Add a step after you build the image:</p>
<pre class="card" style="white-space:pre;overflow-x:auto;font-size:13px">- uses: yuvalbloch/pq-tls-readiness@v1
  with:
    image: my-org/my-service:latest   # the image you just built
    require: pq                       # none | pq | cnsa-hybrid | cnsa
    # runtime: auto                   # or python, java, node, go, ruby, php, dotnet, curl, python-direct, …</pre>
    <ul>
      <li><b>What it checks:</b> the image's own runtime makes a real TLS handshake with our reference server, three times: default settings, the CNSA 2.0 hybrid, and pure ML-KEM-1024.</li>
      <li><b>When it fails:</b> only according to <code>require</code>. With <code>require: pq</code> the step fails if the image is not post-quantum by default, for example after someone changes the base image.</li>
      <li><b>How it stays honest:</b> every group is read twice (TLS library and raw handshake bytes), and two known-answer controls must pass first. If they don't, the step reports a setup problem instead of a result.</li>
      <li><b>What it doesn't check:</b> your application's own TLS library or settings. It tests what the image's runtime does by default.</li>
    </ul>
    <h3>Badges</h3>
    <p>Every image page in the table has a README badge, e.g. <img src="${BASE}badges/python-3-14-slim.svg" alt="badge" style="vertical-align:middle">. A badge states what was measured and when, never “quantum-safe”.
      It turns green only after the same post-quantum result on 3 nightly runs in a row; until then it says “confirming”. A CNSA badge that works only with the hybrid is yellow: strict CNSA 2.0 means pure ML-KEM-1024.
      The Action can also write a badge for your own image (<code>badge-path:</code>).</p>
  </section>
  <section id="tab-about" class="tab prose">
    <h2>How we test</h2>
    <p>Every night a GitHub Actions machine pulls each image, starts our reference server on a private Docker network, and runs a
      tiny HTTPS client <b>inside the image</b>, using the image's own runtime and TLS library: Python's <code>ssl</code>, the JDK's own TLS, Node's bundled OpenSSL,
      a Go program built with the image's own toolchain, or <code>curl</code> from the distribution's own package repository.
      The reference server is written in Go (<span id="refv"></span>), supports every standard post-quantum group, prefers them, and reports back which group
      was negotiated and which groups the client offered. Server images are tested the other way round, with the same program as the client.</p>
    <p><b>Three tests per image.</b> “Default settings” changes nothing. The two CNSA 2.0 tests ask for one group, <code>SecP384r1MLKEM1024</code> (hybrid) or
      <code>MLKEM1024</code> (pure), using the runtime's own documented setting: an OpenSSL config file for Python, <code>--curves</code> for curl,
      <code>ecdhCurve</code> for Node, <code>jdk.tls.namedGroups</code> for Java, <code>CurvePreferences</code> for Go.</p>
    <p><b>Only the key exchange is measured.</b> Certificates are throwaway ECDSA P-256 test certificates and certificate checking is turned off in the test clients.
      Post-quantum certificates (ML-DSA) and the rest of the CNSA 2.0 profile (AES-256, TLS 1.3 only) are not tested yet.</p>
    <h3>What the symbols mean</h3>
    <div id="legend2" class="legend" style="flex-direction:column;gap:6px"></div>
    <h3>Rules we follow</h3>
    <ul>
      <li>Every status comes from a real handshake log. Nobody (human or AI) sets a status by hand, and logs are never edited.</li>
      <li>Results are tied to the exact image digest tested. When an image tag moves to a new build, the next night tests it, and a changed result is recorded with its date.</li>
      <li>A problem in our own test setup is shown as “?” and never replaces an earlier real result.</li>
    </ul>
    <h3 id="checks">How we know the results are right</h3>
    <ul>
      <li><b>Two independent readings of every handshake.</b> The TLS library on our side reports the negotiated group, and a separate parser reads it again from the raw bytes that crossed the network. If they disagree, the result is not published.</li>
      <li><b>Known answers every night.</b> A set of control tests has known results (for example, Ubuntu 22.04 must be classical and Go 1.27 must do ML-KEM-1024). If any control comes out different, the whole night is frozen: nothing is published, and we are alerted.</li>
      <li><b>“Fallback” must be proven.</b> For each runtime, one test must show that our way of requesting a group actually works. If it doesn't, that runtime's fallback results are shown as “not tested”, because the fault could be ours.</li>
      <li><b>“Post-quantum by default” means first offer.</b> ✓ PQ requires the client to offer post-quantum in its very first message. A client that offers it only when the server asks is shown as ◐ PQ on retry: it costs one extra round trip, and it depends on the server asking. On 8 December we checked this finding with Wireshark and against all 8 server images here: Wireshark read the same bytes, and every one of those servers asks, so the connection still ends up post-quantum.</li>
    </ul>
    <p class="muted" id="checksnow"></p>
    <h3 id="made">How this was made</h3>
    <p>This is a side project by Yuval Bloch, built as an experiment in AI-driven development: an AI (Claude) planned and wrote all the code, and I reviewed and
      approved each step. That is why the project has one rule it never bends: no human or AI decides a result. Every cell comes from a real TLS handshake,
      and every cell links to its full log and the exact command, so you can reproduce it. The code and the data are on
      <a href="${REPO}">GitHub</a>. If something looks wrong, please <a href="${REPO}/issues/new">open an issue</a>.</p>
    <p class="muted" id="gen"></p>
  </section>
</main>
<div id="modal" class="modal" hidden><div class="modal-box" role="dialog" aria-modal="true"><button class="close" aria-label="Close">×</button><div id="modal-body"></div></div></div>`;
}

renderShell();
fetch(BASE + "data/results.json").then(r => { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); }).then(init).catch(e => {
  $("#stats").innerHTML = "";
  $("#tab-clients").innerHTML = `<p class="note">No results published yet, or they could not be loaded (${esc(e.message || e)}). The first table is coming soon.</p>`;
});

function init(data) {
  D = data;
  ROWS = D.rows;
  const age = (Date.now() - Date.parse(D.generated + "T00:00:00Z")) / 864e5;
  $("#updated").innerHTML = age > 2.5
    ? `· <span class="stale">Last run ${esc(D.generated)}: the nightly run is late; results may be out of date.</span>`
    : "· Last run " + esc(D.generated) + ".";
  $("#refv").textContent = D.reference;
  const C = D.checks || {};
  if (C.controls) {
    const okc = C.controls.filter(c => c.ok).length, oks = Object.values(C.settings || {}).filter(x => x.ok).length;
    $("#checksnow").textContent = `Tonight: ${okc} of ${C.controls.length} known-answer controls passed · ${oks} of ${Object.keys(C.settings || {}).length} runtime setting checks passed · ${C.wire_confirmed} of ${C.connected} connections double-checked from the handshake bytes.`;
  }
  $("#gen").innerHTML = `Data generated ${esc(D.generated)} · ${ROWS.length} handshake tests` + (D.run_url ? ` · <a href="${esc(D.run_url)}">run log</a>` : "");
  legend($("#legend"), ["pq", "pq_hrr", "classical", "yes", "fallback", "no", "infra_error"]);
  legend($("#legend2"), Object.keys(SYM).filter(k => k !== "none"));
  stats();
  renderGrid("client", $("#cgrid"));
  renderGrid("server", $("#sgrid"));
  renderTraps();
  renderNews();
  $("#cq").oninput = $("#conlybad").onchange = () => renderGrid("client", $("#cgrid"));
  $("#dockgo").onclick = checkDocker;
  $("#dockex").onclick = () => { $("#dock").value = "FROM python:3.12-slim-bookworm AS worker\n\nFROM eclipse-temurin:21-jre\n\nservices:\n  api:\n    image: golang:1.26\n  web:\n    image: nginx:stable"; checkDocker(); };
  document.querySelectorAll(".tabs button").forEach(b => b.onclick = () => showTab(b.dataset.tab));
  document.querySelectorAll("[data-goto]").forEach(a => a.onclick = e => { e.preventDefault(); showTab("about"); $("#" + a.dataset.goto).scrollIntoView({ behavior: "smooth" }); });
  const h = location.hash.slice(1);
  if (h) showTab(h);
  window.addEventListener("hashchange", () => showTab(location.hash.slice(1)));
  $("#modal").onclick = e => { if (e.target.id === "modal" || e.target.classList.contains("close")) closeModal(); };
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });
  document.addEventListener("click", e => { const b = e.target.closest("[data-id]"); if (b) showCell(b.dataset.id); });
}

function showTab(t) {
  if (!$("#tab-" + t)) return;
  document.querySelectorAll(".tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === t));
  document.querySelectorAll(".tab").forEach(s => s.classList.toggle("active", s.id === "tab-" + t));
  history.replaceState(null, "", "#" + t);
}

function legend(el, keys) {
  el.innerHTML = keys.map(k => `<span><span class="s wide ${SYM[k][1]}">${SYM[k][0]}</span>${esc(SYM[k][2])}</span>`).join("");
}

function badge(r) {
  if (!r) return `<span class="s wide none">${SYM.none[0]}</span>`;
  let [t, c, title] = SYM[r.status] || SYM.none;
  if (r.status === "no" && r.variant.endsWith("_cfg")) [t, title] = ["– line failed", "This config line did not give the group: the server refused the setting or did not start. See the log."];
  const g = r.group && (r.status === "pq" || r.status === "classical" || r.status === "fallback") ? `<br><span class="since">${esc(r.group)}</span>` : "";
  return `<span class="s wide ${c}" tabindex="0" role="button" data-id="${esc(r.id)}" title="${esc(title)}">${t}</span>${g}`;
}

function byImage(kind) {
  const m = new Map();
  for (const r of ROWS.filter(r => r.kind === kind)) {
    if (!m.has(r.image)) m.set(r.image, { image: r.image, family: r.family, runtime: r.runtime, v: {} });
    m.get(r.image).v[r.variant] = r;
  }
  return [...m.values()];
}

function stats() {
  const imgs = byImage("client").concat(byImage("server"));
  const def = imgs.map(i => i.v.default).filter(Boolean);
  const pq = def.filter(r => r.status === "pq").length;
  const cnsa = imgs.filter(i => i.v.hybrid1024 && i.v.hybrid1024.status === "yes").length;
  const fb = ROWS.filter(r => r.kind !== "trap" && r.status === "fallback").length;
  $("#stats").innerHTML = [
    [imgs.length, "images tested"],
    [`${pq} / ${def.length}`, "post-quantum by default"],
    [def.length - pq, "classical by default", def.length - pq ? "bad" : ""],
    [cnsa, "can do the CNSA hybrid"],
    [fb, "silent fallbacks found", fb ? "bad" : ""],
  ].map(([b, s, c]) => `<div class="stat ${c || ""}"><b>${esc(b)}</b><span>${esc(s)}</span></div>`).join("");
}

function renderGrid(kind, el) {
  const VS = kind === "server" ? SVARIANTS : VARIANTS;
  let imgs = byImage(kind);
  if (kind === "client") {
    const q = ($("#cq").value || "").toLowerCase();
    if (q) imgs = imgs.filter(i => i.image.toLowerCase().includes(q) || i.family.toLowerCase().includes(q));
    if ($("#conlybad").checked) imgs = imgs.filter(i => !i.v.default || i.v.default.status !== "pq");
  }
  if (!imgs.length) { el.innerHTML = `<tbody><tr><td class="muted">No images match.</td></tr></tbody>`; return; }
  let fam = null, body = "";
  for (const i of imgs) {
    if (i.family !== fam) { fam = i.family; body += `<tr class="fam"><td colspan="${VS.length + 2}">${esc(fam)}</td></tr>`; }
    const any = i.v.default || Object.values(i.v)[0];
    const since = i.v.default && i.v.default.since && i.v.default.since !== i.v.default.first_seen ? `<div class="since">changed ${esc(i.v.default.since)}</div>` : "";
    const note = any.note ? `<span class="tag">${esc(any.note)}</span>` : "";
    const os = any.os ? `<div class="since">${esc(any.os)}</div>` : "";
    body += `<tr><td class="img"><a href="${pageOf(i.image)}"><code>${esc(i.image)}</code></a>${note}${since}</td>` +
      `<td class="ver" title="${esc(any.version)}">${esc(any.version || "")}${os}</td>` +
      VS.map(v => `<td class="c first">${badge(i.v[v])}</td>`).join("") + `</tr>`;
  }
  el.innerHTML = `<thead><tr><th>Image</th><th>${kind === "server" ? "Server / TLS library" : "Runtime / TLS library (tested build)"}</th>${VS.map(v => `<th class="core">${esc(kind === "server" ? SHORT[v] : VLABEL[v])}</th>`).join("")}</tr></thead><tbody>${body}</tbody>`;
}

function trapHappens(r) { return r.status === "classical" || r.status === "fallback"; }

function renderTraps() {
  const traps = ROWS.filter(r => r.kind === "trap");
  $("#traps").innerHTML = traps.map(r => {
    const on = trapHappens(r);
    return `<div class="card trap ${on ? "" : "ok"}">
      <h3>${esc(r.title)}</h3>
      <p>${esc(r.explain)}</p>
      <div>Tonight on <code>${esc(r.image)}</code>: ${badge(r)} ${on ? "<b>the trap still happens.</b>" : r.status === "no" ? "it fails with an error, so at least you find out." : "not reproduced on the current image."}
        <span class="muted">· ${esc(r.version || "")}</span></div>
      <div class="fix"><b>Fix:</b> ${esc(r.fix)}</div>
    </div>`;
  }).join("") || `<p class="muted">No trap tests in this run.</p>`;
}

function renderNews() {
  const n = (D.news || []).slice().reverse();
  if (!n.length) return;
  const el = $("#news");
  el.hidden = false;
  const lab = s => (SYM[s] || [s])[0];
  const li = x => `<li>${esc(x.date)}: <code>${esc(x.image)}</code>, ${esc(VLABEL[x.variant] || x.variant)}: ${esc(lab(x.from))} → <b>${esc(lab(x.to))}</b></li>`;
  el.innerHTML = `<b>What changed</b><ul>${n.slice(0, 5).map(li).join("")}</ul>` +
    (n.length > 5 ? `<details><summary>${n.length - 5} earlier changes</summary><ul>${n.slice(5).map(li).join("")}</ul></details>` : "");
}

function showCell(id) {
  const r = ROWS.find(x => x.id === id);
  if (!r) return;
  const how = howOf(r);
  const w = r.wire || {};
  const evidence = w.selected ? `
      <b>First key share</b><span>${(w.first_key_shares || []).map(g => `<code>${esc(g)}</code>`).join(", ") || "none"} <span class="muted">(what the client sent before any retry)</span></span>
      <b>Server asked again</b><span>${w.hrr ? `yes (HelloRetryRequest for <code>${esc(w.hrr_group)}</code>)` : "no"}</span>
      <b>ClientHello size</b><span>${esc(w.client_hello_bytes)} bytes</span>
      <b>Double-checked</b><span>✓ the group read from the raw handshake bytes matches what the TLS library reported</span>` : "";
  openModal(`<h2><code>${esc(r.image)}</code> · ${esc(VLABEL[r.variant] || r.title || r.variant)}</h2>
    <p><span class="s wide ${SYM[r.status][1]}">${SYM[r.status][0]}</span> ${esc(D.statuses[r.status] || "")}${r.stale ? " (tonight's run had a setup problem; this is the last real result)" : ""}</p>
    <div class="kv">
      <b>Negotiated group</b><span>${r.group ? `<code>${esc(r.group)}</code>` : "—"}</span>
      ${r.wanted !== "pq-any" ? `<b>Asked for</b><span><code>${esc(r.wanted)}</code></span>` : ""}
      <b>Setting used</b><span>${how}</span>
      ${r.offered ? `<b>Client offered</b><span>${r.offered.map(g => `<code>${esc(g)}</code>`).join(", ")}</span>` : ""}
      ${r.tls ? `<b>Protocol / cipher</b><span>${esc(r.tls)} · <code>${esc(r.cipher)}</code></span>` : ""}
      ${r.error ? `<b>Error</b><span><code>${esc(r.error)}</code></span>` : ""}
      ${evidence}
      <b>Runtime / TLS lib</b><span>${esc(r.version || "—")}</span>
      ${r.os ? `<b>Operating system</b><span>${esc(r.os)}</span>` : ""}
      <b>Image digest</b><span><code>${esc(r.digest || "—")}</code></span>
      <b>Result since</b><span>${esc(r.since || D.generated)}</span>
    </div>
    <p><a href="${BASE}logs/${esc(r.log)}" target="_blank" rel="noopener">Full log with the exact command</a></p>`);
}
function openModal(h) { $("#modal-body").innerHTML = h; $("#modal").hidden = false; $(".modal .close").focus(); }
function closeModal() { $("#modal").hidden = true; }

// ---- Check your Dockerfile ----
function normImage(s) {
  s = s.trim().replace(/^["']|["']$/g, "").split("@")[0];
  s = s.replace(/^(docker\.io\/)?(library\/)?/, "");
  if (!s.includes(":")) s += ":latest";
  return s;
}
function findImages(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    let m = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i) || line.match(/^\s*-?\s*image:\s*(\S+)/i);
    if (!m) { const t = line.trim(); if (/^[\w./-]+:[\w.-]+$/.test(t)) m = [null, t]; }
    if (m && !/^\$/.test(m[1]) && m[1].toLowerCase() !== "scratch") out.push(normImage(m[1]));
  }
  return [...new Set(out)];
}
function advice(i) {
  // Fixed rules that turn tested results into a suggestion. A suggestion is a label, never a status.
  const d = i.v.default && i.v.default.status;
  if (d === "pq") return "Post-quantum already, with no changes.";
  const fam = byImage("client").concat(byImage("server")).filter(x => x.family === i.family && x.v.default && x.v.default.status === "pq");
  return fam.length ? `Not post-quantum by default. Tested images in the same family that are: ${fam.slice(0, 4).map(x => `<code>${esc(x.image)}</code>`).join(", ")}.`
    : "Not post-quantum by default, and no tested image in this family is yet.";
}
function checkDocker() {
  const found = findImages($("#dock").value);
  const all = byImage("client").concat(byImage("server"));
  if (!found.length) { $("#dockout").innerHTML = `<p class="muted">No FROM or image: lines found.</p>`; return; }
  $("#dockout").innerHTML = `<div class="tablewrap"><table><thead><tr><th>Image</th>${VARIANTS.map(v => `<th class="core">${esc(VLABEL[v])}</th>`).join("")}<th>What it means</th></tr></thead><tbody>` +
    found.map(img => {
      const i = all.find(x => x.image === img);
      if (!i) {
        const repo = img.split(":")[0];
        const near = all.filter(x => x.image.split(":")[0] === repo).map(x => `<code>${esc(x.image)}</code>`);
        return `<tr><td><code>${esc(img)}</code></td><td colspan="3" class="muted">Not tested yet.</td><td style="white-space:normal">${near.length ? "Tested tags of this image: " + near.join(", ") : `<a href="${REPO}/issues/new?title=${encodeURIComponent("Please test " + img)}">Ask us to add it</a>`}</td></tr>`;
      }
      return `<tr><td><code>${esc(img)}</code></td>${VARIANTS.map(v => `<td class="c">${badge(i.v[v])}</td>`).join("")}<td style="white-space:normal">${advice(i)}</td></tr>`;
    }).join("") + `</tbody></table></div>`;
}
