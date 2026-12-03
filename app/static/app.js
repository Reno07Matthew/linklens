const $ = (s) => document.querySelector(s);
const form = $("#scan-form"), input = $("#url"), btn = $("#scan-btn"), errBox = $("#form-error");
const result = $("#result");
const RANK = { info: 0, ok: 1, warn: 2, fail: 3 };
const CIRC = 2 * Math.PI * 52;

// Tiny element builder; text always goes through textContent, never innerHTML.
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") n.className = v;
    else if (k.startsWith("data-")) n.setAttribute(k, v);
    else if (k.startsWith("--")) n.style.setProperty(k, v); // CSSOM, so the CSP's style-src still allows it
    else n[k] = v;
  }
  for (const k of kids.flat()) if (k != null) n.append(k);
  return n;
}

// Quoted values ('paypa1') go in mono so 1/l and 0/o are distinguishable.
function withCode(text) {
  return text.split(/'([^']+)'/).map((part, i) => (i % 2 ? el("code", {}, part) : part));
}

function worst(checks) {
  return checks.reduce((w, c) => (RANK[c.severity] > RANK[w] ? c.severity : w), "ok");
}

function renderAnatomy(parts, checks) {
  const segs = [
    ["scheme", parts.scheme + "://", "scheme"],
    ["subdomain", parts.subdomain ? parts.subdomain + "." : "", "subdomain"],
    ["domain", parts.domain, parts.suffix ? "domain" : "host"],
    ["suffix", parts.suffix ? "." + parts.suffix : "", "ending"],
    ["path", (parts.path || "/") + (parts.query ? "?" + parts.query : ""), "path"],
  ].filter(([, text]) => text);

  const box = $("#anatomy");
  box.replaceChildren(...segs.map(([key, text, name], i) => {
    const mine = checks.filter((c) => c.part === key);
    const notes = mine.filter((c) => c.severity === "warn" || c.severity === "fail");
    return el("div", { class: "seg", "data-sev": mine.length ? worst(mine) : "none", "--i": i },
      el("span", { class: "seg-text", title: text }, text),
      el("span", { class: "seg-name" }, name),
      notes.length ? el("ul", { class: "seg-notes" }, notes.map((c) => el("li", { class: c.severity }, c.label))) : null);
  }));
}

function renderVerdict(r) {
  const all = r.sections.flatMap((s) => s.checks);
  const fails = all.filter((c) => c.severity === "fail").length;
  const warns = all.filter((c) => c.severity === "warn").length;
  const tone = r.verdict === "Looks safe" ? "ok" : r.verdict === "Use caution" ? "warn" : "fail";
  $(".verdict").dataset.tone = tone;
  $("#grade").textContent = r.grade;
  $("#score").textContent = `${r.score} / 100`;
  $("#verdict").textContent = r.verdict;
  const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
  $("#summary").textContent = fails || warns
    ? `${plural(fails, "problem")} and ${plural(warns, "warning")} across ${all.length} checks.`
    : `All ${all.length} checks passed.`;
  $("#meta").textContent = `Scanned in ${(r.duration_ms / 1000).toFixed(1)} s` +
    (r.final_url !== r.url ? `, ended up at ${r.final_url}` : "");
  requestAnimationFrame(() => { $("#ring-fill").style.strokeDashoffset = CIRC * (1 - r.score / 100); });
}

function renderSections(sections) {
  $("#sections").replaceChildren(...sections.map((s) => {
    const bad = s.checks.filter((c) => c.severity === "fail").length;
    const meh = s.checks.filter((c) => c.severity === "warn").length;
    const note = bad ? `${bad} failed` : meh ? `${meh} to review`
      : s.checks.every((c) => c.severity === "info") ? "not checked" : "all clear";
    return el("section", { class: "group" },
      el("h3", {}, s.name, el("small", {}, note)),
      el("ul", {}, s.checks.map((c) =>
        el("li", { class: "check", "data-sev": c.severity },
          el("span", { class: "dot", ariaHidden: "true" }),
          el("div", {}, el("strong", {}, c.label), c.detail ? el("p", {}, withCode(c.detail)) : null)))));
  }));
}

function ago(iso) {
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  return `${Math.floor(s / 3600)} h ago`;
}

async function loadHistory() {
  const rows = await fetch("/api/history").then((r) => r.json()).catch(() => []);
  $("#recent-empty").hidden = rows.length > 0;
  $("#recent-table").hidden = rows.length === 0;
  $("#recent-table tbody").replaceChildren(...rows.map((r) =>
    el("tr", {},
      el("td", {}, el("span", { class: `pill ${r.grade}` }, r.grade)),
      el("td", { class: "url" }, el("button", { type: "button", title: `Scan ${r.url} again`, onclick: () => scan(r.url) }, r.url)),
      el("td", {}, r.verdict),
      el("td", { class: "when" }, ago(r.scanned_at)))));
}

async function scan(url) {
  input.value = url;
  errBox.hidden = true;
  btn.disabled = true;
  btn.textContent = "Scanning…";
  result.classList.remove("reveal");
  result.classList.add("scanning");
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const body = await res.json();
    if (!res.ok) {
      const msg = Array.isArray(body.detail) ? "Links can be at most 2048 characters." : body.detail;
      throw new Error(msg || "The scan didn't finish. Try again.");
    }
    result.hidden = false;
    $("#ring-fill").style.strokeDashoffset = CIRC;
    renderAnatomy(body.parts, body.sections.flatMap((s) => s.checks));
    renderVerdict(body);
    renderSections(body.sections);
    void result.offsetWidth; // restart the reveal animation
    result.classList.add("reveal");
    loadHistory();
  } catch (e) {
    errBox.textContent = e.message === "Failed to fetch" ? "LinkLens can't reach its server. Check that it's running." : e.message;
    errBox.hidden = false;
  } finally {
    result.classList.remove("scanning");
    btn.disabled = false;
    btn.textContent = "Scan link";
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  const url = input.value.trim();
  if (!url) {
    errBox.textContent = "Paste a link first, for example example.com.";
    errBox.hidden = false;
    input.focus();
    return;
  }
  scan(url);
});
document.querySelectorAll("[data-try]").forEach((b) => b.addEventListener("click", () => scan(b.dataset.try)));

fetch("/api/version").then((r) => r.json()).then((v) => { $("#version").textContent = `${v.version.replace(/^v?/, "v")} on ${v.pod}`; }).catch(() => {});
loadHistory();
