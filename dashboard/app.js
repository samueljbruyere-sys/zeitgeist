"use strict";
const $ = (s) => document.querySelector(s);
let token = localStorage.getItem("zg_token") || "";

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(token ? { "X-Zeitgeist-Token": token } : {}) },
    ...opts,
  });
  const text = await res.text();
  try { return JSON.parse(text); } catch { return { raw: text, status: res.status }; }
}
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function el(tag, cls, html) { const d = document.createElement(tag); if (cls) d.className = cls; d.innerHTML = html; return d; }

// tabs
document.querySelectorAll("#tabs button").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll("#tabs button").forEach(x => x.classList.remove("active"));
  document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
  b.classList.add("active");
  document.getElementById("tab-" + b.dataset.tab).classList.add("active");
  if (b.dataset.tab === "polkit") loadPolkit();
  if (b.dataset.tab === "network") loadSockets();
  if (b.dataset.tab === "packages") loadPackages();
}));

// token unlock
async function unlock(t) {
  if (!t) return;
  const r = await api("/api/session", { method: "POST", body: JSON.stringify({ token: t }) });
  if (r.ok) { token = t; localStorage.setItem("zg_token", t); $("#tokenstate").textContent = "unlocked ✓"; }
  else $("#tokenstate").textContent = "bad token";
}
$("#tokensubmit").addEventListener("click", () => unlock($("#tokeninput").value.trim()));
if (token) { $("#tokenbar").classList.remove("show"); } else { $("#tokenbar").classList.add("show"); }
if (token) unlock(token);

async function refresh() {
  const st = await api("/api/status");
  $("#alertbadge").textContent = "alerts open: " + (st.open_alerts ?? "?");
  $("#alertbadge").className = "pill " + (st.open_alerts ? "warn" : "ok");
  $("#conn").textContent = "connected · " + new Date().toLocaleTimeString();
  $("#conn").className = "pill ok";
  const d = st.doctor || {}, inv = st.packages || {};
  $("#overviewgrid").innerHTML = "";
  const stats = [
    ["Events stored", st.events ?? "?"],
    ["Open alerts", st.open_alerts ?? "?"],
    ["Packages", inv.total ?? "?"],
    ["Foreign / AUR", inv.foreign_count ?? "?"],
    ["Failed units", (d.failed_units || []).length],
    ["auditd", (d.auditd_active || {}).value || "?"],
  ];
  for (const [l, n] of stats) $("#overviewgrid").appendChild(el("div", "stat", `<div class="n">${esc(n)}</div><div class="l">${esc(l)}</div>`));
  const alerts = await api("/api/alerts?limit=8");
  const box = $("#recentalerts"); box.innerHTML = "";
  (Array.isArray(alerts) ? alerts : []).forEach(a => box.appendChild(alertItem(a, true)));
  loadAlerts(); loadEvents(); renderCharts();
}
function alertItem(a, compact) {
  const d = el("div", "item " + esc(a.severity));
  d.innerHTML = `<b>#${a.id}</b> [${esc(a.severity)}] ${esc(a.rule)} — ${esc(a.title)} <span class="muted">${esc(a.status)}</span>
    ${a.detail && !compact ? `<div>${esc(a.detail)}</div>` : ""}
    ${!compact ? `<div class="row"><button data-act="ack">Acknowledge</button><button data-act="resolved">Resolve</button></div>` : ""}`;
  d.querySelectorAll("button").forEach(b => b.addEventListener("click", async () => {
    await api("/api/alerts/status", { method: "POST", body: JSON.stringify({ id: a.id, status: b.dataset.act }) });
    refresh();
  }));
  return d;
}
async function loadAlerts() {
  const f = $("#alertfilter").value;
  const alerts = await api("/api/alerts?limit=100" + (f ? "&status=" + encodeURIComponent(f) : ""));
  const box = $("#alertslist"); box.innerHTML = "";
  if (!Array.isArray(alerts) || !alerts.length) box.appendChild(el("div", "card", "No alerts."));
  (Array.isArray(alerts) ? alerts : []).forEach(a => box.appendChild(alertItem(a, false)));
}
async function loadEvents() {
  const q = $("#searchq").value.trim(), cat = $("#catfilter").value;
  const url = "/api/events?limit=80" + (q ? "&q=" + encodeURIComponent(q) : "") + (cat ? "&category=" + encodeURIComponent(cat) : "");
  const events = await api(url);
  const box = $("#eventslist"); box.innerHTML = "";
  (Array.isArray(events) ? events : []).forEach(e => {
    const ts = e.ts ? new Date(e.ts * 1000).toLocaleTimeString() : "";
    const det = e.details && e.details.message ? e.details.message : JSON.stringify(e.target || {});
    box.appendChild(el("div", "item " + esc(e.severity), `<b>${esc(ts)}</b> [${esc(e.severity)}] ${esc(e.category)} · ${esc(e.event_type)} <span class="muted">${esc(det).slice(0, 220)}</span>`));
  });
}
async function loadSockets() {
  const socks = await api("/api/network/sockets");
  const box = $("#sockets"); box.innerHTML = "";
  const t = document.createElement("table");
  t.innerHTML = "<tr><th>proto</th><th>state</th><th>local</th><th>process</th><th>attributed</th></tr>";
  (Array.isArray(socks) ? socks : []).filter(s => s.state === "LISTEN").forEach(s => {
    t.appendChild(el("tr", "", `<td>${esc(s.netid)}</td><td>${esc(s.state)}</td><td>${esc(s.local)}</td><td>${esc(s.process || "—")}</td><td>${s.attributed ? "yes" : "<b>no</b>"}</td>`));
  });
  box.appendChild(t);
}
async function loadPackages() {
  const inv = await api("/api/packages/inventory");
  $("#pkginv").innerHTML = `<div class="card">Total <b>${esc(inv.total)}</b> · explicit <b>${esc(inv.explicit)}</b> · foreign/AUR <b>${esc(inv.foreign_count)}</b><br><span class="muted">${esc((inv.foreign_aur || []).join(", "))}</span></div>`;
}
let polkitLoaded = false;
async function loadPolkit() {
  if (polkitLoaded) return; polkitLoaded = true;
  const data = await api("/api/polkit/actions");
  const cats = $("#polkitcats"); cats.innerHTML = '<div class="catgrid"></div>';
  const grid = cats.firstChild;
  (data.categories || []).forEach(c => grid.appendChild(el("div", "stat",
    `<div class="l">${esc(c.category)}</div><div class="n">${esc(c.count)} actions</div>
     <div>no password (active): <b>${esc(c.no_password_active)}</b> · admin auth: ${esc(c.admin_auth_active)}</div>
     <div class="muted">${esc(c.blurb)}</div><div class="muted">${esc((c.examples||[]).join(", "))}</div>`)));
  const acts = $("#polkitactions"); acts.innerHTML = "";
  (data.actions || []).forEach(a => {
    const d = el("div", "item info", `<b>${esc(a.id)}</b> <span class="muted">${esc(a.category)} · active: ${esc(a.implicit_active || "?")} · any: ${esc(a.implicit_any || "?")}</span>
      <div>${esc(a.description || "")}</div>`);
    d.style.cursor = "pointer";
    d.addEventListener("click", () => { $("#simaction").value = a.id; $("#simout").textContent = JSON.stringify(a, null, 2); });
    acts.appendChild(d);
  });
  $("#polkitfilter").addEventListener("input", () => {
    const q = $("#polkitfilter").value.toLowerCase();
    acts.querySelectorAll(".item").forEach(x => { x.style.display = x.textContent.toLowerCase().includes(q) ? "" : "none"; });
  });
  const rules = await api("/api/polkit/rules");
  const rb = $("#polkitrules"); rb.innerHTML = "";
  (rules.files || []).forEach(f => rb.appendChild(el("div", "item info",
    `<b>${esc(f.path)}</b> <span class="muted">readable=${esc(f.readable)} ${esc(f.error || "")}</span><pre>${esc(f.content || "")}</pre>`)));
}
$("#simbtn").addEventListener("click", async () => {
  $("#simout").textContent = "simulating…";
  const r = await api("/api/polkit/simulate", { method: "POST", body: JSON.stringify({ action_id: $("#simaction").value.trim() }) });
  $("#simout").textContent = JSON.stringify(r, null, 2);
});
$("#collectbtn").addEventListener("click", async () => { await api("/api/collect", { method: "POST", body: "{}" }); refresh(); });
$("#searchbtn").addEventListener("click", loadEvents);
$("#searchq").addEventListener("keydown", e => { if (e.key === "Enter") loadEvents(); });
$("#alertfilter").addEventListener("change", loadAlerts);
$("#refresh").addEventListener("click", refresh);
$("#doctorbtn").addEventListener("click", async () => { $("#doctorout").textContent = "running…"; $("#doctorout").textContent = JSON.stringify(await api("/api/system/doctor"), null, 2); });
$("#pkgcheck").addEventListener("click", async () => { $("#pkgout").textContent = JSON.stringify(await api("/api/packages/check?pkg=" + encodeURIComponent($("#pkgname").value.trim())), null, 2); });
async function doFileSearch() {
  const q = $("#fileq").value.trim(); if (!q) return;
  $("#fileout").textContent = "searching…";
  const r = await api("/api/files/search?q=" + encodeURIComponent(q) + "&limit=100");
  $("#fileout").textContent = `# ${r.count} via ${r.source} (journalled)\n` + (r.results || []).join("\n");
}
document.addEventListener("click", e => {
  if (e.target && e.target.id === "triagebtn") renderTriage($("#triageq").value.trim());
});
document.addEventListener("keydown", e => {
  if (e.target && e.target.id === "triageq" && e.key === "Enter") renderTriage(e.target.value.trim());
});
$("#filebtn").addEventListener("click", doFileSearch);
$("#fileq").addEventListener("keydown", e => { if (e.key === "Enter") doFileSearch(); });
$("#capstart").addEventListener("click", async () => { $("#capout").textContent = JSON.stringify(await api("/api/capture/start", { method: "POST", body: JSON.stringify({ duration_sec: Number($("#capdur").value), iface: $("#capiface").value }) }), null, 2); });
$("#capstop").addEventListener("click", async () => { $("#capout").textContent = JSON.stringify(await api("/api/capture/stop", { method: "POST", body: "{}" }), null, 2); });

// ---- visual charts (inline SVG/CSS, no external deps) ----
const SEVCOLORS = { critical: "#ff6b6b", error: "#ff6b6b", warning: "#ffb454", info: "#7cc7ff", debug: "#8fa3b8" };
function donut(el, items, centerLabel) {
  const total = items.reduce((a, x) => a + x.count, 0);
  if (!total) { el.innerHTML = '<div class="donutlabel">none</div>'; return; }
  const r = 52, c = 2 * Math.PI * r; let acc = 0, segs = "";
  for (const it of items) {
    const len = (it.count / total) * c;
    segs += `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${SEVCOLORS[it.name] || "#8fa3b8"}" stroke-width="17" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-acc}" transform="rotate(-90 70 70)"/>`;
    acc += len;
  }
  el.innerHTML = `<svg width="140" height="140" viewBox="0 0 140 140" role="img" aria-label="severity breakdown">${segs}</svg>
    <div class="donutlabel">${total} ${esc(centerLabel)}</div>
    <div class="legend">${items.map(i => `<span style="--c:${SEVCOLORS[i.name] || "#8fa3b8"}">${esc(i.name)} ${i.count}</span>`).join("")}</div>`;
}
function hbars(el, items) {
  if (!items.length) { el.innerHTML = '<div class="muted">no data</div>'; return; }
  const max = Math.max(...items.map(i => i.count), 1);
  el.innerHTML = '<div class="bars">' + items.slice(0, 10).map(i =>
    `<div class="bar"><span>${esc(i.name)}</span><span class="track"><span class="fill" style="display:block;width:${Math.max(3, Math.sqrt(i.count / max) * 100)}%"></span></span><b>${i.count}</b></div>`).join("") + "</div>";
}
function activity(el, hours) {
  const max = Math.max(...hours.map(h => h.count), 1);
  el.innerHTML = '<div class="bars24">' + hours.map(h =>
    `<div class="col" title="${esc(h.hour)}: ${h.count}" style="height:${Math.max(3, Math.sqrt(h.count / max) * 100)}%"></div>`).join("") +
    `</div><div class="donutlabel">${esc(hours[0]?.hour || "")} → ${esc(hours[hours.length - 1]?.hour || "")} · peak ${max}/h (sqrt scale)</div>`;
}
function fmtBytes(b) {
  if (!b) return "0 B";
  const u = ["B", "KiB", "MiB", "GiB"]; let i = 0, v = +b;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 10 ? 0 : 1)} ${u[i]}`;
}
function tiles(el, items, primary, sub) {
  if (!items.length) { el.innerHTML = '<div class="muted">none yet</div>'; return; }
  el.innerHTML = items.map(i => {
    const name = i.name || "?";
    const chip = esc((name.replace(/^.*\//, "")[0] || "?").toUpperCase());
    return `<div class="tile"><div class="chip">${chip}</div>
      <div><div class="tname">${esc(name)}</div><div class="tsub">${esc(sub(i))}</div></div>
      <div class="tcount">${esc(primary(i))}</div></div>`;
  }).join("");
}
async function renderTriage(q) {
  const out = $("#triageout"); if (!q) return;
  out.textContent = "investigating…";
  const events = await api("/api/events?q=" + encodeURIComponent(q) + "&limit=60");
  const list = Array.isArray(events) ? events : [];
  const cats = {}, warns = list.filter(e => e.severity === "warning").length;
  list.forEach(e => { cats[e.category] = (cats[e.category] || 0) + 1; });
  const chips = Object.entries(cats).sort((a, b) => b[1] - a[1]).slice(0, 5)
    .map(([k, v]) => `<span class="pill">${esc(k)} ${v}</span>`).join(" ");
  out.innerHTML = `<div><b>${list.length} events</b> matching “${esc(q)}” · ${warns} warning-severity</div>
    <div class="row">${chips || '<span class="muted">no category signals</span>'}</div>` +
    list.slice(0, 12).map(e => `<div>• ${esc(e.event_type)} — ${esc((e.details && e.details.message) || JSON.stringify(e.target || {})).slice(0, 170)}</div>`).join("");
  const link = $("#triageexport");
  link.style.display = "";
  link.href = "data:application/json;charset=utf-8," + encodeURIComponent(JSON.stringify({ query: q, exported_at: new Date().toISOString(), events: list }, null, 2));
  link.download = "zeitgeist-triage.json";
}
function renderBanner(s) {
  const el = $("#alertbanner");
  const items = s.alert_severities_open || [];
  const total = items.reduce((a, x) => a + x.count, 0);
  if (!total) {
    el.className = "alertbanner ok";
    el.innerHTML = `<b>✓ All clear</b> — no open alerts. <span class="muted">Collector healthy, nothing hidden detected.</span>`;
    return;
  }
  el.className = "alertbanner";
  const parts = items.map(i => `<span class="sev-${esc(i.name)}">${i.count} ${esc(i.name)}</span>`).join(" · ");
  el.innerHTML = `<b>⚠ ${total} open alert${total === 1 ? "" : "s"}</b> &nbsp;${parts} &nbsp;—&nbsp; <a href="#" id="banner-alerts">View all</a>
    <div class="muted">Start with Rapid triage below, or open the Alerts tab to acknowledge/resolve.</div>`;
  const a = el.querySelector("#banner-alerts");
  if (a) a.addEventListener("click", ev => { ev.preventDefault(); document.querySelector('[data-tab="alerts"]').click(); });
}
function toplist(el, items) {
  if (!items.length) { el.innerHTML = '<div class="muted">none yet — start a capture (Network tab)</div>'; return; }
  el.innerHTML = '<div class="toplist">' + items.map(i =>
    `<div><span>${esc(i.name)}</span><b>${i.count}</b></div>`).join("") + "</div>";
}
async function renderCharts() {
  try {
    const s = await api("/api/stats");
    renderBanner(s);
    donut($("#chart-severity"), s.alert_severities_open || [], "open");
    hbars($("#chart-category"), s.categories || []);
    activity($("#chart-activity"), s.hourly_24h || []);
    toplist($("#top-dns"), s.top_dns || []);
    toplist($("#top-auth"), s.auth || []);
    tiles($("#tiles-dest"), (s.top_destinations || []).slice(0, 6), i => fmtBytes(i.bytes), i => `${i.count} flow events captured`);
    tiles($("#tiles-exec"), (s.top_exec || []).slice(0, 6), i => i.count, () => "executions (audit)");
  } catch (e) { /* charts are best-effort */ }
}
if (typeof window !== "undefined") { const _r = refresh; window.__zgRefresh = _r; }

// live SSE
try {
  const es = new EventSource("/api/events/stream");
  es.onmessage = () => refresh();
  es.onerror = () => { $("#conn").textContent = "live stream down (polling)"; };
} catch (e) { /* polling below */ }
setInterval(refresh, 30000);
refresh();
