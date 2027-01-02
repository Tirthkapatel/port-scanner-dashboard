"use strict";

const $ = (id) => document.getElementById(id);
const els = {
  form: $("scanForm"), host: $("host"), customPorts: $("customPorts"),
  portsHint: $("portsHint"), timeout: $("timeout"),
  timeoutValue: $("timeoutValue"), authorized: $("authorized"),
  error: $("formError"), scanBtn: $("scanBtn"), results: $("results"),
  showAll: $("showAll"), showAllWrap: $("showAllWrap"),
  themeToggle: $("themeToggle"), history: $("history"),
  clearHistory: $("clearHistory"), exportWrap: $("exportWrap"),
  exportJson: $("exportJson"), exportCsv: $("exportCsv"),
  scanStatus: $("scanStatus"),
};
let lastReport = null;

/* ---------- theme (dark first, remembered) ---------- */
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  els.themeToggle.textContent = theme === "dark" ? "Light" : "Dark";
  els.themeToggle.setAttribute(
    "aria-label", `Switch to ${theme === "dark" ? "light" : "dark"} theme`);
  try { localStorage.setItem("portscope-theme", theme); } catch (e) { /* private mode */ }
}
applyTheme(document.documentElement.dataset.theme || "dark");
els.themeToggle.addEventListener("click", () =>
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));

/* ---------- form state ---------- */
document.querySelectorAll('input[name="preset"]').forEach((radio) =>
  radio.addEventListener("change", () => {
    const custom = document.querySelector('input[name="preset"]:checked').value === "custom";
    els.customPorts.hidden = !custom;
    els.portsHint.textContent = custom
      ? "Comma list and ranges, e.g. 22,80,8000-8010 (max 4096 ports)."
      : "28 well-known ports (SSH, HTTP, databases…).";
    if (custom) els.customPorts.focus();
  }));
els.timeout.addEventListener("input", () =>
  els.timeoutValue.textContent = `${Number(els.timeout.value).toFixed(1)}s`);
els.showAll.addEventListener("change", () => lastReport && render(lastReport));

function scrollBehavior() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ? "auto" : "smooth";
}
function announce(message) { els.scanStatus.textContent = message; }
function showError(message) {
  els.error.textContent = message;
  els.error.hidden = !message;
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
}

/* ---------- results ---------- */
function render(report, note) {
  lastReport = report;
  els.showAllWrap.hidden = false;
  els.exportWrap.hidden = false;
  const c = report.counts;
  const rows = report.results
    .filter((r) => els.showAll.checked || r.state === "open")
    .map((r) => `<tr>
        <td class="port">${r.port}/tcp</td>
        <td class="state ${r.state}"><span class="dot" aria-hidden="true"></span>${r.state}</td>
        <td>${escapeHtml(r.service)}${r.banner
          ? `<span class="banner">${escapeHtml(r.banner)}</span>` : ""}${r.risk
          ? `<span class="risk"><span aria-hidden="true">⚠</span> ${escapeHtml(r.risk)}</span>` : ""}</td>
        <td>${r.latency_ms === null ? "—" : `${r.latency_ms} ms`}</td>
      </tr>`).join("");
  const emptyOpen = !rows
    ? `<div class="empty"><p class="empty-title">No open ports found</p>
       <p>Nothing answered on the ${report.ports_scanned} ports scanned.
          Tick “Show closed &amp; filtered” to see every result.</p></div>`
    : "";
  els.results.innerHTML = `
    <p class="scan-meta">${escapeHtml(report.host)} (${escapeHtml(report.ip)}) ·
      ${report.ports_scanned} ports in ${report.duration_s}s</p>
    <div class="summary">
      <span class="pill open">${c.open} open</span>
      <span class="pill closed">${c.closed} closed</span>
      <span class="pill filtered">${c.filtered} filtered</span>
    </div>
    ${note ? `<p class="hint history-note">${escapeHtml(note)}</p>` : ""}
    ${emptyOpen}
    ${rows ? `<table><caption class="visually-hidden">Scan results for
      ${escapeHtml(report.host)}</caption><thead><tr><th scope="col">Port</th>
      <th scope="col">State</th><th scope="col">Service</th>
      <th scope="col">Response</th></tr></thead>
      <tbody>${rows}</tbody></table>` : ""}`;
}

/* ---------- export (JSON / CSV download, generated locally) ---------- */
function downloadReport(extension) {
  if (!lastReport) return;
  const R = window.PortScopeReport;
  const text = extension === "csv" ? R.toCsv(lastReport) : R.toJson(lastReport);
  const type = extension === "csv" ? "text/csv" : "application/json";
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = R.fileName(lastReport, extension);
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
els.exportJson.addEventListener("click", () => downloadReport("json"));
els.exportCsv.addEventListener("click", () => downloadReport("csv"));

function showSkeleton() {
  els.results.innerHTML = `<div class="skeleton" aria-hidden="true">
    <div style="width:55%"></div><div></div><div style="width:80%"></div>
    <div style="width:65%"></div></div>`;
}

/* ---------- scan history (browser-only) ---------- */
const HISTORY_KEY = "portscope-history-v1";
const H = window.PortScopeHistory;
let history = loadHistory();

function loadHistory() {
  try {
    const parsed = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(parsed) ? parsed.filter((e) => e && e.report) : [];
  } catch (e) { return []; }
}
function saveHistory() {
  // On quota errors, drop the oldest entries and retry once.
  for (let attempt = 0; attempt < 2; attempt++) {
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(history)); return; }
    catch (e) { history = history.slice(0, Math.ceil(history.length / 2)); }
  }
}
function portsLabel(ports) {
  return ports === "common" ? "Common ports" : ports;
}
function changeLabel(entry) {
  const prev = H.previousSameScan(history, entry);
  if (!prev) return "";
  const { opened, closed } = H.diffOpenPorts(prev.report, entry.report);
  if (!opened.length && !closed.length) return "No change since last scan";
  const parts = [];
  if (opened.length) parts.push(`Newly open: ${opened.join(", ")}`);
  if (closed.length) parts.push(`No longer open: ${closed.join(", ")}`);
  return parts.join(" · ");
}
function renderHistory() {
  els.clearHistory.hidden = history.length === 0;
  els.clearHistory.textContent = "Clear history";
  if (!history.length) {
    els.history.innerHTML = `<div class="empty">
      <p class="empty-title">No past scans</p>
      <p>Finished scans will appear here so you can view or re-run them.</p></div>`;
    return;
  }
  els.history.innerHTML = `<ul class="history-list">${history.map((entry) => {
    const when = new Date(entry.at).toLocaleString();
    const change = changeLabel(entry);
    return `<li class="history-item">
      <div class="history-main">
        <p class="history-host">${escapeHtml(entry.host)}
          <span class="pill open">${entry.report.counts.open} open</span></p>
        <p class="hint">${escapeHtml(when)} · ${escapeHtml(portsLabel(entry.ports))}
          · ${entry.report.ports_scanned} ports</p>
        ${change ? `<p class="hint">${escapeHtml(change)}</p>` : ""}
      </div>
      <div class="history-actions">
        <button class="ghost-btn small" type="button" data-action="view"
          data-id="${entry.id}" aria-label="View scan of ${escapeHtml(entry.host)} from ${escapeHtml(when)}">View</button>
        <button class="ghost-btn small" type="button" data-action="rescan"
          data-id="${entry.id}" aria-label="Re-scan ${escapeHtml(entry.host)}">Re-scan</button>
        <button class="ghost-btn small" type="button" data-action="delete"
          data-id="${entry.id}" aria-label="Delete scan of ${escapeHtml(entry.host)} from ${escapeHtml(when)}">Delete</button>
      </div>
    </li>`;
  }).join("")}</ul>`;
}
els.history.addEventListener("click", (event) => {
  const btn = event.target.closest("button[data-action]");
  if (!btn) return;
  const entry = history.find((h) => h.id === btn.dataset.id);
  if (!entry) return;
  if (btn.dataset.action === "delete") {
    history = history.filter((h) => h.id !== entry.id);
    saveHistory(); renderHistory(); return;
  }
  if (btn.dataset.action === "view") {
    render(entry.report, entry.truncated
      ? "Large scan: only open ports were saved in history." : "");
    document.getElementById("resultsTitle")
      .scrollIntoView({ behavior: scrollBehavior(), block: "start" });
    return;
  }
  // Re-scan: refill the form. Permission is never carried over silently —
  // the checkbox must still be ticked by the user for this run.
  els.host.value = entry.host;
  const custom = entry.ports !== "common";
  document.querySelector(
    `input[name="preset"][value="${custom ? "custom" : "common"}"]`).checked = true;
  els.customPorts.hidden = !custom;
  if (custom) els.customPorts.value = entry.ports;
  els.timeout.value = entry.timeout;
  els.timeoutValue.textContent = `${Number(entry.timeout).toFixed(1)}s`;
  document.getElementById("scanTitle")
    .scrollIntoView({ behavior: scrollBehavior(), block: "start" });
  if (els.authorized.checked) {
    els.form.requestSubmit();
  } else {
    showError("Tick the permission box, then press Scan ports to re-run.");
    els.authorized.focus();
  }
});
els.clearHistory.addEventListener("click", () => {
  if (els.clearHistory.textContent !== "Tap again to clear") {
    els.clearHistory.textContent = "Tap again to clear";
    return;
  }
  history = []; saveHistory(); renderHistory();
});
renderHistory();

/* ---------- scan ---------- */
els.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  showError("");
  const preset = document.querySelector('input[name="preset"]:checked').value;
  const ports = preset === "common" ? "common" : els.customPorts.value.trim();
  if (!els.host.value.trim()) {
    showError("Enter a host, e.g. 127.0.0.1."); els.host.focus(); return;
  }
  if (preset === "custom" && !ports) {
    showError("Enter ports, e.g. 22,80,8000-8010.");
    els.customPorts.focus(); return;
  }
  if (!els.authorized.checked) {
    showError("Confirm you own this host or have permission to test it.");
    els.authorized.focus(); return;
  }

  const request = { host: els.host.value.trim(), ports,
                    timeout: Number(els.timeout.value) };
  els.scanBtn.disabled = true;
  els.scanBtn.classList.add("scanning");
  els.scanBtn.textContent = "Scanning…";
  announce(`Scanning ${request.host}…`);
  showSkeleton();
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...request, authorized: true }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Scan failed. Try again.");
    render(data);
    announce(`Scan complete: ${data.counts.open} open, ` +
      `${data.counts.closed} closed, ${data.counts.filtered} filtered.`);
    history = H.addEntry(history, H.makeEntry(data, request, Date.now()));
    saveHistory(); renderHistory();
  } catch (err) {
    announce(`That scan did not finish. ${err.message}`);
    els.results.innerHTML = `<div class="empty">
      <p class="empty-title">That scan did not finish</p>
      <p>${escapeHtml(err.message)}</p></div>`;
  } finally {
    els.scanBtn.disabled = false;
    els.scanBtn.classList.remove("scanning");
    els.scanBtn.textContent = "Scan ports";
  }
});
