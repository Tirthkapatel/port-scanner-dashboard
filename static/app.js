"use strict";

const $ = (id) => document.getElementById(id);
const els = {
  form: $("scanForm"), host: $("host"), customPorts: $("customPorts"),
  portsHint: $("portsHint"), timeout: $("timeout"),
  timeoutValue: $("timeoutValue"), authorized: $("authorized"),
  error: $("formError"), scanBtn: $("scanBtn"), results: $("results"),
  showAll: $("showAll"), showAllWrap: $("showAllWrap"),
  themeToggle: $("themeToggle"),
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

function showError(message) {
  els.error.textContent = message;
  els.error.hidden = !message;
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
}

/* ---------- results ---------- */
function render(report) {
  lastReport = report;
  els.showAllWrap.hidden = false;
  const c = report.counts;
  const rows = report.results
    .filter((r) => els.showAll.checked || r.state === "open")
    .map((r) => `<tr>
        <td class="port">${r.port}/tcp</td>
        <td class="state ${r.state}"><span class="dot" aria-hidden="true"></span>${r.state}</td>
        <td>${escapeHtml(r.service)}${r.banner
          ? `<span class="banner">${escapeHtml(r.banner)}</span>` : ""}</td>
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
    ${emptyOpen}
    ${rows ? `<table><thead><tr><th>Port</th><th>State</th>
      <th>Service</th><th>Response</th></tr></thead>
      <tbody>${rows}</tbody></table>` : ""}`;
}

function showSkeleton() {
  els.results.innerHTML = `<div class="skeleton" aria-label="Scanning">
    <div style="width:55%"></div><div></div><div style="width:80%"></div>
    <div style="width:65%"></div></div>`;
}

/* ---------- scan ---------- */
els.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  showError("");
  const preset = document.querySelector('input[name="preset"]:checked').value;
  const ports = preset === "common" ? "common" : els.customPorts.value.trim();
  if (!els.host.value.trim()) return showError("Enter a host, e.g. 127.0.0.1.");
  if (preset === "custom" && !ports)
    return showError("Enter ports, e.g. 22,80,8000-8010.");
  if (!els.authorized.checked)
    return showError("Confirm you own this host or have permission to test it.");

  els.scanBtn.disabled = true;
  els.scanBtn.textContent = "Scanning…";
  showSkeleton();
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        host: els.host.value.trim(), ports,
        timeout: Number(els.timeout.value), authorized: true,
      }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Scan failed. Try again.");
    render(data);
  } catch (err) {
    els.results.innerHTML = `<div class="empty">
      <p class="empty-title">That scan did not finish</p>
      <p>${escapeHtml(err.message)}</p></div>`;
  } finally {
    els.scanBtn.disabled = false;
    els.scanBtn.textContent = "Scan ports";
  }
});
