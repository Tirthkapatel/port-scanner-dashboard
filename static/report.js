"use strict";
/* Pure export helpers: turn a scan report into downloadable JSON / CSV.
   Kept separate from app.js so the formatting (especially CSV quoting of
   untrusted banner text) can be unit-tested in Node. */
(function (global) {
  function csvCell(value) {
    const text = value === null || value === undefined ? "" : String(value);
    // Quote when needed; double any inner quotes (RFC 4180).
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  }

  function toCsv(report) {
    const lines = [["host", "ip", "port", "state", "service",
                    "latency_ms", "banner", "risk_hint"].join(",")];
    for (const r of report.results || []) {
      lines.push([report.host, report.ip, r.port, r.state, r.service,
                  r.latency_ms, r.banner || "", r.risk || ""]
        .map(csvCell).join(","));
    }
    return lines.join("\r\n") + "\r\n";
  }

  function toJson(report) {
    return JSON.stringify(report, null, 2) + "\n";
  }

  /* portscope-127-0-0-1-2026-12-31.csv — host sanitised for any OS. */
  function fileName(report, extension, date) {
    const host = String(report.host || "host")
      .toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "host";
    const day = (date || new Date()).toISOString().slice(0, 10);
    return `portscope-${host}-${day}.${extension}`;
  }

  const api = { csvCell, toCsv, toJson, fileName };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.PortScopeReport = api;
})(typeof window !== "undefined" ? window : globalThis);
