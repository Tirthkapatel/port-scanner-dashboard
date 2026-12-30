"use strict";
/* Pure scan-history helpers. Kept separate from app.js so the logic can be
   unit-tested in Node (tests/test_history.js) without a DOM.
   History itself lives only in the browser's localStorage — the server
   never stores scan results. */
(function (global) {
  const MAX_ENTRIES = 20;
  // Full results are stored for scans up to this size; larger scans keep
  // only their open ports so localStorage cannot fill up.
  const FULL_RESULTS_LIMIT = 1024;

  function openPorts(report) {
    return (report.results || []).filter((r) => r.state === "open")
      .map((r) => r.port).sort((a, b) => a - b);
  }

  /* What changed between two scans: ports that opened / stopped answering. */
  function diffOpenPorts(previousReport, currentReport) {
    const before = new Set(openPorts(previousReport));
    const now = new Set(openPorts(currentReport));
    return {
      opened: [...now].filter((p) => !before.has(p)).sort((a, b) => a - b),
      closed: [...before].filter((p) => !now.has(p)).sort((a, b) => a - b),
    };
  }

  function makeEntry(report, request, now) {
    const truncated = report.ports_scanned > FULL_RESULTS_LIMIT;
    const stored = truncated
      ? { ...report, results: report.results.filter((r) => r.state === "open") }
      : report;
    return {
      id: `${now}-${Math.random().toString(36).slice(2, 8)}`,
      at: new Date(now).toISOString(),
      host: request.host,
      ports: request.ports,
      timeout: request.timeout,
      truncated,
      report: stored,
    };
  }

  /* Newest first, capped. Returns a new array; input is not mutated. */
  function addEntry(history, entry) {
    return [entry, ...(Array.isArray(history) ? history : [])]
      .slice(0, MAX_ENTRIES);
  }

  /* Previous scan of the same host + port set, for the change summary. */
  function previousSameScan(history, entry) {
    const index = history.findIndex((h) => h.id === entry.id);
    const older = index === -1 ? history : history.slice(index + 1);
    return older.find((h) => h.host === entry.host && h.ports === entry.ports) || null;
  }

  const api = { MAX_ENTRIES, FULL_RESULTS_LIMIT, openPorts, diffOpenPorts,
                makeEntry, addEntry, previousSameScan };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.PortScopeHistory = api;
})(typeof window !== "undefined" ? window : globalThis);
