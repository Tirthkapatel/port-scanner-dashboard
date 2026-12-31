"use strict";
/* Node tests for the pure export helpers: node tests/test_report.js */
const assert = require("node:assert");
const R = require("../static/report.js");

const report = {
  host: "127.0.0.1", ip: "127.0.0.1", ports_scanned: 2, duration_s: 0.1,
  counts: { open: 1, closed: 1, filtered: 0 },
  results: [
    { port: 23, state: "open", service: "Telnet", latency_ms: 1.2,
      banner: 'hello, "world"', risk: "Telnet is unencrypted" },
    { port: 80, state: "closed", service: "HTTP", latency_ms: null,
      banner: null, risk: null },
  ],
};

const csv = R.toCsv(report);
const lines = csv.trimEnd().split("\r\n");
assert.strictEqual(lines.length, 3);
assert.strictEqual(lines[0],
  "host,ip,port,state,service,latency_ms,banner,risk_hint");
// Banner commas/quotes are quoted RFC-4180 style, never breaking columns.
assert.ok(lines[1].includes('"hello, ""world"""'), lines[1]);
assert.ok(lines[1].endsWith("Telnet is unencrypted"));
assert.strictEqual(lines[2], "127.0.0.1,127.0.0.1,80,closed,HTTP,,,");

assert.strictEqual(JSON.parse(R.toJson(report)).host, "127.0.0.1");
assert.strictEqual(
  R.fileName(report, "csv", new Date("2026-12-31T10:00:00Z")),
  "portscope-127-0-0-1-2026-12-31.csv");
assert.strictEqual(
  R.fileName({ host: "My Server.local" }, "json",
             new Date("2026-12-31T10:00:00Z")),
  "portscope-my-server-local-2026-12-31.json");

console.log("test_report.js: all checks passed");
