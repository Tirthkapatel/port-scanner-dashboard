"use strict";
/* Node tests for the pure history logic:  node tests/test_history.js */
const assert = require("node:assert");
const H = require("../static/history.js");

const report = (open, total = 28) => ({
  host: "127.0.0.1", ip: "127.0.0.1", ports_scanned: total, duration_s: 0.1,
  counts: { open: open.length, closed: total - open.length, filtered: 0 },
  results: Array.from({ length: total }, (_, i) => ({
    port: i + 1, state: open.includes(i + 1) ? "open" : "closed",
    service: "x", banner: null, latency_ms: 1 })),
});
let n = 0; const check = (name, fn) => { fn(); n++; console.log("ok -", name); };

check("openPorts sorted", () =>
  assert.deepStrictEqual(H.openPorts(report([9, 2])), [2, 9]));
check("diff opened/closed", () => assert.deepStrictEqual(
  H.diffOpenPorts(report([2, 9]), report([9, 15])),
  { opened: [15], closed: [2] }));
check("addEntry caps at 20, newest first", () => {
  let h = [];
  for (let i = 0; i < 25; i++)
    h = H.addEntry(h, H.makeEntry(report([]),
      { host: "h" + i, ports: "common", timeout: 1 }, 1000 + i));
  assert.strictEqual(h.length, 20);
  assert.strictEqual(h[0].host, "h24");
});
check("large scan stores open ports only", () => {
  const e = H.makeEntry(report([5], 4096),
    { host: "h", ports: "1-4096", timeout: 1 }, 2000);
  assert.strictEqual(e.truncated, true);
  assert.strictEqual(e.report.results.length, 1);
  assert.strictEqual(e.report.counts.closed, 4095);
});
check("previousSameScan matches host+ports", () => {
  const a = H.makeEntry(report([2]), { host: "h", ports: "common", timeout: 1 }, 1);
  const b = H.makeEntry(report([3]), { host: "h", ports: "22", timeout: 1 }, 2);
  const c = H.makeEntry(report([4]), { host: "h", ports: "common", timeout: 1 }, 3);
  const h = [c, b, a];
  assert.strictEqual(H.previousSameScan(h, c).id, a.id);
  assert.strictEqual(H.previousSameScan(h, a), null);
});
console.log(`${n} history tests passed`);
