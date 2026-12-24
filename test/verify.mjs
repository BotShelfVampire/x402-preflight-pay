import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { auditX402Endpoint } from "../src/auditor.mjs";
import { createServer, CONFIG } from "../src/server.mjs";

const EXPECTED_EVM = "0xa22BbF67c85264e2606E133315858f9567DEfF8D";
const EXPECTED_SOL = "27f9r4obVczWnFMiUxq34jMN5eve5CuNTWYhY7EyCQsR";
const EXPECTED_TRON = "TQTtLjSknfuu9Esd2bzYTgXMkNJH8FKWdg";
const EXPECTED_BTC = "bc1qundf3kjswctgmhz9k2tdggmu4xgx60hsjrxap4";

// 1. Verify exact Trust Wallet addresses
assert.equal(CONFIG.payToBase, EXPECTED_EVM);
assert.equal(CONFIG.payToSolana, EXPECTED_SOL);
assert.equal(CONFIG.payToTronUsdt, EXPECTED_TRON);
assert.equal(CONFIG.payToBtc, EXPECTED_BTC);

// 2. Verify zero forbidden words across source & public files
const banned = ["dagram", "kucoin", "mexc", "jpyc"];
const filesToScan = ["src/auditor.mjs", "src/server.mjs", "src/cli.mjs", "public/index.html", "package.json"];
for (const rel of filesToScan) {
  const txt = fs.readFileSync(path.resolve(rel), "utf8").toLowerCase();
  for (const b of banned) {
    assert.equal(txt.includes(b), false, "Forbidden string '" + b + "' found in " + rel);
  }
}
console.log("[PASS] Address integrity & zero-forbidden-strings check");

// 3. Spin up local x402 V2 server & audit our own paid endpoints (must be 100/100 A+!)
const srv = createServer();
await new Promise(resolve => srv.listen(0, "127.0.0.1", resolve));
const { port } = srv.address();
const base = "http://127.0.0.1:" + port;

try {
  // Free discovery routes
  const health = await fetch(base + "/health").then(r => r.json());
  assert.equal(health.ok, true);
  assert.equal(health.payTo.base, EXPECTED_EVM);
  assert.equal(health.payTo.solana, EXPECTED_SOL);

  const wk = await fetch(base + "/.well-known/x402.json").then(r => r.json());
  assert.equal(wk.version, 2);
  assert.equal(wk.endpoints.length, 3);

  const llms = await fetch(base + "/llms.txt").then(r => r.text());
  assert.ok(llms.includes("facilitator.payai.network"));

  // Self-audit paid endpoints via auditor.mjs
  const selfLiveProof = await auditX402Endpoint(base + "/api/v1/x402/live-proof", { allowLocal: true });
  console.log("[SELF-AUDIT] /api/v1/x402/live-proof:", selfLiveProof.score + "/100", selfLiveProof.grade, selfLiveProof.passed + "/" + selfLiveProof.total, "prices:", selfLiveProof.pricesUsd);
  assert.equal(selfLiveProof.score, 100);

  const selfDeep = await auditX402Endpoint(base + "/api/v1/x402/deep-audit?url=https://example.com", { allowLocal: true });
  console.log("[SELF-AUDIT] /api/v1/x402/deep-audit:", selfDeep.score + "/100", selfDeep.grade, selfDeep.passed + "/" + selfDeep.total, "prices:", selfDeep.pricesUsd);
  assert.equal(selfDeep.score, 100);

  const selfBatch = await auditX402Endpoint(base + "/api/v1/x402/batch-audit", { allowLocal: true, method: "POST" });
  console.log("[SELF-AUDIT] /api/v1/x402/batch-audit:", selfBatch.score + "/100", selfBatch.grade, selfBatch.passed + "/" + selfBatch.total, "prices:", selfBatch.pricesUsd);
  assert.equal(selfBatch.score, 100);

  // Live audit against real mainnet x402 endpoint
  const liveAudit = await auditX402Endpoint("https://chain-intel-x402.netlify.app/api/v1/solana/priority-fee");
  console.log("[LIVE-AUDIT] chain-intel-x402:", liveAudit.score + "/100", liveAudit.grade, liveAudit.passed + "/" + liveAudit.total, "latencyMs:", liveAudit.latencyMs, "prices:", liveAudit.pricesUsd);
  assert.equal(liveAudit.ok, true);
  assert.equal(liveAudit.httpStatus, 402);

  // Live facilitator reachability check
  const facRes = await fetch("https://facilitator.payai.network/supported");
  console.log("[FACILITATOR] payai /supported HTTP", facRes.status);
  assert.equal(facRes.status, 200);

  console.log("\nALL VERIFICATION CHECKS PASSED.");
} finally {
  srv.close();
}
