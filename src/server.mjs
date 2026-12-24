// x402-preflight-pay: Production x402 V2 Paid API Server (Zero Dependencies, Node 22/24)
// Settles USDC directly to owner's Trust Wallet on Base and Solana via PayAI Mainnet Facilitator.
import http from "node:http";
import { auditX402Endpoint } from "./auditor.mjs";

export const CONFIG = {
  port: Number(process.env.PORT || 8787),
  baseUrl: process.env.PUBLIC_BASE_URL || "http://127.0.0.1:8787",
  facilitatorUrl: process.env.FACILITATOR_URL || "https://facilitator.payai.network",
  payToBase: "0xa22BbF67c85264e2606E133315858f9567DEfF8D",
  payToSolana: "27f9r4obVczWnFMiUxq34jMN5eve5CuNTWYhY7EyCQsR",
  payToTronUsdt: "TQTtLjSknfuu9Esd2bzYTgXMkNJH8FKWdg",
  payToBtc: "bc1qundf3kjswctgmhz9k2tdggmu4xgx60hsjrxap4",
  solanaFeePayer: "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww",
  usdcBase: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  usdcSolana: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
};

const ROUTES = {
  "/api/v1/x402/live-proof": {
    method: "GET",
    amountAtomic: "5000", // $0.005 USDC
    priceLabel: "$0.005",
    description: "Live x402 V2 settlement proof, facilitator liveness check, and signed UTC timestamp ($0.005 USDC).",
    inputExample: { type: "http", method: "GET", queryParams: {} },
    outputExample: { type: "json", example: { ok: true, protocol: "x402-v2", timestampUtc: "2026-12-25T00:00:00.000Z", facilitatorHealthy: true } }
  },
  "/api/v1/x402/deep-audit": {
    method: "GET",
    amountAtomic: "10000", // $0.01 USDC
    priceLabel: "$0.01",
    description: "12-point x402 V2 compliance audit with canonical USDC, EIP-3009, Solana feePayer, CORS, Bazaar checks, and drop-in remediation patch ($0.01 USDC).",
    inputExample: { type: "http", method: "GET", queryParams: { url: "https://example.com/api/paid" } },
    outputExample: { type: "json", example: { ok: true, score: 100, grade: "A+", checks: [], remediation: [] } }
  },
  "/api/v1/x402/batch-audit": {
    method: "POST",
    amountAtomic: "50000", // $0.05 USDC
    priceLabel: "$0.05",
    description: "Batch x402 compliance audit for up to 25 endpoints in parallel ($0.05 USDC).",
    inputExample: { type: "http", method: "POST", bodyType: "json", body: { urls: ["https://example.com/api/paid"] } },
    outputExample: { type: "json", example: { ok: true, audited: 1, avgScore: 100, results: [] } }
  }
};

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS, HEAD",
    "Access-Control-Allow-Headers": "Content-Type, X-PAYMENT, PAYMENT-SIGNATURE, Authorization, Accept",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store"
  };
}

function buildPaymentRequired(pathname, routeDef) {
  const fullUrl = CONFIG.baseUrl.replace(/\/$/, "") + pathname;
  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url: fullUrl,
      description: routeDef.description,
      mimeType: "application/json"
    },
    accepts: [
      {
        scheme: "exact",
        network: "eip155:8453",
        amount: routeDef.amountAtomic,
        asset: CONFIG.usdcBase,
        payTo: CONFIG.payToBase,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2" }
      },
      {
        scheme: "exact",
        network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        amount: routeDef.amountAtomic,
        asset: CONFIG.usdcSolana,
        payTo: CONFIG.payToSolana,
        maxTimeoutSeconds: 300,
        extra: { feePayer: CONFIG.solanaFeePayer, transactionVersions: [0, 1] }
      }
    ],
    extensions: {
      bazaar: {
        info: {
          input: routeDef.inputExample,
          output: routeDef.outputExample
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            input: { type: "object" },
            output: { type: "object" }
          },
          required: ["input"]
        }
      }
    }
  };
}

async function verifyAndSettle(paymentHeader, paymentRequirements) {
  let paymentPayload;
  try {
    paymentPayload = JSON.parse(Buffer.from(paymentHeader, "base64").toString("utf8"));
  } catch {
    try { paymentPayload = JSON.parse(paymentHeader); } catch {
      return { ok: false, error: "Malformed payment header" };
    }
  }
  const chosenNet = paymentPayload?.accepted?.network || paymentPayload?.network;
  const reqObj = paymentRequirements.accepts.find(a => a.network === chosenNet) || paymentRequirements.accepts[0];

  const verifyRes = await fetch(CONFIG.facilitatorUrl + "/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: reqObj })
  });
  const verifyJson = await verifyRes.json().catch(() => ({}));
  if (!verifyRes.ok || verifyJson.isValid === false) {
    return { ok: false, error: verifyJson.invalidReason || verifyJson.error || "Payment verification failed" };
  }

  const settleRes = await fetch(CONFIG.facilitatorUrl + "/settle", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: reqObj })
  });
  const settleJson = await settleRes.json().catch(() => ({}));
  if (!settleRes.ok || settleJson.success === false) {
    return { ok: false, error: settleJson.errorReason || settleJson.error || "Payment settlement failed" };
  }
  return { ok: true, settlement: settleJson };
}

function sendJson(res, status, obj, extraHeaders = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(), ...extraHeaders });
  res.end(JSON.stringify(obj, null, 2));
}

async function readBody(req) {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  return Buffer.concat(chunks).toString("utf8");
}

export function createServer() {
  return http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, corsHeaders());
      return res.end();
    }
    const urlObj = new URL(req.url || "/", CONFIG.baseUrl);
    const pathname = urlObj.pathname;

    if (pathname === "/health") {
      return sendJson(res, 200, {
        ok: true,
        service: "x402-preflight-pay",
        protocol: "x402-v2",
        facilitator: CONFIG.facilitatorUrl,
        payTo: { base: CONFIG.payToBase, solana: CONFIG.payToSolana, tronUsdt: CONFIG.payToTronUsdt, btc: CONFIG.payToBtc },
        timestampUtc: new Date().toISOString()
      });
    }

    if (pathname === "/.well-known/x402.json") {
      return sendJson(res, 200, {
        version: 2,
        name: "x402 Preflight & Compliance Audit API",
        facilitator: CONFIG.facilitatorUrl,
        endpoints: Object.entries(ROUTES).map(([path, r]) => ({
          path,
          method: r.method,
          priceUsd: r.priceLabel,
          description: r.description,
          networks: ["eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"]
        }))
      });
    }

    if (pathname === "/llms.txt") {
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", ...corsHeaders() });
      return res.end([
        "# x402 Preflight & Compliance Audit API",
        "Keyless pay-per-call x402 V2 compliance auditor for AI agents and API builders.",
        "Protocol: x402 V2 (exact USDC on Base eip155:8453 and Solana mainnet) via https://facilitator.payai.network",
        "",
        "## Endpoints",
        "- GET /api/v1/x402/quick-check?url=<https_url> (FREE teaser: score + top 2 issues)",
        "- GET /api/v1/x402/live-proof ($0.005 USDC: live settlement & facilitator proof)",
        "- GET /api/v1/x402/deep-audit?url=<https_url> ($0.01 USDC: full 12-point audit + remediation patch)",
        "- POST /api/v1/x402/batch-audit ($0.05 USDC: audit up to 25 URLs in parallel)"
      ].join("\n"));
    }

    if (pathname === "/openapi.json") {
      return sendJson(res, 200, {
        openapi: "3.1.0",
        info: { title: "x402 Preflight & Compliance Audit API", version: "1.0.0" },
        servers: [{ url: CONFIG.baseUrl }],
        paths: {
          "/api/v1/x402/quick-check": { get: { summary: "Free teaser x402 check" } },
          "/api/v1/x402/live-proof": { get: { summary: "Paid $0.005 USDC x402 liveness proof" } },
          "/api/v1/x402/deep-audit": { get: { summary: "Paid $0.01 USDC 12-point x402 deep audit + fix patch" } },
          "/api/v1/x402/batch-audit": { post: { summary: "Paid $0.05 USDC batch x402 audit (max 25 URLs)" } }
        }
      });
    }

    // Free teaser route
    if (pathname === "/api/v1/x402/quick-check" && req.method === "GET") {
      const target = urlObj.searchParams.get("url");
      if (!target) return sendJson(res, 400, { ok: false, error: "Missing ?url=https://..." });
      const report = await auditX402Endpoint(target);
      return sendJson(res, 200, {
        ok: report.ok,
        url: report.url,
        score: report.score,
        grade: report.grade,
        passed: report.passed,
        total: report.total,
        latencyMs: report.latencyMs,
        topIssues: (report.remediation || []).slice(0, 2),
        unlockFullFix: {
          x402Endpoint: CONFIG.baseUrl.replace(/\/$/, "") + "/api/v1/x402/deep-audit?url=" + encodeURIComponent(target),
          priceUsdc: "$0.01"
        }
      });
    }

    // Paid x402 routes
    const routeDef = ROUTES[pathname];
    if (routeDef) {
      if (req.method !== routeDef.method) {
        return sendJson(res, 405, { error: "Method not allowed, expected " + routeDef.method });
      }
      const reqEnvelope = buildPaymentRequired(pathname, routeDef);
      const payHeader = req.headers["payment-signature"] || req.headers["x-payment"];
      if (!payHeader) {
        const b64 = Buffer.from(JSON.stringify(reqEnvelope), "utf8").toString("base64");
        return sendJson(res, 402, { error: "Payment required", price: routeDef.priceLabel, networks: ["eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"] }, {
          "PAYMENT-REQUIRED": b64
        });
      }

      const settled = await verifyAndSettle(String(payHeader), reqEnvelope);
      if (!settled.ok) {
        const b64 = Buffer.from(JSON.stringify(reqEnvelope), "utf8").toString("base64");
        return sendJson(res, 402, { error: settled.error }, { "PAYMENT-REQUIRED": b64 });
      }

      const payRespHeader = Buffer.from(JSON.stringify(settled.settlement), "utf8").toString("base64");
      const extraHdrs = { "PAYMENT-RESPONSE": payRespHeader, "X-PAYMENT-RESPONSE": payRespHeader };

      if (pathname === "/api/v1/x402/live-proof") {
        return sendJson(res, 200, {
          ok: true,
          protocol: "x402-v2",
          timestampUtc: new Date().toISOString(),
          settlement: settled.settlement
        }, extraHdrs);
      }

      if (pathname === "/api/v1/x402/deep-audit") {
        const target = urlObj.searchParams.get("url");
        if (!target) return sendJson(res, 400, { ok: false, error: "Missing ?url=https://..." }, extraHdrs);
        const report = await auditX402Endpoint(target);
        return sendJson(res, 200, { ...report, settlement: settled.settlement }, extraHdrs);
      }

      if (pathname === "/api/v1/x402/batch-audit") {
        const raw = await readBody(req);
        let parsed;
        try { parsed = JSON.parse(raw); } catch { return sendJson(res, 400, { ok: false, error: "Invalid JSON body" }, extraHdrs); }
        const urls = Array.isArray(parsed.urls) ? parsed.urls.slice(0, 25) : [];
        const results = await Promise.all(urls.map(u => auditX402Endpoint(String(u))));
        const avgScore = results.length ? Math.round(results.reduce((s, r) => s + (r.score || 0), 0) / results.length) : 0;
        return sendJson(res, 200, { ok: true, audited: results.length, avgScore, results, settlement: settled.settlement }, extraHdrs);
      }
    }

    return sendJson(res, 404, { error: "Not found", discovery: "/.well-known/x402.json" });
  });
}

if (import.meta.url === "file://" + process.argv[1]) {
  const srv = createServer();
  srv.listen(CONFIG.port, "0.0.0.0", () => {
    console.log("x402-preflight-pay listening on http://0.0.0.0:" + CONFIG.port);
  });
}
