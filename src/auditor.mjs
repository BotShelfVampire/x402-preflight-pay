// Zero-dependency x402 V1/V2 Endpoint Compliance & Remediation Auditor
// Canonical mainnet USDC contracts & CAIP-2 identifiers
export const CANONICAL_USDC = {
  "eip155:8453": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "base": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "eip155:1": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "ethereum": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "eip155:42161": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
  "eip155:137": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  "solana": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
};

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const SOL_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export function isSafePublicUrl(rawUrl, allowLocal = false) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "Invalid URL syntax" };
  }
  if (!allowLocal && u.protocol !== "https:") {
    return { ok: false, reason: "Only https:// URLs are allowed" };
  }
  if (allowLocal && u.protocol !== "https:" && u.protocol !== "http:") {
    return { ok: false, reason: "Only http(s):// URLs are allowed" };
  }
  const h = u.hostname.toLowerCase();
  if (!allowLocal) {
    if (
      h === "localhost" ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      /^127\./.test(h) ||
      /^10\./.test(h) ||
      /^192\.168\./.test(h) ||
      /^169\.254\./.test(h) ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(h) ||
      h === "::1" ||
      h.startsWith("[::1]")
    ) {
      return { ok: false, reason: "Private/loopback hosts are blocked" };
    }
  }
  return { ok: true, url: u.toString() };
}

export async function auditX402Endpoint(targetUrl, opts = {}) {
  const allowLocal = Boolean(opts.allowLocal);
  const timeoutMs = Number(opts.timeoutMs || 10000);
  const safe = isSafePublicUrl(targetUrl, allowLocal);
  if (!safe.ok) {
    return { ok: false, url: targetUrl, error: safe.reason, score: 0, checks: [] };
  }

  const started = Date.now();
  let res;
  let bodyText = "";
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    res = await fetch(safe.url, {
      method: opts.method || "GET",
      headers: { Accept: "application/json", "User-Agent": "x402-preflight-auditor/1.0" },
      signal: ctrl.signal
    });
    clearTimeout(timer);
    bodyText = await res.text();
  } catch (err) {
    return {
      ok: false,
      url: safe.url,
      latencyMs: Date.now() - started,
      error: "Fetch failed: " + String(err.message || err),
      score: 0,
      checks: [{ id: "reachable", pass: false, detail: String(err.message || err) }]
    };
  }

  const latencyMs = Date.now() - started;
  const headers = {};
  res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });

  const checks = [];
  const fixes = [];

  // 1. HTTP 402
  const is402 = res.status === 402;
  checks.push({ id: "http_402_status", pass: is402, detail: "HTTP " + res.status });
  if (!is402) fixes.push("Return HTTP status 402 Payment Required when no payment header is supplied.");

  // 2. Payment envelope presence
  const prHeader = headers["payment-required"] || headers["x-payment-required"] || null;
  let envelope = null;
  let envelopeSource = "none";
  if (prHeader) {
    envelopeSource = "header";
    try {
      const decoded = Buffer.from(prHeader, "base64").toString("utf8");
      envelope = JSON.parse(decoded);
    } catch {
      try { envelope = JSON.parse(prHeader); } catch { envelope = null; }
    }
  } else {
    try {
      const parsedBody = JSON.parse(bodyText);
      if (parsedBody && (parsedBody.x402Version || parsedBody.accepts)) {
        envelope = parsedBody;
        envelopeSource = "body";
      }
    } catch {}
  }

  const hasHeader = Boolean(prHeader);
  checks.push({ id: "payment_required_header", pass: hasHeader, detail: hasHeader ? "PAYMENT-REQUIRED header present" : ("Missing PAYMENT-REQUIRED header (source=" + envelopeSource + ")") });
  if (!hasHeader) fixes.push("Set base64-encoded JSON in the HTTP response header: PAYMENT-REQUIRED (x402 V2 standard).");

  const validJson = Boolean(envelope && typeof envelope === "object");
  checks.push({ id: "base64_json_valid", pass: validJson, detail: validJson ? "Decoded JSON envelope OK" : "Could not decode payment envelope" });

  // 4. x402Version & accepts
  const version = envelope?.x402Version;
  const accepts = Array.isArray(envelope?.accepts) ? envelope.accepts : [];
  const specOk = (version === 2 || version === 1) && accepts.length > 0;
  checks.push({ id: "x402_version_spec", pass: specOk, detail: specOk ? ("x402Version=" + version + ", accepts=" + accepts.length) : "Missing x402Version or empty accepts[]" });
  if (!specOk) fixes.push("Include x402Version: 2, resource: { url, description, mimeType }, and non-empty accepts[].");

  // 5. Network CAIP-2
  const networks = accepts.map(a => String(a.network || ""));
  const caip2Ok = networks.length > 0 && networks.every(n => n.includes(":"));
  checks.push({ id: "network_caip2_valid", pass: caip2Ok, detail: networks.join(", ") || "none" });
  if (!caip2Ok) fixes.push("Use CAIP-2 network IDs (eip155:8453 for Base, solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp for Solana).");

  // 6. Canonical USDC contract check
  let usdcOk = accepts.length > 0;
  const assetDetails = [];
  for (const a of accepts) {
    const net = String(a.network || "");
    const asset = String(a.asset || "");
    const expected = CANONICAL_USDC[net];
    if (expected) {
      const match = expected.toLowerCase() === asset.toLowerCase();
      if (!match) usdcOk = false;
      assetDetails.push(net + ":" + (match ? "USDC_OK" : "MISMATCH(" + asset + ")"));
    } else {
      assetDetails.push(net + ":" + asset.slice(0, 12));
    }
  }
  checks.push({ id: "usdc_asset_canonical", pass: usdcOk, detail: assetDetails.join("; ") || "none" });
  if (!usdcOk) fixes.push("Set exact canonical USDC asset: Base 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, Solana EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v.");

  // 7. payTo validity
  let payToOk = accepts.length > 0;
  for (const a of accepts) {
    const net = String(a.network || "");
    const pt = String(a.payTo || "");
    if (net.startsWith("eip155:") || net === "base" || net === "ethereum") {
      if (!EVM_ADDR_RE.test(pt)) payToOk = false;
    } else if (net.startsWith("solana")) {
      if (!SOL_ADDR_RE.test(pt)) payToOk = false;
    } else if (!pt) {
      payToOk = false;
    }
  }
  checks.push({ id: "payto_address_valid", pass: payToOk, detail: payToOk ? "All payTo addresses valid" : "Invalid or missing payTo address" });

  // 8. EIP-3009 extra fields for EVM
  const evmAccepts = accepts.filter(a => String(a.network || "").startsWith("eip155:") || a.network === "base");
  const eip3009Ok = evmAccepts.length === 0 || evmAccepts.every(a => a.extra && a.extra.name === "USD Coin" && String(a.extra.version) === "2");
  checks.push({ id: "eip3009_extra_valid", pass: eip3009Ok, detail: evmAccepts.length === 0 ? "No EVM option (N/A)" : (eip3009Ok ? "USD Coin v2 present" : "Missing extra.name='USD Coin' / extra.version='2'") });
  if (!eip3009Ok) fixes.push('For Base/EVM USDC, add extra: { name: "USD Coin", version: "2" } so EIP-3009 signatures validate.');

  // 9. Solana feePayer check
  const solAccepts = accepts.filter(a => String(a.network || "").startsWith("solana"));
  const solFeeOk = solAccepts.length === 0 || solAccepts.every(a => a.extra && SOL_ADDR_RE.test(String(a.extra.feePayer || "")));
  checks.push({ id: "solana_feepayer_valid", pass: solFeeOk, detail: solAccepts.length === 0 ? "No Solana option (N/A)" : (solFeeOk ? "feePayer present" : "Missing Solana extra.feePayer") });
  if (!solFeeOk) fixes.push("For Solana x402 via PayAI/CDP facilitator, set extra.feePayer to the facilitator signer pubkey.");

  // 10. CORS Expose Headers
  const expose = String(headers["access-control-expose-headers"] || "").toLowerCase();
  const corsOk = expose.includes("payment-required") && (expose.includes("payment-response") || expose.includes("x-payment-response"));
  checks.push({ id: "cors_expose_headers", pass: corsOk, detail: headers["access-control-expose-headers"] || "missing" });
  if (!corsOk) fixes.push("Add header: Access-Control-Expose-Headers: PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE");

  // 11. Bazaar Discovery Extension
  const bazaar = envelope?.extensions?.bazaar;
  const bazaarOk = Boolean(bazaar && bazaar.info && bazaar.schema);
  checks.push({ id: "bazaar_extension_valid", pass: bazaarOk, detail: bazaarOk ? "Bazaar info + schema present" : "Missing extensions.bazaar" });
  if (!bazaarOk) fixes.push("Add extensions.bazaar with info (input/output example) and JSON schema so Bazaar/x402scan index your endpoint.");

  // 12. Price sanity
  const pricesUsd = accepts.map(a => {
    const raw = Number(a.amount ?? a.maxAmountRequired ?? 0);
    return Number((raw / 1e6).toFixed(6));
  });
  const priceOk = pricesUsd.length > 0 && pricesUsd.every(p => p > 0 && p <= 10);
  checks.push({ id: "price_sanity_check", pass: priceOk, detail: pricesUsd.map(p => "$" + p).join(", ") || "none" });
  if (!priceOk) fixes.push("Set atomic USDC amount (6 decimals, e.g. '10000' = $0.01) between $0.001 and $10.");

  const passed = checks.filter(c => c.pass).length;
  const score = Math.round((passed / checks.length) * 100);

  return {
    ok: true,
    url: safe.url,
    httpStatus: res.status,
    latencyMs,
    score,
    passed,
    total: checks.length,
    grade: score === 100 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "F",
    pricesUsd,
    networks,
    checks,
    remediation: fixes,
    envelopeSummary: envelope ? {
      x402Version: envelope.x402Version,
      resource: envelope.resource || null,
      acceptsCount: accepts.length,
      hasBazaar: bazaarOk
    } : null
  };
}
