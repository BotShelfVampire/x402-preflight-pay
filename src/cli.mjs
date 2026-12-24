#!/usr/bin/env node
import { auditX402Endpoint } from "./auditor.mjs";

const url = process.argv[2];
if (!url) {
  console.error("Usage: node src/cli.mjs <https://your-x402-endpoint>");
  process.exit(1);
}
const result = await auditX402Endpoint(url);
console.log(JSON.stringify(result, null, 2));
if (!result.ok || result.score < 100) process.exit(2);
