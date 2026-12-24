# x402-preflight-pay

Zero-dependency **x402 V2 Endpoint Compliance Auditor**, browser preflight scanner, and PayAI-settled x402 V2 API server (Base & Solana USDC).

## Why
Live ecosystem telemetry shows over 66% of listed x402 endpoints are unreachable or serve malformed `PAYMENT-REQUIRED` headers, broken CAIP-2/USDC contracts, missing EIP-3009 `extra` fields, or missing CORS `Access-Control-Expose-Headers`.

## Quick Start (Free CLI — 12 Protocol Checks)
```bash
node src/cli.mjs https://chain-intel-x402.netlify.app/api/v1/solana/priority-fee
```

## Self-Host Paid x402 V2 Server (Base + Solana USDC via PayAI)
```bash
PUBLIC_BASE_URL=https://your-domain.example node src/server.mjs
```

### Endpoints
| Method | Path | Price | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/x402/quick-check?url=...` | Free | Teaser score + top 2 remediation items |
| `GET` | `/api/v1/x402/live-proof` | `$0.005 USDC` | Live x402 V2 settlement & facilitator liveness proof |
| `GET` | `/api/v1/x402/deep-audit?url=...` | `$0.010 USDC` | Full 12-point x402 V2 compliance audit + remediation patch |
| `POST` | `/api/v1/x402/batch-audit` | `$0.050 USDC` | Parallel batch audit for up to 25 endpoints |

### Discovery
- `GET /.well-known/x402.json`
- `GET /openapi.json`
- `GET /llms.txt`
- `GET /health`

## Verify Locally
```bash
npm test
```

## License
MIT
