# DeliverabilityX

**Zero-Dependency Node.js 20+ Email Deliverability Auditor** (`MX`, recursive `SPF` per RFC 7208, `DMARC`, `DKIM`, `MTA-STS`, `BIMI`, live `SMTP STARTTLS`) with ready-to-paste DNS patch generation and a live `ProcessTree` SSE stream.

- **0 npm dependencies** — built entirely on native `node:dns/promises`, `node:net`, `node:tls`, and `node:http`.
- **Instant `demo-broken.example` preset** — demonstrates offline how the auditor catches 12/10 SPF lookups, duplicate SPF records, `+all`, `DMARC p=none`, and missing STARTTLS, and generates copy-paste DNS patches.
- **Production-grade engine under the hood:** `C41` parallel fan-out, `C49a` single-flight deduplication, `C17a` sliding-window rate limiter, `C03` concurrency pool, `C02` budgeted pipeline, and domain SSRF policy.

## Quick Start

Requires **Node.js 20+** (no `npm install` required).

```bash
node main.js
```

Open in your browser: `http://127.0.0.1:4420`

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `4420` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind address |
| `TELEMETRY_LOG` | `../telemetry.ndjson` | Path to append-only NDJSON click/scan log |
| `DNS_TIMEOUT_MS` | `3000` | DNS query timeout (ms) |
| `SMTP_TIMEOUT_MS` | `3200` | SMTP STARTTLS probe timeout on port 25 (ms) |
| `DATABASE_URL` | *(memory store)* | Optional PostgreSQL connection string for persistent history |
| `OPERATOR_TOKEN` | *(disabled)* | Optional Bearer token for authenticated mode |

## HTTP API

- `GET /healthz` — service health check
- `GET /api/doors` — passports for all public `ActionSpec` doors
- `POST /api/auditor/scanDomain` — `{ "domain": "github.com", "dkimSelector": "google" }`
- `POST /api/auditor/runPreset` — `{ "preset": "demo-broken.example" }` (`gmail.com` | `github.com` | `cloudflare.com` | `demo-broken.example`)
- `GET /api/auditor/inspect?auditId=A-1` — stored audit report
- `GET /api/auditor/listRecent?limit=10` — recent audits
- `GET /api/auditor/stats` — live `C17a` / `C49a` / `C03` engine stats
- `GET /api/mirror-auditor/live` — live `ProcessTree` SSE stream

## Tests (Mechanical Locks)

```bash
npm test
```

Full architecture specification: [BLUEPRINT.md](./BLUEPRINT.md).
