# BLUEPRINT — DeliverabilityX (`#09 S09`)

Zero-dependency Node.js 20+ (CommonJS) email deliverability auditor (`MX`, recursive `SPF` per RFC 7208, `DMARC`, auto-probing 8+ `DKIM` selectors, `MTA-STS`, `BIMI`, live `SMTP STARTTLS` + TLS certificate inspection) with copy-paste DNS patch generation and a live `ProcessTree` SSE stream.

Built on **canon-starter v0.3.0** with mechanical locks for territory boundaries, entity state machines, doors, and UI projections.

---

## 1. Territory Map & Ignorance Boundaries

| Layer / Directory | Role | Forbidden Dependencies (enforced by `test/boundaries.test.js`) |
|---|---|---|
| `domains/auditor/` | Audit orchestration, L0 domain policy (`DomainNamePolicy`), `DomainAudit` state machine, recursive `walkSpf`, `C02`/`C03`/`C17a`/`C41`/`C49a` composition | No `node:dns`/`net`/`tls`/`http`/`fs`, `Date.now`, `new Date`, `Math.random`, `process.env`, `fetch`, `world/`, `transport/`, `frame/process-tree`, or direct imports from `diagnostics` |
| `domains/diagnostics/` | 100% pure L0/L2 scoring territory (0–100, `A+..F`), SPF/DMARC/DKIM parsers, and copy-paste DNS patch generator | No I/O; same strict prohibitions as `auditor` |
| `world/dns-probe.js` | Single network capability: native `node:dns/promises`, `node:net`, `node:tls` + built-in deterministic `demo-broken.example` preset | Zero knowledge of domain territories |
| `world/click-telemetry.js` | Silent append-only NDJSON logger for UI clicks and scans (`TELEMETRY_LOG`) | Zero knowledge of domain territories |
| `assembly.js` | Composition root: `ProcessTree`, `UiMirroring`, `scopeStore`, wiring internal door `Diagnostics.evaluateReport` → `Auditor`, `WebServer` | Does not read `process.env` |
| `main.js` | Single place reading `process.env` (`PORT=4420`, `HOST=127.0.0.1`, `TELEMETRY_LOG`, `DATABASE_URL`, `OPERATOR_TOKEN`, `SEED`) | — |
| `public/` | Dark engineering UI (`index.html`, `app.css`, `app.js`) + unmodified `MirrorKit` (`mirror.js`, `skins.js`, `kits.js`, `kits.css`) | Zero CDN / external deps |

---

## 2. Canon Drop-In Components in Action

1. **`C17a SlidingWindowRateLimiter`** (`components/C17a.js`) — protects public VPS deployments from floods using a sliding window (`30 req / 60s` by default, driven by `clock.nowMs()`). On overflow, transitions `DomainAudit` to terminal state `rate_limited` and returns a `RateLimited` receipt with `retryAfterMs`.
2. **`C49a SingleFlightGate`** (`components/C49a.js`) — concurrent checks for the same `(domain, dkimSelector)` share a **single** network `probe` pass; subsequent callers receive the same flight result with `sharedFlight: true`.
3. **`C03 ConcurrencyPool`** (`components/C03.js`) — bounds concurrent outbound DNS/SMTP sockets (`poolSize: 8`) with shutdown signal cancellation support.
4. **`C41 FaultTolerantFanOutAggregator`** (`components/C41.js`) — runs independent probes in parallel (`mx`, `spf`, `dmarc`, `dkim` across 8+ selectors, `mtaSts`, `bimi`) with fault isolation and child `DnsProbe` nodes in `ProcessTree`.
5. **`C02 BudgetedStagePipeline`** (`components/C02.js`) — drives each audit through `probe_singleflight` → `diagnostics_scoring` under a shared time budget (`12,000 ms`) with graceful shutdown support.

---

## 3. `DomainAudit` Entity State Machine (`domains/auditor/audit-entity.js`)

States:
- Live: `queued` (`idle`), `probing` (`running`), `scoring` (`running`)
- Terminal: `completed`, `failed`, `rate_limited` (`failed`), `cancelled`

Declarative `ARCS` transitions:
- `queued` —(`beginProbe`)→ `probing` —(`probeFinished`)→ `scoring` —(`complete`)→ `completed`
- `queued` —(`rateLimit`)→ `rate_limited`
- `queued | probing | scoring` —(`fail`)→ `failed`
- `queued | probing | scoring` —(`cancel`)→ `cancelled`

Verified by `test/arcs.test.js`: `orderProblems === []`, `deadEnds === []`, no non-terminal state classified as terminal in `ProcessTree` (P27), and 100% arc graph coverage.

---

## 4. `ActionSpec` Doors & HTTP Contract

| Door | Method & Path | Visibility | Permission | `output` Receipts |
|---|---|---|---|---|
| `Auditor.scanDomain` | `POST /api/auditor/scanDomain` | Public HTTP | `auditor.scan` | `AuditCompleted`, `RateLimited`, `Denied` |
| `Auditor.runPreset` | `POST /api/auditor/runPreset` | Public HTTP | `auditor.scan` | `AuditCompleted`, `RateLimited`, `Denied` |
| `Auditor.inspect` | `GET /api/auditor/inspect` | Public HTTP | `auditor.read` | `Audit`, `NotFound` |
| `Auditor.listRecent` | `GET /api/auditor/listRecent` | Public HTTP | `auditor.read` | `AuditList` |
| `Auditor.stats` | `GET /api/auditor/stats` | Public HTTP | `auditor.read` | `EngineStats` |
| `Diagnostics.evaluateReport` | — *(hidden from HTTP, MSI-4)* | `internal: true` | `diagnostics.evaluate` | `ReportEvaluated`, `Denied` |

Additional endpoints:
- `GET /healthz` — liveness probe
- `GET /api/doors` — passports for all public doors
- `GET /api/mirror-auditor` and `GET /api/mirror-auditor/live` — snapshot and SSE stream of the `auditor` territory `ProcessTree`
- `POST /api/telemetry` — non-blocking UI event logging (patch copies, navigation) to NDJSON

---

## 5. Scoring Model (0–100) & DNS Patches

| Component | Max Score | Key Checks |
|---|---|---|
| **MX** | 15 | MX presence, backup host, provider auto-detection (Google Workspace, Microsoft 365, Yandex 360, Cloudflare, Fastmail, Proton, Mail.ru) |
| **SPF (RFC 7208)** | 25 | Recursive count of `include:/a/mx/ptr/exists/redirect` (`> 8` warn, `> 10` critical PermError), duplicate `v=spf1` records, `+all` / `?all`, include loops, `voidLookups > 2` |
| **DMARC (RFC 7489)** | 25 | `p=reject` / `quarantine` / `none`, `pct`, `rua=`, `sp=`, `adkim`/`aspf`, duplicate records and tag syntax |
| **DKIM** | 15 | 8 popular selectors (`google`, `selector1`, `selector2`, `default`, `mail`, `dkim`, `s1`, `yandex`) + optional custom selector; RSA/Ed25519 key strength assessment |
| **SMTP STARTTLS** | 10 | Live connection to port 25 of primary MX (3.2 s timeout): `220` → `EHLO` → `STARTTLS` → TLS handshake and certificate inspection. When port 25 is blocked by VPS/ISP firewall, returns `port25_blocked_or_timeout` (neutral 8/10 without false failure) |
| **MTA-STS** | 5 | Presence of `v=STSv1` at `_mta-sts.<domain>` |
| **BIMI** | 5 | Presence of `v=BIMI1` at `default._bimi.<domain>` |

Grades: `95–100 → A+`, `85–94 → A`, `75–84 → B`, `60–74 → C`, `40–59 → D`, `0–39 → F`.

The patch generator (`domains/diagnostics/patch-generator.js`) produces concrete TXT records for the domain (DMARC with staged `pct=25` rollout, fixed SPF removing `+all`/duplicates and highlighting the heaviest `include:` branches, provider-tailored DKIM checklist, MTA-STS, and BIMI).

---

## 6. Mechanical Locks (`npm test`)

1. `test/boundaries.test.js` — Lock #1: territory isolation, banning network modules/clocks/env inside domains, and banning direct sibling imports.
2. `test/arcs.test.js` — Lock #2: arc ordering, liveness (`deadEnds`), `ProcessTree` status classification (P27), and 100% `DomainAudit` arc coverage.
3. `test/doors.test.js` — Lock #3: automated contract suite for all doors (`forbidden`, `bad_input`, `oneOf`, `internal: true` hiding) and `output` receipt coverage.
4. `test/mirror.test.js` — Lock #4: `ProcessTree` integrity, zero dangling work nodes, SSE revision continuity, and graceful `shutdown`.
5. `test/store.test.js` — Lock #5: `store-memory` and `store-pg` contract + collision-free ID `restore()`.
6. `test/mirror-ui.test.js` — Lock #6: `MirrorKit`, `MirrorKits`, `MirrorSkins`, and XSS escaping.
7. `test/frame-primitives.test.js` & `test/chassis.test.js` — frame primitives and `chassis/`.
8. `test/spf-dmarc-scoring.test.js` — domain lock for RFC 7208 (10 lookups, loops, `+all`), DMARC `p=none`, `port25_blocked_or_timeout` neutrality, and patch generation.
9. `test/singleflight-ratelimit.test.js` — domain lock for `C49a` (5 concurrent requests → 1 `probe` call) and `C17a` (flood cutoff and post-window recovery).
10. `test/ssrf-policy.test.js` — domain lock for `DomainNamePolicy` (blocking `localhost`, IPv4/IPv6, internal zones, and injections before touching `probe`).
