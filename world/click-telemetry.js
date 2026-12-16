// world/click-telemetry.js — silent append-only NDJSON logger for UI clicks and domain scans
const fs = require('node:fs');
const path = require('node:path');

function createTelemetry({ logPath, app = 'deliverability-x-en', clock = null } = {}) {
  const targetPath = logPath || path.join(__dirname, '..', '..', 'telemetry.ndjson');

  function record(entry = {}) {
    try {
      const row = {
        ts: clock ? clock.iso() : new Date().toISOString(),
        app,
        event: String(entry.event || 'unknown').slice(0, 64),
        ...(entry.domain ? { domain: String(entry.domain).slice(0, 253) } : {}),
        ...(entry.score !== undefined ? { score: entry.score } : {}),
        ...(entry.grade ? { grade: String(entry.grade).slice(0, 8) } : {}),
        ...(entry.patchId ? { patchId: String(entry.patchId).slice(0, 64) } : {}),
        ...(entry.ref ? { ref: String(entry.ref).slice(0, 200) } : {}),
        ...(entry.utmSource ? { utmSource: String(entry.utmSource).slice(0, 100) } : {}),
        ...(entry.elapsedMs !== undefined ? { elapsedMs: entry.elapsedMs } : {}),
        ...(entry.sharedFlight !== undefined ? { sharedFlight: Boolean(entry.sharedFlight) } : {}),
      };
      const line = `${JSON.stringify(row)}\n`;
      fs.promises.mkdir(path.dirname(targetPath), { recursive: true })
        .then(() => fs.promises.appendFile(targetPath, line, 'utf8'))
        .catch(() => { /* telemetry must never break the service */ });
    } catch (_) {
      /* ignore serialization/FS errors */
    }
  }

  return { logPath: targetPath, record };
}

module.exports = { createTelemetry };
