// tools/gen-cartridge-lock.js — SHA256 lock-hash generation for all cartridges/* directories (H7, 05 §9, §11)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const CARTRIDGES_DIR = path.join(ROOT, 'cartridges');

function hashCartridges(baseDir = CARTRIDGES_DIR) {
  const result = {};
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) {
        const rel = path.relative(baseDir, full).replace(/\\/g, '/');
        const data = fs.readFileSync(full);
        result[rel] = crypto.createHash('sha256').update(data).digest('hex');
      }
    }
  };
  walk(baseDir);
  return result;
}

if (require.main === module) {
  const hashes = hashCartridges();
  const out = path.join(ROOT, 'cartridges.lock.json');
  fs.writeFileSync(out, JSON.stringify({ generatedAt: '2026-12-13', files: hashes }, null, 2) + '\n', 'utf8');
  console.log(`Recorded ${Object.keys(hashes).length} cartridge file hashes in cartridges.lock.json`);
}

module.exports = { hashCartridges };
