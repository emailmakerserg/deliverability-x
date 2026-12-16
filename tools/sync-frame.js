// tools/sync-frame.js — verifies canon-starter reference code against OOP canon code blocks (--check | --report)
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const CANON_DIR = process.env.CANON_DIR || '';

const CANON_FILES = [
  'app-frame-canon.md',
  'process-tree-ui-canon.md',
];

const MANAGED_FILES = [
  'frame/process-tree.js',
  'frame/ui-mirroring.js',
  'frame/observed.js',
  'frame/bridge.js',
  'frame/arcs.js',
  'frame/action-spec.js',
  'frame/signal.js',
  'frame/waiting.js',
  'transport/web-server.js',
  'world/real.js',
  'public/mirror.js',
];

function extractCodeBlocks(mdText) {
  const blocks = [];
  const re = /```js\r?\n([\s\S]*?)```/g;
  let match;
  while ((match = re.exec(mdText)) !== null) {
    const code = match[1];
    const firstLine = (code.split(/\r?\n/)[0] || '').trim();
    blocks.push({ firstLine, code });
  }
  return blocks;
}

function extractSymbols(code) {
  const symbols = new Set();
  for (const m of code.matchAll(/(?:^|\n)\s*(?:class|function|async function)\s+([A-Za-z_$][\w$]*)/g)) {
    symbols.add(m[1]);
  }
  for (const m of code.matchAll(/(?:^|\n)\s*const\s+([A-Z][A-Z0-9_]+)\s*=/g)) {
    symbols.add(m[1]);
  }
  return symbols;
}

function main() {
  const args = new Set(process.argv.slice(2));
  const checkOnly = args.has('--check') || !args.has('--report');

  if (!fs.existsSync(CANON_DIR)) {
    console.log(`[sync-frame] Canon directory not found (${CANON_DIR}) — check skipped (set CANON_DIR).`);
    process.exit(0);
  }

  const allCanonBlocks = [];
  for (const file of CANON_FILES) {
    const full = path.join(CANON_DIR, file);
    if (!fs.existsSync(full)) continue;
    const blocks = extractCodeBlocks(fs.readFileSync(full, 'utf8'));
    for (const b of blocks) allCanonBlocks.push({ source: file, ...b });
  }

  let ok = true;
  const canonSymbols = new Set();
  for (const b of allCanonBlocks) {
    for (const s of extractSymbols(b.code)) canonSymbols.add(s);
  }

  for (const rel of MANAGED_FILES) {
    const full = path.join(ROOT, rel);
    if (!fs.existsSync(full)) {
      console.error(`[sync-frame] MISSING required frame file: ${rel}`);
      ok = false;
      continue;
    }
    const localCode = fs.readFileSync(full, 'utf8');
    const localSymbols = extractSymbols(localCode);
    const matchingBlocks = allCanonBlocks.filter(b => b.firstLine.includes(rel));
    const missing = [];
    for (const b of matchingBlocks) {
      for (const sym of extractSymbols(b.code)) {
        if (!localSymbols.has(sym)) missing.push(`${sym} (from ${b.source})`);
      }
    }
    if (missing.length) {
      console.error(`[sync-frame] DRIFT in ${rel}: missing canon symbols: ${missing.join(', ')}`);
      ok = false;
    } else {
      console.log(`[sync-frame] OK ${rel} (${localSymbols.size} symbols, canon blocks: ${matchingBlocks.length})`);
    }
  }

  if (!ok && checkOnly) {
    console.error('[sync-frame] Check failed: update frame files or canons.');
    process.exit(1);
  }
  console.log(`[sync-frame] Checked frame files: ${MANAGED_FILES.length}, JS blocks in canons: ${allCanonBlocks.length}.`);
}

if (require.main === module) main();
module.exports = { extractCodeBlocks, extractSymbols, MANAGED_FILES };
