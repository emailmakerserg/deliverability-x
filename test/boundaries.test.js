// test/boundaries.test.js — Lock #1: parameterized grep locks for ignorance boundaries (P9, P28, P30, P46)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');

// Single source of truth for project territories — update when adding/removing territories
const TERRITORIES = ['domains/auditor', 'domains/diagnostics'];
const TERRITORY_TOKENS = [...new Set(TERRITORIES.flatMap(t => [t, path.basename(t)]))];

function collectJs(dir) {
  const full = path.join(ROOT, dir);
  if (!fs.existsSync(full)) return [];
  const out = [];
  for (const entry of fs.readdirSync(full, { withFileTypes: true })) {
    const p = path.join(full, entry.name);
    if (entry.isDirectory()) out.push(...collectJs(path.relative(ROOT, p)));
    else if (entry.name.endsWith('.js')) out.push(p);
  }
  return out;
}

function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function assertClean(dir, forbiddenPatterns, label) {
  const hits = [];
  for (const file of collectJs(dir)) {
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    for (const pattern of forbiddenPatterns) {
      if (pattern.test(code)) hits.push(`${path.relative(ROOT, file)} violated ${pattern}`);
    }
  }
  assert.deepEqual(hits, [], `${label}: boundary violations found`);
}

test('frame/ has no knowledge of domains, transport, Date, or setTimeout', () => {
  const domainRe = new RegExp(`require\\(['"][^'"]*(${TERRITORY_TOKENS.join('|')})`, 'i');
  assertClean('frame', [
    domainRe,
    /require\(['"][^'"]*transport/,
    /\bnew Date\b|\bDate\.now\b|\bsetTimeout\b|\bsetInterval\b/,
  ], 'frame/');
});

test('territories have no knowledge of process-tree, transport, world/, Node network modules, Date, Math.random, process.env, or fetch', () => {
  for (const dir of TERRITORIES) {
    assert.ok(collectJs(dir).length > 0, `territory ${dir} must not be empty`);
    assertClean(dir, [
      /frame\/process-tree/,
      /require\(['"][^'"]*(transport|world)\//,
      /require\(['"]node:(dns|net|tls|http|https|fs|child_process)/,
      /\bnew Date\b|\bDate\.now\b|\bMath\.random\b|\bprocess\.env\b|\bfetch\(/,
    ], dir);
  }
});

test('territories do not directly import each other (P28)', () => {
  for (const dir of TERRITORIES) {
    const ownName = path.basename(dir);
    const others = TERRITORIES.filter(t => t !== dir).flatMap(t => [t, path.basename(t)]).filter(n => n !== ownName);
    if (!others.length) continue;
    const re = new RegExp(`require\\(['"][^'"]*(${others.join('|')})`);
    assertClean(dir, [re], `${dir} → sibling`);
  }
});

test('transport/ has no knowledge of domains or process-tree', () => {
  const re = new RegExp(`require\\(['"][^'"]*(${TERRITORY_TOKENS.join('|')}|frame\\/process-tree)`);
  assertClean('transport', [re], 'transport/');
});

test('world/ has no knowledge of domain territories', () => {
  const re = new RegExp(`require\\(['"][^'"]*(${TERRITORY_TOKENS.join('|')})`);
  assertClean('world', [re], 'world/');
});

test('components/ has no knowledge of domains, transport, world/, Date, or setTimeout', () => {
  const domainRe = new RegExp(`require\\(['"][^'"]*(${TERRITORY_TOKENS.join('|')})`, 'i');
  assertClean('components', [
    domainRe,
    /require\(['"][^'"]*(transport|world)\//,
    /\bnew Date\b|\bDate\.now\b|\bsetTimeout\b|\bsetInterval\b/,
  ], 'components/');
});

test('chassis/ has no knowledge of domains, transport, world/, Date, or setTimeout (P9, 05 §3)', () => {
  const domainRe = new RegExp(`require\\(['"][^'"]*(${TERRITORY_TOKENS.join('|')})`, 'i');
  assertClean('chassis', [
    domainRe,
    /require\(['"][^'"]*(transport|world)\//,
    /\bnew Date\b|\bDate\.now\b|\bsetTimeout\b|\bsetInterval\b/,
  ], 'chassis/');
});
