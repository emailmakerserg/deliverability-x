// test/chassis.test.js — locks for optional L4 chassis/ kit (05_app_composition.md: H2, H6, H7, store.scope)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { validateCartridges } = require('../chassis/compatibility');
const { scopeStore } = require('../chassis/store-scope');
const { hashCartridges } = require('../tools/gen-cartridge-lock');
const { memoryStore } = require('../world/store-memory');

const SAMPLE_MANIFESTS = [
  {
    name: 'alpha', frameApi: '1.x',
    provides: [{ name: 'Alpha.run' }],
    emits: [{ namespace: 'alpha', statuses: {} }],
    requires: [{ cap: 'clock', scarce: false }, { cap: 'pool', scarce: true }],
    owns: ['AlphaItem'], storage: { prefix: 'alpha', schemaVersion: 1 }, rights: ['alpha.write'],
  },
  {
    name: 'beta', frameApi: '1.x',
    provides: [{ name: 'Beta.run' }],
    emits: [{ namespace: 'beta', statuses: {} }],
    requires: [{ cap: 'clock', scarce: false }],
    owns: ['BetaItem'], storage: { prefix: 'beta', schemaVersion: 1 }, rights: ['beta.write'],
  },
];

test('chassis/compatibility: validates requires, frameApi, owns, storage.prefix, and scarce before startup (05 §4, §8)', () => {
  const ok = validateCartridges({
    manifests: SAMPLE_MANIFESTS, providedCaps: { clock: {}, pool: {} }, scarceOwners: { pool: 'chassis' }, frameApi: '1.0',
  });
  assert.equal(ok.ok, true);

  assert.equal(validateCartridges({
    manifests: SAMPLE_MANIFESTS, providedCaps: { clock: {} }, scarceOwners: { pool: 'chassis' }, frameApi: '1.0',
  }).ok, false);

  assert.equal(validateCartridges({
    manifests: [SAMPLE_MANIFESTS[0], { ...SAMPLE_MANIFESTS[1], frameApi: '2.x' }],
    providedCaps: { clock: {}, pool: {} }, scarceOwners: { pool: 'chassis' }, frameApi: '1.0',
  }).ok, false);

  assert.equal(validateCartridges({
    manifests: [SAMPLE_MANIFESTS[0], { ...SAMPLE_MANIFESTS[1], owns: ['AlphaItem'] }],
    providedCaps: { clock: {}, pool: {} }, scarceOwners: { pool: 'chassis' }, frameApi: '1.0',
  }).ok, false);

  assert.equal(validateCartridges({
    manifests: [SAMPLE_MANIFESTS[0], { ...SAMPLE_MANIFESTS[1], ownsScarce: ['pool'] }],
    providedCaps: { clock: {}, pool: {} }, scarceOwners: { pool: 'chassis' }, frameApi: '1.0',
  }).ok, false);
});

test('chassis/store-scope: isolates cartridge collections by prefix (05 §3)', async () => {
  const base = memoryStore();
  const sA = scopeStore(base, 'alpha');
  const sB = scopeStore(base, 'beta');
  await sA.saveRecord('jobs', { id: '1', v: 'A' });
  await sB.saveRecord('jobs', { id: '1', v: 'B' });
  assert.equal((await sA.listRecords('jobs'))[0].v, 'A');
  assert.equal((await sB.listRecords('jobs'))[0].v, 'B');
  assert.equal((await base.listRecords('alpha__jobs')).length, 1);
});

test('tools/gen-cartridge-lock: catches 1-byte edit inside cartridge directory (Fork Drift, 05 §9)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'canon-hash-lock-'));
  try {
    fs.writeFileSync(path.join(dir, 'mod.js'), 'module.exports = 1;\n');
    const h1 = hashCartridges(dir);
    assert.deepEqual(hashCartridges(dir), h1);
    fs.appendFileSync(path.join(dir, 'mod.js'), '// edit\n');
    assert.notDeepEqual(hashCartridges(dir), h1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
