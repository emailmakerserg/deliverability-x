// test/store.test.js — Lock #5: store-memory / store-pg storage contract (P45) and restart recovery
const test = require('node:test');
const assert = require('node:assert/strict');
const { memoryStore } = require('../world/store-memory');
const { pgStore } = require('../world/store-pg');
const { assemble, boot, serve, shutdown } = require('../assembly');
const { fakeClock, scriptedChance, fakeProbe, OPERATOR } = require('./fakes');

function fakePgPool() {
  const records = new Map();
  const settings = new Map();
  let txSnapshot = null;
  let initialized = false;
  let ended = false;
  return {
    get initialized() { return initialized; },
    get ended() { return ended; },
    async query(sql, params = []) {
      const n = sql.replace(/\s+/g, ' ').trim();
      if (/^BEGIN$/i.test(n)) {
        txSnapshot = {
          records: new Map([...records.entries()].map(([k, v]) => [k, JSON.parse(JSON.stringify(v))])),
          settings: new Map([...settings.entries()].map(([k, v]) => [k, JSON.parse(JSON.stringify(v))])),
        };
        return { rows: [] };
      }
      if (/^COMMIT$/i.test(n)) { txSnapshot = null; return { rows: [] }; }
      if (/^ROLLBACK$/i.test(n)) {
        if (txSnapshot) {
          records.clear(); for (const [k, v] of txSnapshot.records) records.set(k, v);
          settings.clear(); for (const [k, v] of txSnapshot.settings) settings.set(k, v);
          txSnapshot = null;
        }
        return { rows: [] };
      }
      if (/^CREATE TABLE IF NOT EXISTS records/i.test(n)) { initialized = true; return { rows: [] }; }
      if (/^INSERT INTO records/i.test(n)) {
        const [collection, id, , , snapJson] = params;
        records.set(`${collection}:${id}`, { collection, snapshot: JSON.parse(snapJson), updatedAt: Date.now() });
        return { rows: [] };
      }
      if (/^SELECT snapshot FROM records WHERE collection = \$1 AND id = \$2/i.test(n)) {
        const found = records.get(`${params[0]}:${params[1]}`);
        return { rows: found ? [{ snapshot: JSON.parse(JSON.stringify(found.snapshot)) }] : [] };
      }
      if (/^SELECT snapshot FROM records WHERE collection = \$1/i.test(n)) {
        const list = [...records.values()]
          .filter(r => r.collection === params[0])
          .map(r => ({ snapshot: JSON.parse(JSON.stringify(r.snapshot)) }));
        return { rows: list };
      }
      if (/^INSERT INTO settings/i.test(n)) {
        settings.set(params[0], JSON.parse(params[1]));
        return { rows: [] };
      }
      if (/^SELECT value FROM settings WHERE key = \$1/i.test(n)) {
        const found = settings.get(params[0]);
        return { rows: found !== undefined ? [{ value: JSON.parse(JSON.stringify(found)) }] : [] };
      }
      throw new Error(`Unexpected SQL: ${n}`);
    },
    async end() { ended = true; },
  };
}

async function assertStoreContract(store) {
  await store.init();
  assert.equal(await store.getRecord('audits', 'A-missing'), null);

  const rec = { id: 'A-1', domain: 'github.com', state: 'completed', version: 4, meta: { grade: 'A' } };
  await store.saveRecord('audits', rec);
  rec.meta.grade = 'MUTATED';
  const loaded = await store.getRecord('audits', 'A-1');
  assert.equal(loaded.meta.grade, 'A');

  await store.saveRecord('audits', { ...loaded, version: 5 });
  assert.equal((await store.getRecord('audits', 'A-1')).version, 5);

  await store.saveRecord('audits', { id: 'A-2', domain: 'gmail.com', state: 'completed', version: 4 });
  assert.deepEqual((await store.listRecords('audits')).map(r => r.id).sort(), ['A-1', 'A-2']);

  assert.equal(await store.getSetting('app.cfg'), null);
  await store.saveSetting('app.cfg', { limit: 10 });
  assert.deepEqual(await store.getSetting('app.cfg'), { limit: 10 });

  await store.withTransaction(async tx => {
    await tx.saveRecord('tx_test', { id: 'T-1', state: 'ok', version: 1 });
    await tx.saveSetting('tx.flag', { ok: true });
  });
  assert.equal((await store.getRecord('tx_test', 'T-1')).state, 'ok');
  assert.deepEqual(await store.getSetting('tx.flag'), { ok: true });

  await assert.rejects(async () => {
    await store.withTransaction(async tx => {
      await tx.saveRecord('tx_test', { id: 'T-2', state: 'bad', version: 1 });
      throw new Error('boom');
    });
  }, /boom/);
  assert.equal(await store.getRecord('tx_test', 'T-2'), null);

  await store.close();
}

test('storage contract: store-memory passes full contract (P45)', async () => {
  await assertStoreContract(memoryStore());
});

test('storage contract: store-pg passes contract over SQL pool (P45)', async () => {
  const pool = fakePgPool();
  await assertStoreContract(pgStore({ connectionString: 'postgres://local/test', pool }));
  assert.equal(pool.initialized, true);
  assert.equal(pool.ended, true);
});

test('storage contract: store-pg on live PostgreSQL (TEST_DATABASE_URL)', {
  skip: !process.env.TEST_DATABASE_URL,
}, async () => {
  await assertStoreContract(pgStore({ connectionString: process.env.TEST_DATABASE_URL }));
});

test('restore(): restores audit history from store without ID collision', async () => {
  const store = memoryStore();
  const makeSys = () => serve(boot(assemble({
    clock: fakeClock(),
    chance: scriptedChance(),
    probe: fakeProbe(),
    store,
  }, { port: 0 })));
  const ctx = { actor: OPERATOR };

  const s1 = await makeSys();
  try {
    await s1.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx);
    await s1.actions['Auditor.runPreset'].call({ preset: 'demo-broken.example' }, ctx);
  } finally {
    await shutdown(s1);
  }

  const s2 = await makeSys();
  try {
    const a1 = await s2.actions['Auditor.inspect'].call({ auditId: 'A-1' }, ctx);
    assert.equal(a1.receipt.kind, 'Audit');
    assert.equal(a1.receipt.audit.domain, 'healthy.example');
    assert.equal(a1.receipt.audit.report.grade, 'A+');

    const a2 = await s2.actions['Auditor.inspect'].call({ auditId: 'A-2' }, ctx);
    assert.equal(a2.receipt.kind, 'Audit');
    assert.equal(a2.receipt.audit.domain, 'demo-broken.example');

    const next = await s2.actions['Auditor.scanDomain'].call({ domain: 'github.com' }, ctx);
    assert.equal(next.receipt.auditId, 'A-3');
  } finally {
    await shutdown(s2);
  }
});
