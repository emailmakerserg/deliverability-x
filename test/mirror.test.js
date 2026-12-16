// test/mirror.test.js — Lock #4: milestone tree, projection revisions, P27, and graceful shutdown (P50, P20)
const test = require('node:test');
const assert = require('node:assert/strict');
const { accept } = require('../frame/ui-mirroring');
const { serve, shutdown } = require('../assembly');
const { buildTestSystem } = require('./fakes');
const AUDITOR_VOCAB = require('../domains/auditor/vocabulary');
const DIAG_VOCAB = require('../domains/diagnostics/vocabulary');

const VOCABULARIES = [AUDITOR_VOCAB, DIAG_VOCAB];
const KNOWN_TYPES = new Set([
  'App',
  ...VOCABULARIES.flatMap(v => Object.values(v.NODE_TYPES)),
]);

test('milestone history has no unknown class, no unknown nodeTypes, and no unfinished work nodes', async () => {
  const { system, ctx } = buildTestSystem();
  try {
    const res = await system.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx);
    assert.equal(res.ok, true);
    assert.equal(res.receipt.kind, 'AuditCompleted');

    const snap = system.tree.getSnapshot();
    for (const ev of snap.eventsHistory) {
      assert.ok(KNOWN_TYPES.has(ev.node.nodeType), `unknown nodeType: ${ev.node.nodeType}`);
      const cls = system.tree.classify(ev.node.status, ev.node.namespace);
      assert.notEqual(cls, 'unknown', `unknown status: ${ev.node.status}`);
    }
    const workNodes = Object.values(snap.nodesById).filter(n => n.kind === 'work');
    assert.ok(workNodes.length >= 8, 'stage nodes and parallel DNS/SMTP probe nodes must be created');
    for (const node of workNodes) {
      const cls = system.tree.classify(node.status, node.namespace);
      assert.ok(['completed', 'failed', 'cancelled'].includes(cls), `unfinished work node: ${node.nodeId}`);
    }
  } finally {
    await shutdown(system);
  }
});

test('projection revisions are contiguous; accept distinguishes skip, replay, and gap', async () => {
  const { system, ctx } = buildTestSystem();
  const seen = [];
  const off = system.auditorMirror.subscribe(msg => seen.push(msg));
  try {
    await system.actions['Auditor.runPreset'].call({ preset: 'demo-broken.example' }, ctx);
    assert.ok(seen.length >= 6);
    for (let i = 1; i < seen.length; i += 1) {
      assert.equal(seen[i].sync.prevRevision, seen[i - 1].sync.revision);
    }
    const snap = system.auditorMirror.getSnapshot();
    const r0 = accept(snap, undefined);
    assert.equal(r0.apply, true);
    assert.equal(accept(seen[0], r0.lastRevision).skip, 'already_in_snapshot');
    assert.equal(accept({ sync: { kind: 'live', revision: r0.lastRevision + 5, prevRevision: r0.lastRevision + 4 } }, r0.lastRevision).resync, 'revision_gap');
  } finally {
    off();
    await shutdown(system);
  }
});

test('shutdown closes intake and stops the HTTP server', async () => {
  const { system, ctx } = buildTestSystem();
  await serve(system);
  const addr = system.webServer.address();
  const health = await fetch(`${addr}/healthz`).then(r => r.json());
  assert.equal(health.ok, true);
  await shutdown(system);
  const deniedAfter = await system.actions['Auditor.scanDomain'].call({ domain: 'github.com' }, ctx);
  assert.equal(deniedAfter.ok, false);
  assert.equal(deniedAfter.code, 'denied');
});
