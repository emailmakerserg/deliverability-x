// test/arcs.test.js — Lock #2: arc automata (P49) + automatic ProcessTree terminal status check (P27)
const test = require('node:test');
const assert = require('node:assert/strict');
const { orderProblems, deadEnds, hasDeadEnd, arc, derive, ELSE } = require('../frame/arcs');
const { ProcessTree } = require('../frame/process-tree');
const AUDIT_ENTITY = require('../domains/auditor/audit-entity');
const AUDITOR_VOCAB = require('../domains/auditor/vocabulary');

const AUTOMATA = [
  { name: 'DomainAudit', mod: AUDIT_ENTITY, vocab: AUDITOR_VOCAB },
];

test('orderProblems and deadEnds (liveness) are empty for all entity automata (P49)', () => {
  for (const { name, mod } of AUTOMATA) {
    assert.deepEqual(orderProblems(mod.AUTOMATON), [], `${name}: arc ordering problems found`);
    assert.deepEqual(deadEnds(mod.AUTOMATON), [], `${name}: silent dead ends found (liveness)`);
    assert.equal(hasDeadEnd(mod.AUTOMATON), false);
  }
  // Fault-injection check: an a <-> b cycle without a terminal exit is caught by deadEnds
  const trap = derive([
    arc('to_b', 'go', ['a'], ELSE, 'b', 'B'),
    arc('to_a', 'back', ['b'], ELSE, 'a', 'A'),
    arc('done', 'ok', ['c'], ELSE, 'end', 'End'),
  ]);
  assert.deepEqual(deadEnds(trap).sort(), ['a', 'b']);
  assert.equal(hasDeadEnd(trap), true);
});

test('P27: no non-terminal automaton state is classified as completed/cancelled/failed in ProcessTree', () => {
  const TERMINAL_CLASSES = new Set(['completed', 'cancelled', 'failed']);
  const tree = new ProcessTree({ now: () => '2026-01-01T00:00:00.000Z' });
  for (const { name, mod, vocab } of AUTOMATA) {
    tree.declareStatuses(vocab.STATUSES, vocab.NAMESPACE);
    const terminal = new Set(mod.AUTOMATON.terminal);
    for (const state of mod.AUTOMATON.states) {
      const cls = tree.classify(state, vocab.NAMESPACE);
      assert.notEqual(cls, 'unknown', `${name}: state "${state}" is not declared in STATUSES`);
      if (!terminal.has(state)) {
        assert.ok(
          !TERMINAL_CLASSES.has(cls),
          `${name}: non-terminal state "${state}" is classified as "${cls}" — ProcessTree will reject transitions out of it (P27)`,
        );
      }
    }
  }
});

test('DomainAudit: every declared arc is reachable and isomorphic to the transition table', () => {
  const hit = new Set();
  const track = (entity, input, facts) => {
    const from = entity.state;
    const step = entity.apply(input, facts);
    const decl = AUDIT_ENTITY.AUTOMATON.graph.find(g => g.arc === step.arc && g.from === from && g.to === step.to);
    assert.ok(decl, `step ${step.arc}: ${from}→${step.to} missing from graph`);
    hit.add(`${step.arc}@${from}`);
    return step;
  };

  // Happy path: queued → probing → scoring → completed
  let a = new AUDIT_ENTITY.DomainAudit('A-1', { domain: 'github.com' });
  track(a, 'beginProbe', { startedAt: '2026-01-01T00:00:00Z' });
  track(a, 'probeFinished', { sharedFlight: false });
  track(a, 'complete', { report: { score: 95, grade: 'A+' }, elapsedMs: 40 });
  assert.equal(a.isClosed(), true);

  // rate_limited from queued
  a = new AUDIT_ENTITY.DomainAudit('A-2', { domain: 'github.com' });
  track(a, 'rateLimit', { reason: 'limit' });
  assert.equal(a.isClosed(), true);

  // fail from all live states
  a = new AUDIT_ENTITY.DomainAudit('A-3', { domain: 'github.com' }); track(a, 'fail', { error: 'e1' });
  a = new AUDIT_ENTITY.DomainAudit('A-4', { domain: 'github.com' }); track(a, 'beginProbe'); track(a, 'fail', { error: 'e2' });
  a = new AUDIT_ENTITY.DomainAudit('A-5', { domain: 'github.com' }); track(a, 'beginProbe'); track(a, 'probeFinished'); track(a, 'fail', { error: 'e3' });

  // cancel from all live states
  a = new AUDIT_ENTITY.DomainAudit('A-6', { domain: 'github.com' }); track(a, 'cancel');
  a = new AUDIT_ENTITY.DomainAudit('A-7', { domain: 'github.com' }); track(a, 'beginProbe'); track(a, 'cancel');
  a = new AUDIT_ENTITY.DomainAudit('A-8', { domain: 'github.com' }); track(a, 'beginProbe'); track(a, 'probeFinished'); track(a, 'cancel');

  for (const g of AUDIT_ENTITY.AUTOMATON.graph) {
    assert.ok(hit.has(`${g.arc}@${g.from}`), `uncovered DomainAudit arc: ${g.arc} from ${g.from}`);
  }
});
