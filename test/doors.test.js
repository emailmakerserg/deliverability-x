// test/doors.test.js — Lock #3: automated contract run for ALL ActionSpec doors (P48, P36, P38)
const test = require('node:test');
const assert = require('node:assert/strict');
const { routesFrom } = require('../frame/action-spec');
const { shutdown } = require('../assembly');
const { buildTestSystem } = require('./fakes');

test('door auto-contract: every door enforces permissions (forbidden), non-object input, extra fields, oneOf, and internal hiding (P48)', async () => {
  const { system } = buildTestSystem();
  try {
    assert.ok(system.allActions.length >= 5, 'auditor and internal diagnostics doors must be registered');
    const allRights = [...new Set(system.allActions.map(s => s.permission))];
    const allCtx = { actor: { name: 'contract_tester', rights: allRights } };

    for (const spec of system.allActions) {
      // 1. Missing permission → forbidden
      const noRight = await spec.call({}, { actor: { name: 'guest', rights: [] } });
      assert.equal(noRight.ok, false, `${spec.name}: empty rights must deny access`);
      assert.equal(noRight.code, 'forbidden', `${spec.name}: expected code forbidden`);

      // 2. Non-object → bad_input
      const rawBad = await spec.call('not-an-object', allCtx);
      assert.equal(rawBad.ok, false);
      assert.equal(rawBad.code, 'bad_input', `${spec.name}: non-object input must return bad_input`);

      // 3. Unexpected extra field → bad_input
      const extra = await spec.call({ __unexpectedField__: 123 }, allCtx);
      assert.equal(extra.ok, false);
      assert.equal(extra.code, 'bad_input', `${spec.name}: unexpected field must return bad_input`);

      // 4. Invalid oneOf → bad_input
      for (const [field, rule] of Object.entries(spec.input || {})) {
        if (!Array.isArray(rule.oneOf)) continue;
        const badOneOf = await spec.call({ [field]: '__invalid_enum_value__' }, allCtx);
        assert.equal(badOneOf.ok, false);
        assert.equal(badOneOf.code, 'bad_input', `${spec.name}.${field}: invalid oneOf must return bad_input`);
      }
    }

    // 5. Internal doors (internal: true) are excluded from public HTTP routes (P48, MSI-4)
    const publicRoutes = routesFrom(system.allActions);
    const internals = system.allActions.filter(s => s.internal);
    assert.ok(internals.some(s => s.name === 'Diagnostics.evaluateReport'), 'Diagnostics.evaluateReport must be internal: true');
    for (const spec of internals) {
      assert.ok(
        !publicRoutes.some(r => r.passport.name === spec.name),
        `internal door ${spec.name} must not be exposed over HTTP`,
      );
    }
  } finally {
    await shutdown(system);
  }
});

test('Auditor & Diagnostics: coverage of declared output receipts (P48)', async () => {
  const { system, ctx } = buildTestSystem({ declaration: { rateLimit: { windowMs: 60_000, maxRequests: 2 } } });
  const seen = Object.fromEntries(system.allActions.map(s => [s.name, new Set()]));
  const callTracked = async (name, input, callCtx = ctx) => {
    const res = await system.actions[name].call(input, callCtx);
    const kind = res.ok ? res.receipt?.kind : (res.code === 'denied' ? 'Denied' : null);
    if (kind) seen[name].add(kind);
    return res;
  };
  try {
    // Auditor.inspect: NotFound
    const missing = await callTracked('Auditor.inspect', { auditId: 'A-999' });
    assert.equal(missing.ok, true);
    assert.equal(missing.receipt.kind, 'NotFound');

    // Auditor.scanDomain: Denied (SSRF) + AuditCompleted
    const ssrf = await callTracked('Auditor.scanDomain', { domain: '127.0.0.1' });
    assert.equal(ssrf.ok, false);
    assert.equal(ssrf.code, 'denied');

    const ok1 = await callTracked('Auditor.scanDomain', { domain: 'healthy.example' });
    assert.equal(ok1.ok, true);
    assert.equal(ok1.receipt.kind, 'AuditCompleted');
    assert.equal(ok1.receipt.report.grade, 'A+');

    // Auditor.inspect: Audit
    const found = await callTracked('Auditor.inspect', { auditId: ok1.receipt.auditId });
    assert.equal(found.ok, true);
    assert.equal(found.receipt.kind, 'Audit');
    assert.equal(found.receipt.audit.domain, 'healthy.example');

    // Auditor.runPreset: AuditCompleted
    const presetRes = await callTracked('Auditor.runPreset', { preset: 'demo-broken.example' });
    assert.equal(presetRes.ok, true);
    assert.equal(presetRes.receipt.kind, 'AuditCompleted');
    assert.equal(presetRes.receipt.report.grade, 'F');

    // Third scan within window (limit 2) → RateLimited
    const limited = await callTracked('Auditor.scanDomain', { domain: 'github.com' });
    assert.equal(limited.ok, true);
    assert.equal(limited.receipt.kind, 'RateLimited');

    // Auditor.listRecent + Auditor.stats
    const list = await callTracked('Auditor.listRecent', { limit: 10 });
    assert.equal(list.ok, true);
    assert.equal(list.receipt.items.length, 3);

    const stats = await callTracked('Auditor.stats', {});
    assert.equal(stats.ok, true);
    assert.equal(stats.receipt.stats.rateLimiter.totalRejected, 1);

    // Output receipt coverage lock for key doors
    for (const doorName of ['Auditor.inspect', 'Auditor.scanDomain', 'Auditor.listRecent', 'Auditor.stats']) {
      const spec = system.actions[doorName];
      const missingKinds = spec.output.filter(k => !seen[doorName].has(k));
      assert.deepEqual(missingKinds, [], `${doorName}: uncovered output receipts`);
    }
  } finally {
    await shutdown(system);
  }
});
