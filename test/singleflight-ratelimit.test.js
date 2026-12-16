// test/singleflight-ratelimit.test.js — domain lock: C49a SingleFlight coalesces parallel requests, C17a throttles floods
const test = require('node:test');
const assert = require('node:assert/strict');
const { shutdown } = require('../assembly');
const { buildTestSystem, fakeProbe } = require('./fakes');

test('C49a SingleFlight: 5 concurrent scans of the same domain trigger exactly 1 network pass on probe spy', async () => {
  let releaseGate;
  const gate = new Promise(resolve => { releaseGate = resolve; });
  let mxStarted = 0;

  const probe = fakeProbe({
    async onCall(method) {
      if (method === 'resolveMx') {
        mxStarted += 1;
        await gate;
      }
    },
  });

  const { system, ctx } = buildTestSystem({
    probe,
    declaration: { rateLimit: { windowMs: 60_000, maxRequests: 20 } },
  });

  try {
    const pending = [
      system.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx),
      system.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx),
      system.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx),
      system.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx),
      system.actions['Auditor.scanDomain'].call({ domain: 'healthy.example' }, ctx),
    ];

    // Let all 5 requests reach SingleFlightGate
    await new Promise(r => setImmediate(r));
    await new Promise(r => setImmediate(r));
    assert.equal(mxStarted, 1, 'resolveMx spy must be called exactly once while flight is in progress');

    releaseGate();
    const results = await Promise.all(pending);

    for (const r of results) {
      assert.equal(r.ok, true);
      assert.equal(r.receipt.kind, 'AuditCompleted');
      assert.equal(r.receipt.report.domain, 'healthy.example');
      assert.equal(r.receipt.report.grade, 'A+');
    }

    assert.equal(probe.calls.resolveMx.length, 1, 'resolveMx must execute exactly once across 5 parallel requests');
    assert.equal(probe.calls.checkStartTls.length, 1, 'checkStartTls must execute exactly once across 5 parallel requests');

    const sharedFlags = results.map(r => r.receipt.sharedFlight);
    assert.equal(sharedFlags.filter(Boolean).length, 4, '4 of 5 requests must be marked sharedFlight=true');
    assert.equal(sharedFlags.filter(x => !x).length, 1, '1 request is the flight leader (sharedFlight=false)');

    const stats = (await system.actions['Auditor.stats'].call({}, ctx)).receipt.stats;
    assert.equal(stats.singleFlight.executions, 1);
    assert.equal(stats.singleFlight.coalesced, 4);
  } finally {
    await shutdown(system);
  }
});

test('C17a SlidingWindowRateLimiter: rejects flood past limit and allows requests again after window expires', async () => {
  const { system, clock, ctx } = buildTestSystem({
    declaration: { rateLimit: { windowMs: 10_000, maxRequests: 3 } },
  });

  try {
    for (let i = 0; i < 3; i += 1) {
      const r = await system.actions['Auditor.scanDomain'].call({ domain: 'github.com' }, ctx);
      assert.equal(r.ok, true);
      assert.equal(r.receipt.kind, 'AuditCompleted');
    }

    // 4th request within the same 10-second window → RateLimited
    const blocked = await system.actions['Auditor.scanDomain'].call({ domain: 'github.com' }, ctx);
    assert.equal(blocked.ok, true);
    assert.equal(blocked.receipt.kind, 'RateLimited');
    assert.ok(blocked.receipt.retryAfterMs > 0);

    // Verify that the audit is recorded in rate_limited state
    const inspected = await system.actions['Auditor.inspect'].call({ auditId: blocked.receipt.auditId }, ctx);
    assert.equal(inspected.receipt.audit.state, 'rate_limited');

    // Advance fake clock by +10,001 ms → window cleared, requests pass again
    clock.advance(10_001);
    const afterWindow = await system.actions['Auditor.scanDomain'].call({ domain: 'github.com' }, ctx);
    assert.equal(afterWindow.ok, true);
    assert.equal(afterWindow.receipt.kind, 'AuditCompleted');
  } finally {
    await shutdown(system);
  }
});
