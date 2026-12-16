// test/spf-dmarc-scoring.test.js — domain lock: RFC 7208 (10 SPF lookups), +all, DMARC p=none, patches, and scoring
const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateProbeBundle } = require('../domains/diagnostics');
const { walkSpf } = require('../domains/auditor/spf-walker');
const { shutdown } = require('../assembly');
const { buildTestSystem, fakeProbe, STRONG_RSA_PUB } = require('./fakes');

test('SPF walker: counts recursive DNS lookups per RFC 7208, ignores ip4/ip6, and detects loops', async () => {
  const zones = {
    'chain.example': ['v=spf1 include:_a.chain.example include:_b.chain.example ip4:198.51.100.1 ip6:2001:db8::/32 mx ~all'],
    '_a.chain.example': ['v=spf1 include:_c.chain.example a -all'],
    '_b.chain.example': ['v=spf1 include:_c.chain.example ~all'],
    '_c.chain.example': ['v=spf1 include:chain.example ip4:203.0.113.5 -all'], // backward loop!
  };
  const res = await walkSpf('chain.example', async h => ({ records: zones[h] || [] }));
  // chain: 2 include + mx = 3; _a: 1 include + a = 2; _c (from _a): 1 include (loop) = 1; _b: 1 include = 1; _c (from _b): 1 include (loop) = 1 => 8
  assert.equal(res.lookupCount, 8);
  assert.equal(res.allQualifier, '~all');
  assert.ok(res.loops.length >= 1, 'cyclic include must be recorded');
});

test('SPF > 10 lookups + duplicate SPF + +all + DMARC p=none: low F grade and ready copy-paste DNS patches', async () => {
  const { system, ctx } = buildTestSystem();
  try {
    const res = await system.actions['Auditor.runPreset'].call({ preset: 'demo-broken.example' }, ctx);
    assert.equal(res.ok, true);
    const { report } = res.receipt;

    assert.equal(report.domain, 'demo-broken.example');
    assert.equal(report.grade, 'F');
    assert.ok(report.score < 35, `expected critically low score, got ${report.score}`);

    // SPF: 12 / 10 lookups, 2 records, +all
    assert.equal(report.checks.spf.lookupCount, 12);
    assert.equal(report.checks.spf.recordCount, 2);
    assert.equal(report.checks.spf.allQualifier, '+all');
    assert.equal(report.checks.spf.status, 'fail');
    const spfCodes = report.checks.spf.issues.map(i => i.code);
    assert.ok(spfCodes.includes('spf_lookup_limit_exceeded'));
    assert.ok(spfCodes.includes('spf_multiple_records'));
    assert.ok(spfCodes.includes('spf_plus_all'));

    // DMARC: p=none and missing rua
    assert.equal(report.checks.dmarc.policy, 'none');
    const dmarcCodes = report.checks.dmarc.issues.map(i => i.code);
    assert.ok(dmarcCodes.includes('dmarc_policy_none'));
    assert.ok(dmarcCodes.includes('dmarc_missing_rua'));

    // Ready copy-paste DNS patch generation
    const dmarcPatch = report.patches.find(p => p.category === 'DMARC');
    assert.ok(dmarcPatch, 'DMARC patch must be generated');
    assert.equal(dmarcPatch.host, '_dmarc.demo-broken.example');
    assert.equal(dmarcPatch.recordType, 'TXT');
    assert.match(dmarcPatch.value, /v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@demo-broken\.example/);
    assert.ok(dmarcPatch.steps.length >= 2);

    const spfPatch = report.patches.find(p => p.category === 'SPF');
    assert.ok(spfPatch, 'SPF patch must be generated');
    assert.equal(spfPatch.host, 'demo-broken.example');
    assert.equal(spfPatch.value.includes('+all'), false, 'SPF patch must not contain +all');
  } finally {
    await shutdown(system);
  }
});

test('SPF warns at 9..10 lookups (> 8) and does not penalize port25_blocked_or_timeout', () => {
  const report = evaluateProbeBundle('nearlimit.example', {
    mx: { records: [{ exchange: 'aspmx.l.google.com', priority: 1 }, { exchange: 'alt1.aspmx.l.google.com', priority: 5 }] },
    spf: {
      records: ['v=spf1 include:_spf.google.com -all'],
      raw: 'v=spf1 include:_spf.google.com -all',
      lookupCount: 9,
      voidLookups: 0,
      loops: [],
      allQualifier: '-all',
    },
    dmarc: { records: ['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@nearlimit.example'] },
    dkim: {
      probedSelectors: ['google'],
      found: [{ selector: 'google', host: 'google._domainkey.nearlimit.example', raw: `v=DKIM1; k=rsa; p=${STRONG_RSA_PUB}` }],
    },
    mtaSts: { records: ['v=STSv1; id=20260101'] },
    bimi: { records: [] },
    starttls: { status: 'port25_blocked_or_timeout', host: 'aspmx.l.google.com', supported: null, error: 'ETIMEDOUT' },
  });

  assert.equal(report.checks.spf.status, 'warn');
  assert.ok(report.checks.spf.issues.some(i => i.code === 'spf_lookup_near_limit'));
  assert.equal(report.checks.starttls.status, 'inconclusive');
  assert.equal(report.checks.starttls.score, 8);
  assert.ok(['A', 'A+'].includes(report.grade), `domain behind scanner port-25 firewall should stay A/A+, got ${report.grade}`);
  assert.equal(report.provider.name, 'Google Workspace');
});

test('Custom DKIM selector: recognized when present and fails when missing', async () => {
  const probe = fakeProbe({
    mx: { 'custom.example': [{ exchange: 'mx.custom.example', priority: 10 }] },
    txt: {
      'custom.example': ['v=spf1 ip4:198.51.100.1 -all'],
      '_dmarc.custom.example': ['v=DMARC1; p=reject; rua=mailto:sec@custom.example'],
      'corp2026._domainkey.custom.example': [`v=DKIM1; k=rsa; p=${STRONG_RSA_PUB}`],
    },
  });
  const { system, ctx } = buildTestSystem({ probe });
  try {
    const found = await system.actions['Auditor.scanDomain'].call({ domain: 'custom.example', dkimSelector: 'corp2026' }, ctx);
    assert.equal(found.ok, true);
    assert.equal(found.receipt.report.checks.dkim.status, 'pass');
    assert.equal(found.receipt.report.checks.dkim.activeCount, 1);

    const missing = await system.actions['Auditor.scanDomain'].call({ domain: 'custom.example', dkimSelector: 'nonexistent' }, ctx);
    assert.equal(missing.ok, true);
    assert.equal(missing.receipt.report.checks.dkim.status, 'fail');
    assert.ok(missing.receipt.report.checks.dkim.issues.some(i => i.code === 'dkim_requested_missing'));
  } finally {
    await shutdown(system);
  }
});
