// domains/diagnostics/dmarc-analyzer.js — pure L0 parser and analyzer for DMARC (RFC 7489)
const VALID_POLICIES = new Set(['none', 'quarantine', 'reject']);
const VALID_ALIGN = new Set(['r', 's']);

function parseDmarcTags(raw) {
  const tags = {};
  const invalidTags = [];
  const parts = String(raw || '').split(';').map(s => s.trim()).filter(Boolean);
  for (const part of parts) {
    const eq = part.indexOf('=');
    if (eq <= 0) {
      invalidTags.push(part);
      continue;
    }
    const key = part.slice(0, eq).trim().toLowerCase();
    const val = part.slice(eq + 1).trim();
    if (!/^[a-z0-9_]+$/.test(key) || !val) {
      invalidTags.push(part);
      continue;
    }
    tags[key] = val;
  }
  return { tags, invalidTags };
}

function analyzeDmarc(dmarcProbe) {
  const issues = [];
  const txtRecords = Array.isArray(dmarcProbe?.records) ? dmarcProbe.records : [];
  const dmarcRecords = txtRecords.filter(r => /^\s*v\s*=\s*DMARC1\b/i.test(String(r)));

  if (dmarcRecords.length === 0) {
    issues.push({
      code: 'dmarc_missing',
      severity: 'critical',
      title: 'Missing DMARC record (_dmarc)',
      detail: 'Without DMARC, major mailbox providers (Gmail, Yahoo, Outlook) degrade deliverability and cannot block From: spoofing.',
    });
    return {
      status: 'fail',
      score: 0,
      maxScore: 25,
      raw: null,
      recordCount: 0,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: [],
      ruf: [],
      adkim: null,
      aspf: null,
      tags: {},
      issues,
    };
  }

  let penalty = 0;
  if (dmarcRecords.length > 1) {
    penalty += 15;
    issues.push({
      code: 'dmarc_multiple_records',
      severity: 'critical',
      title: `Found ${dmarcRecords.length} DMARC records`,
      detail: 'RFC 7489 requires exactly one v=DMARC1 TXT record at _dmarc.<domain>.',
    });
  }

  const raw = dmarcRecords[0];
  const { tags, invalidTags } = parseDmarcTags(raw);

  if (invalidTags.length > 0) {
    penalty += 6;
    issues.push({
      code: 'dmarc_syntax_error',
      severity: 'warn',
      title: 'Invalid tags in DMARC record',
      detail: `Unrecognized fragments: ${invalidTags.join(', ')}.`,
    });
  }

  const policy = (tags.p || '').toLowerCase() || null;
  if (!policy || !VALID_POLICIES.has(policy)) {
    penalty += 22;
    issues.push({
      code: 'dmarc_invalid_policy',
      severity: 'critical',
      title: `Invalid or missing policy p=${policy || '(none)'}`,
      detail: 'The p= tag is required and must be one of none, quarantine, or reject.',
    });
  } else if (policy === 'none') {
    penalty += 12;
    issues.push({
      code: 'dmarc_policy_none',
      severity: 'warn',
      title: 'Policy p=none is monitoring-only',
      detail: 'Spoofed messages claiming to be from your domain are neither quarantined nor rejected. Plan a staged rollout to p=quarantine and p=reject.',
    });
  }

  let pct = 100;
  if (tags.pct !== undefined) {
    const parsedPct = Number(tags.pct);
    if (!Number.isInteger(parsedPct) || parsedPct < 0 || parsedPct > 100) {
      penalty += 5;
      issues.push({
        code: 'dmarc_invalid_pct',
        severity: 'warn',
        title: `Invalid pct value: pct=${tags.pct}`,
        detail: 'The pct tag must be an integer between 0 and 100.',
      });
    } else {
      pct = parsedPct;
      if ((policy === 'quarantine' || policy === 'reject') && pct < 100) {
        penalty += 3;
        issues.push({
          code: 'dmarc_partial_pct',
          severity: 'warn',
          title: `Policy applies to only ${pct}% of messages (pct=${pct})`,
          detail: 'Once RUA reports look clean, raise pct=100 for full enforcement.',
        });
      }
    }
  }

  const rua = tags.rua ? tags.rua.split(',').map(s => s.trim()).filter(Boolean) : [];
  const ruf = tags.ruf ? tags.ruf.split(',').map(s => s.trim()).filter(Boolean) : [];

  if (rua.length === 0) {
    penalty += 5;
    issues.push({
      code: 'dmarc_missing_rua',
      severity: 'warn',
      title: 'No aggregate report address configured (rua=)',
      detail: 'Without rua=mailto:..., you have no visibility into which services send as your domain or whether they pass SPF/DKIM.',
    });
  }

  const sp = tags.sp ? tags.sp.toLowerCase() : null;
  if (sp && !VALID_POLICIES.has(sp)) {
    penalty += 4;
    issues.push({
      code: 'dmarc_invalid_sp',
      severity: 'warn',
      title: `Invalid subdomain policy sp=${sp}`,
      detail: 'Allowed values are none, quarantine, or reject.',
    });
  } else if (sp === 'none' && (policy === 'quarantine' || policy === 'reject')) {
    penalty += 3;
    issues.push({
      code: 'dmarc_weak_sp',
      severity: 'warn',
      title: 'Subdomain policy is relaxed (sp=none)',
      detail: 'Attackers can spoof nonexistent subdomains when sp=none is set.',
    });
  }

  const adkim = tags.adkim ? tags.adkim.toLowerCase() : 'r';
  const aspf = tags.aspf ? tags.aspf.toLowerCase() : 'r';
  if (!VALID_ALIGN.has(adkim) || !VALID_ALIGN.has(aspf)) {
    penalty += 4;
    issues.push({
      code: 'dmarc_invalid_alignment',
      severity: 'warn',
      title: 'Invalid adkim or aspf alignment value',
      detail: 'Expected r (relaxed) or s (strict).',
    });
  }

  const score = Math.max(0, 25 - penalty);
  const hasCritical = issues.some(i => i.severity === 'critical');
  const hasWarn = issues.some(i => i.severity === 'warn');

  return {
    status: hasCritical ? 'fail' : hasWarn ? 'warn' : 'pass',
    score,
    maxScore: 25,
    raw,
    recordCount: dmarcRecords.length,
    policy,
    subdomainPolicy: sp || policy,
    pct,
    rua,
    ruf,
    adkim,
    aspf,
    tags,
    issues,
  };
}

module.exports = { analyzeDmarc, parseDmarcTags };
