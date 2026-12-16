// domains/diagnostics/scorer.js — pure composite deliverability scorer (0-100, A+..F)
const { analyzeSpf } = require('./spf-analyzer');
const { analyzeDmarc } = require('./dmarc-analyzer');
const { analyzeDkim } = require('./dkim-analyzer');
const { generatePatches } = require('./patch-generator');

function gradeFromScore(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function verdictFromGrade(grade) {
  switch (grade) {
    case 'A+': return 'Exemplary email hygiene — anti-spoofing policies and TLS transport are rock-solid.';
    case 'A': return 'Strong configuration — messages reliably pass Gmail, Outlook, and Yahoo authentication checks.';
    case 'B': return 'Solid baseline with minor deliverability gaps — apply the patches below to harden.';
    case 'C': return 'Moderate posture — some providers may route mail to Spam or allow domain spoofing.';
    case 'D': return 'Weak configuration — high risk of spam placement and domain impersonation.';
    default: return 'Critical state — fix your DNS records immediately using the patches below.';
  }
}

function analyzeMx(mxProbe) {
  const records = Array.isArray(mxProbe?.records) ? mxProbe.records : [];
  const issues = [];
  if (records.length === 0) {
    issues.push({
      code: 'mx_missing',
      severity: 'critical',
      title: 'No MX records found',
      detail: 'Domain cannot receive inbound email (or is configured as send-only without bounce handling).',
    });
    return { status: 'fail', score: 0, maxScore: 15, records: [], primaryHost: null, issues };
  }
  const sorted = [...records].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
  const score = sorted.length >= 2 ? 15 : 13;
  if (sorted.length === 1) {
    issues.push({
      code: 'mx_single_host',
      severity: 'info',
      title: 'Single MX host configured',
      detail: 'Adding a backup MX host improves inbound mail resilience.',
    });
  }
  return {
    status: 'pass',
    score,
    maxScore: 15,
    records: sorted,
    primaryHost: sorted[0].exchange,
    issues,
  };
}

function analyzeStartTls(startTlsProbe, hasMx) {
  const issues = [];
  if (!hasMx) {
    return {
      status: 'inconclusive',
      score: 0,
      maxScore: 10,
      host: null,
      supported: null,
      reason: 'no_mx',
      detail: 'No MX host available to probe SMTP STARTTLS.',
      issues,
    };
  }
  const st = startTlsProbe || {};
  if (st.status === 'supported') {
    return {
      status: 'pass',
      score: 10,
      maxScore: 10,
      host: st.host || null,
      supported: true,
      banner: st.banner || null,
      tlsProtocol: st.tlsProtocol || null,
      cipher: st.cipher || null,
      certSubject: st.certSubject || null,
      certIssuer: st.certIssuer || null,
      certValidTo: st.certValidTo || null,
      certAuthorized: Boolean(st.certAuthorized),
      latencyMs: st.latencyMs ?? null,
      issues,
    };
  }
  if (st.status === 'port25_blocked_or_timeout') {
    return {
      status: 'inconclusive',
      score: 8, // do not penalize the domain when outbound port 25 is blocked on the scanner network
      maxScore: 10,
      host: st.host || null,
      supported: null,
      reason: 'port25_blocked_or_timeout',
      detail: 'Outbound port 25 is blocked on the scanner network or the server timed out — scored neutrally.',
      error: st.error || 'TIMEOUT',
      issues,
    };
  }
  issues.push({
    code: 'starttls_unsupported',
    severity: 'critical',
    title: 'SMTP server does not support STARTTLS',
    detail: `Host ${st.host || '(MX)'} did not advertise STARTTLS in its EHLO response — mail is transmitted in plaintext.`,
  });
  return {
    status: 'fail',
    score: 0,
    maxScore: 10,
    host: st.host || null,
    supported: false,
    banner: st.banner || null,
    error: st.error || null,
    issues,
  };
}

function analyzeMtaSts(mtaStsProbe) {
  const records = Array.isArray(mtaStsProbe?.records) ? mtaStsProbe.records : [];
  const match = records.find(r => /^\s*v\s*=\s*STSv1\b/i.test(String(r))) || null;
  return {
    status: match ? 'pass' : 'info',
    score: match ? 5 : 0,
    maxScore: 5,
    present: Boolean(match),
    raw: match,
    issues: [],
  };
}

function analyzeBimi(bimiProbe) {
  const records = Array.isArray(bimiProbe?.records) ? bimiProbe.records : [];
  const match = records.find(r => /^\s*v\s*=\s*BIMI1\b/i.test(String(r))) || null;
  return {
    status: match ? 'pass' : 'info',
    score: match ? 5 : 0,
    maxScore: 5,
    present: Boolean(match),
    raw: match,
    issues: [],
  };
}

function evaluateProbeBundle(domain, bundle) {
  const mx = analyzeMx(bundle.mx);
  const spf = analyzeSpf(bundle.spf);
  const dmarc = analyzeDmarc(bundle.dmarc);
  const dkim = analyzeDkim(bundle.dkim);
  const starttls = analyzeStartTls(bundle.starttls, mx.records.length > 0);
  const mtaSts = analyzeMtaSts(bundle.mtaSts);
  const bimi = analyzeBimi(bundle.bimi);

  const rawScore = mx.score + spf.score + dmarc.score + dkim.score + starttls.score + mtaSts.score + bimi.score;
  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  const grade = gradeFromScore(score);
  const verdict = verdictFromGrade(grade);

  const issues = [
    ...mx.issues,
    ...spf.issues,
    ...dmarc.issues,
    ...dkim.issues,
    ...starttls.issues,
  ];

  const { provider, patches } = generatePatches({
    domain,
    mxRecords: mx.records,
    spf,
    dmarc,
    dkim,
    mtaSts,
    bimi,
  });

  return {
    domain,
    score,
    grade,
    verdict,
    provider,
    checks: { mx, spf, dmarc, dkim, starttls, mtaSts, bimi },
    issues,
    patches,
    summary: {
      criticalCount: issues.filter(i => i.severity === 'critical').length,
      warnCount: issues.filter(i => i.severity === 'warn').length,
      patchCount: patches.length,
    },
  };
}

module.exports = { evaluateProbeBundle, gradeFromScore };
