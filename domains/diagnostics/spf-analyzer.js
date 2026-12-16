// domains/diagnostics/spf-analyzer.js — pure L0 SPF analyzer enforcing the RFC 7208 10-DNS-lookup limit
const RFC7208_MAX_LOOKUPS = 10;
const WARN_LOOKUPS = 8;
const MAX_VOID_LOOKUPS = 2;

function analyzeSpf(spfProbe) {
  const issues = [];
  const records = Array.isArray(spfProbe?.records) ? spfProbe.records : [];
  const raw = spfProbe?.raw || records[0] || null;
  const lookupCount = Number.isFinite(spfProbe?.lookupCount) ? spfProbe.lookupCount : 0;
  const voidLookups = Number.isFinite(spfProbe?.voidLookups) ? spfProbe.voidLookups : 0;
  const loops = Array.isArray(spfProbe?.loops) ? spfProbe.loops : [];
  const allQualifier = spfProbe?.allQualifier || null;
  const hasPtr = Boolean(spfProbe?.hasPtr);
  const redirect = spfProbe?.redirect || null;
  const tree = spfProbe?.tree || null;

  let penalty = 0;

  if (!raw || records.length === 0) {
    penalty += 25;
    issues.push({
      code: 'spf_missing',
      severity: 'critical',
      title: 'Missing SPF record',
      detail: 'The domain does not publish a v=spf1 TXT record — receiving servers cannot verify authorized senders.',
    });
    return {
      status: 'fail',
      score: 0,
      maxScore: 25,
      raw: null,
      recordCount: 0,
      lookupCount: 0,
      lookupLimit: RFC7208_MAX_LOOKUPS,
      voidLookups: 0,
      allQualifier: null,
      loops: [],
      tree: null,
      issues,
    };
  }

  if (records.length > 1) {
    penalty += 18;
    issues.push({
      code: 'spf_multiple_records',
      severity: 'critical',
      title: `Found ${records.length} SPF records (RFC 7208 PermError)`,
      detail: 'A domain must publish at most one v=spf1 TXT record. Multiple records cause an SPF PermError.',
    });
  }

  if (lookupCount > RFC7208_MAX_LOOKUPS) {
    penalty += 20;
    issues.push({
      code: 'spf_lookup_limit_exceeded',
      severity: 'critical',
      title: `RFC 7208 limit exceeded: ${lookupCount} / ${RFC7208_MAX_LOOKUPS} DNS lookups`,
      detail: 'SPF evaluation will return PermError at Gmail, Outlook, and Yahoo. Trim include: chains or apply SPF flattening.',
    });
  } else if (lookupCount > WARN_LOOKUPS) {
    penalty += 5;
    issues.push({
      code: 'spf_lookup_near_limit',
      severity: 'warn',
      title: `Near RFC 7208 limit: ${lookupCount} / ${RFC7208_MAX_LOOKUPS} DNS lookups`,
      detail: 'Adding another third-party SaaS include: could silently push SPF over 10 lookups (PermError).',
    });
  }

  if (loops.length > 0) {
    penalty += 15;
    issues.push({
      code: 'spf_include_loop',
      severity: 'critical',
      title: 'Detected SPF include:/redirect loop',
      detail: `Circular references: ${loops.join(', ')}.`,
    });
  }

  if (allQualifier === '+all') {
    penalty += 25;
    issues.push({
      code: 'spf_plus_all',
      severity: 'critical',
      title: 'Unsafe +all mechanism authorizes every IP on the internet',
      detail: 'Replace +all with ~all (softfail) or -all (hardfail), otherwise any spammer passes SPF.',
    });
  } else if (allQualifier === '?all') {
    penalty += 10;
    issues.push({
      code: 'spf_neutral_all',
      severity: 'warn',
      title: 'Neutral ?all offers no spoofing protection',
      detail: 'Switch to ~all or -all.',
    });
  } else if (!allQualifier && !redirect) {
    penalty += 8;
    issues.push({
      code: 'spf_missing_all',
      severity: 'warn',
      title: 'Missing terminal all mechanism (~all / -all)',
      detail: 'Without an explicit -all or ~all, evaluation defaults to neutral (?all).',
    });
  } else if (allQualifier === '~all') {
    penalty += 1;
  }

  if (hasPtr) {
    penalty += 4;
    issues.push({
      code: 'spf_deprecated_ptr',
      severity: 'warn',
      title: 'Uses deprecated ptr mechanism',
      detail: 'RFC 7208 §5.5 deprecates ptr due to slow reverse DNS lookups and unreliability.',
    });
  }

  if (voidLookups > MAX_VOID_LOOKUPS) {
    penalty += 4;
    issues.push({
      code: 'spf_void_lookups',
      severity: 'warn',
      title: `Excessive void DNS lookups (${voidLookups} > ${MAX_VOID_LOOKUPS})`,
      detail: 'RFC 7208 §4.6.4 limits void lookups (NXDOMAIN / empty responses) to 2.',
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
    records,
    recordCount: records.length,
    lookupCount,
    lookupLimit: RFC7208_MAX_LOOKUPS,
    voidLookups,
    allQualifier,
    hasPtr,
    redirect,
    loops,
    tree,
    issues,
  };
}

module.exports = { analyzeSpf, RFC7208_MAX_LOOKUPS, WARN_LOOKUPS };
