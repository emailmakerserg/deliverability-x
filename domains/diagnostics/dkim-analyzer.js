// domains/diagnostics/dkim-analyzer.js — pure L0 analyzer for DKIM selectors and key strength
function parseDkimRecord(raw) {
  const tags = {};
  for (const part of String(raw || '').split(';').map(s => s.trim()).filter(Boolean)) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
  }
  const keyType = (tags.k || 'rsa').toLowerCase();
  const pubKey = (tags.p || '').replace(/\s+/g, '');
  const revoked = Object.hasOwn(tags, 'p') && pubKey === '';

  let keyBitsEstimate = null;
  let strength = 'unknown';
  if (revoked) {
    strength = 'revoked';
  } else if (keyType === 'ed25519') {
    keyBitsEstimate = 256;
    strength = 'strong';
  } else if (pubKey.length > 0) {
    // SubjectPublicKeyInfo ASN.1 DER base64 length heuristics for RSA
    if (pubKey.length >= 340) { keyBitsEstimate = 2048; strength = 'strong'; }
    else if (pubKey.length >= 190) { keyBitsEstimate = 1024; strength = 'ok'; }
    else { keyBitsEstimate = 512; strength = 'weak'; }
  }

  return {
    version: tags.v || 'DKIM1',
    keyType,
    hasPublicKey: pubKey.length > 0,
    revoked,
    keyBitsEstimate,
    strength,
  };
}

function analyzeDkim(dkimProbe) {
  const issues = [];
  const probed = Array.isArray(dkimProbe?.probedSelectors) ? dkimProbe.probedSelectors : [];
  const requestedSelector = dkimProbe?.requestedSelector || null;
  const rawFound = Array.isArray(dkimProbe?.found) ? dkimProbe.found : [];

  const found = rawFound.map(entry => {
    const parsed = parseDkimRecord(entry.raw);
    return {
      selector: entry.selector,
      host: entry.host,
      raw: entry.raw,
      ...parsed,
    };
  });

  const active = found.filter(f => f.hasPublicKey && !f.revoked);
  const weakKeys = active.filter(f => f.strength === 'weak');
  let penalty = 0;

  if (requestedSelector && !active.some(f => f.selector === requestedSelector)) {
    penalty += 15;
    issues.push({
      code: 'dkim_requested_missing',
      severity: 'critical',
      title: `Requested DKIM selector "${requestedSelector}" not found or revoked`,
      detail: `Record ${requestedSelector}._domainkey does not contain an active public key (p=).`,
    });
  } else if (active.length === 0) {
    penalty += 10;
    issues.push({
      code: 'dkim_not_discovered',
      severity: 'warn',
      title: `No active DKIM keys found across ${probed.length} common selectors`,
      detail: 'The domain may use a custom selector (enter it in the DKIM selector field) or DKIM is not configured.',
    });
  }

  if (weakKeys.length > 0) {
    penalty += 6;
    issues.push({
      code: 'dkim_weak_key',
      severity: 'warn',
      title: `Weak DKIM key (< 1024-bit): ${weakKeys.map(k => k.selector).join(', ')}`,
      detail: 'Rotate to RSA 2048-bit or Ed25519 keys.',
    });
  }

  const score = Math.max(0, 15 - penalty);
  const hasCritical = issues.some(i => i.severity === 'critical');
  const hasWarn = issues.some(i => i.severity === 'warn');

  return {
    status: hasCritical ? 'fail' : hasWarn ? 'warn' : 'pass',
    score,
    maxScore: 15,
    requestedSelector,
    probedSelectors: probed,
    found,
    activeCount: active.length,
    issues,
  };
}

module.exports = { analyzeDkim, parseDkimRecord };
