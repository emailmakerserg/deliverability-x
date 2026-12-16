// domains/diagnostics/patch-generator.js — copy-paste DNS patch and rollout checklist generator

function detectProviderFromMx(mxRecords) {
  const hosts = (mxRecords || []).map(r => String(r.exchange || '').toLowerCase());
  if (hosts.some(h => h.includes('google.com') || h.includes('googlemail.com'))) {
    return { name: 'Google Workspace', spfInclude: 'include:_spf.google.com', dkimHint: 'google' };
  }
  if (hosts.some(h => h.includes('outlook.com') || h.includes('protection.outlook.com'))) {
    return { name: 'Microsoft 365', spfInclude: 'include:spf.protection.outlook.com', dkimHint: 'selector1 / selector2' };
  }
  if (hosts.some(h => h.includes('yandex.net') || h.includes('yandex.ru'))) {
    return { name: 'Yandex 360', spfInclude: 'include:_spf.yandex.net', dkimHint: 'mail' };
  }
  if (hosts.some(h => h.includes('mail.ru'))) {
    return { name: 'VK WorkSpace (Mail.ru)', spfInclude: 'include:_spf.mail.ru', dkimHint: 'mailru' };
  }
  if (hosts.some(h => h.includes('protonmail.ch'))) {
    return { name: 'Proton Mail', spfInclude: 'include:_spf.protonmail.ch', dkimHint: 'protonmail' };
  }
  if (hosts.some(h => h.includes('fastmail.com') || h.includes('messagingengine.com'))) {
    return { name: 'Fastmail', spfInclude: 'include:spf.messagingengine.com', dkimHint: 'fm1 / fm2 / fm3' };
  }
  if (hosts.some(h => h.includes('mx.cloudflare.net'))) {
    return { name: 'Cloudflare Email Routing', spfInclude: 'include:_spf.mx.cloudflare.net', dkimHint: 'custom' };
  }
  return { name: hosts.length ? 'Custom SMTP' : 'Not detected', spfInclude: null, dkimHint: 'default' };
}

function heavySpfBranches(tree) {
  if (!tree || !Array.isArray(tree.children)) return [];
  return [...tree.children]
    .map(ch => ({ domain: ch.domain, lookups: ch.subtreeLookups || ch.lookupCost || 1 }))
    .sort((a, b) => b.lookups - a.lookups)
    .slice(0, 4);
}

function generatePatches({ domain, mxRecords, spf, dmarc, dkim, mtaSts, bimi }) {
  const patches = [];
  const provider = detectProviderFromMx(mxRecords);

  // 1. DMARC patches
  if (dmarc.recordCount === 0) {
    patches.push({
      id: 'patch_dmarc_create',
      category: 'DMARC',
      severity: 'critical',
      title: 'Create baseline DMARC record with safe staged rollout',
      host: `_dmarc.${domain}`,
      recordType: 'TXT',
      ttl: 3600,
      value: `v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc@${domain}; adkim=r; aspf=r`,
      steps: [
        `Create a mailbox or alias dmarc@${domain} to receive XML aggregate reports.`,
        `Publish the TXT record at _dmarc.${domain} with pct=25 and monitor reports for 7–14 days.`,
        'Verify that all legitimate senders (CRM, billing, transactional email) pass SPF or DKIM alignment.',
        'Raise pct=100, then tighten p=quarantine → p=reject.',
      ],
    });
  } else if (dmarc.policy === 'none' || !dmarc.policy || dmarc.recordCount > 1) {
    const ruaPart = dmarc.rua.length ? dmarc.rua.join(',') : `mailto:dmarc@${domain}`;
    patches.push({
      id: 'patch_dmarc_enforce',
      category: 'DMARC',
      severity: dmarc.recordCount > 1 || !dmarc.policy ? 'critical' : 'warn',
      title: dmarc.recordCount > 1
        ? 'Keep exactly one valid DMARC record'
        : 'Enforce DMARC: upgrade from p=none to p=quarantine (pct=25)',
      host: `_dmarc.${domain}`,
      recordType: 'TXT',
      ttl: 3600,
      value: `v=DMARC1; p=quarantine; pct=25; rua=${ruaPart}; adkim=r; aspf=r`,
      steps: [
        dmarc.recordCount > 1 ? `Remove duplicate TXT records at _dmarc.${domain}, keeping only one.` : `Update the TXT record at _dmarc.${domain}.`,
        'Review RUA reports after 7 days to ensure no legitimate senders fail alignment.',
        'Gradually ramp pct=25 → pct=100 → p=reject.',
      ],
    });
  } else if (dmarc.rua.length === 0) {
    patches.push({
      id: 'patch_dmarc_rua',
      category: 'DMARC',
      severity: 'warn',
      title: 'Add aggregate reporting address (rua=) to DMARC',
      host: `_dmarc.${domain}`,
      recordType: 'TXT',
      ttl: 3600,
      value: `${dmarc.raw.replace(/;\s*$/, '')}; rua=mailto:dmarc@${domain}`,
      steps: [
        `Update the existing _dmarc.${domain} record to include rua=mailto:dmarc@${domain}.`,
        'Connect a DMARC XML report parser to monitor spoofing attempts and sender alignment.',
      ],
    });
  }

  // 2. SPF patches
  if (spf.recordCount === 0) {
    const parts = ['v=spf1'];
    if (provider.spfInclude) parts.push(provider.spfInclude);
    else parts.push('mx');
    parts.push('~all');
    patches.push({
      id: 'patch_spf_create',
      category: 'SPF',
      severity: 'critical',
      title: `Publish SPF record (${provider.name})`,
      host: domain,
      recordType: 'TXT',
      ttl: 3600,
      value: parts.join(' '),
      steps: [
        `Publish the TXT record at the apex domain @ (${domain}).`,
        'Add include: mechanisms for every external sender (SendGrid, Postmark, Mailgun, CRM) while staying ≤ 10 DNS lookups.',
        'After verifying DMARC reports, tighten ~all → -all.',
      ],
    });
  } else {
    const needsSpfFix = spf.recordCount > 1 || spf.allQualifier === '+all' || spf.lookupCount > spf.lookupLimit;
    if (needsSpfFix) {
      let suggested = spf.raw;
      if (spf.allQualifier === '+all') {
        suggested = suggested.replace(/\+all\b/i, '~all');
      }
      if (spf.lookupCount > spf.lookupLimit) {
        const heavy = heavySpfBranches(spf.tree);
        const keepTokens = [];
        if (provider.spfInclude) keepTokens.push(provider.spfInclude);
        else keepTokens.push('mx');
        const cleaned = `v=spf1 ${keepTokens.join(' ')} ~all`;
        const branchText = heavy.length
          ? `Heaviest include branches: ${heavy.map(b => `${b.domain} (${b.lookups} lookups)`).join(', ')}.`
          : 'Reduce the number of nested include: mechanisms.';
        patches.push({
          id: 'patch_spf_flatten',
          category: 'SPF',
          severity: 'critical',
          title: `Fix SPF (${spf.lookupCount}/${spf.lookupLimit} lookups${spf.recordCount > 1 ? ', duplicate records' : ''}${spf.allQualifier === '+all' ? ', +all' : ''})`,
          host: domain,
          recordType: 'TXT',
          ttl: 3600,
          value: cleaned,
          steps: [
            spf.recordCount > 1 ? `Delete duplicate v=spf1 records on ${domain} (currently ${spf.recordCount}), leaving exactly one.` : `Replace the overloaded SPF record on ${domain}.`,
            branchText,
            'Move marketing mailings to a dedicated subdomain (e.g. mail.' + domain + ') with its own SPF record.',
            spf.allQualifier === '+all' ? 'Remove +all immediately — replace it with ~all or -all.' : 'Keep total DNS lookups ≤ 8 to leave headroom below the 10-lookup limit.',
          ],
        });
      } else {
        patches.push({
          id: 'patch_spf_fix',
          category: 'SPF',
          severity: 'critical',
          title: spf.recordCount > 1 ? 'Merge duplicate SPF records into one' : 'Replace unsafe +all with ~all',
          host: domain,
          recordType: 'TXT',
          ttl: 3600,
          value: suggested,
          steps: [
            `Keep a single v=spf1 TXT record on ${domain}.`,
            'Verify a test email in Gmail ("Show original" → SPF: PASS).',
          ],
        });
      }
    }
  }

  // 3. DKIM patch
  if (dkim.activeCount === 0) {
    patches.push({
      id: 'patch_dkim_setup',
      category: 'DKIM',
      severity: dkim.requestedSelector ? 'critical' : 'warn',
      title: `Publish 2048-bit DKIM key (${provider.name})`,
      host: `${dkim.requestedSelector || provider.dkimHint.split(' ')[0]}._domainkey.${domain}`,
      recordType: 'TXT',
      ttl: 3600,
      value: 'v=DKIM1; k=rsa; p=<PASTE_2048_BIT_PUBLIC_KEY_FROM_MAIL_PROVIDER>',
      steps: [
        `Generate a 2048-bit DKIM key in your mail provider admin console (${provider.name}).`,
        `Publish the provided TXT or CNAME record under _domainkey.${domain}.`,
        'Enable outbound DKIM signing and re-check the selector in DeliverabilityX.',
      ],
    });
  }

  // 4. MTA-STS hardening patch
  if (!mtaSts?.present) {
    patches.push({
      id: 'patch_mta_sts',
      category: 'MTA-STS',
      severity: 'recommended',
      title: 'Enable MTA-STS to protect inbound SMTP against downgrade attacks',
      host: `_mta-sts.${domain}`,
      recordType: 'TXT',
      ttl: 3600,
      value: 'v=STSv1; id=20260101T000000',
      steps: [
        `Host the policy file at https://mta-sts.${domain}/.well-known/mta-sts.txt (mode: testing, mx: ...).`,
        `Publish the _mta-sts.${domain} TXT record and optionally _smtp._tls.${domain} for TLS-RPT.`,
      ],
    });
  }

  // 5. BIMI optional patch (only suggest if DMARC is enforced or as recommended)
  if (!bimi?.present && (dmarc.policy === 'quarantine' || dmarc.policy === 'reject')) {
    patches.push({
      id: 'patch_bimi',
      category: 'BIMI',
      severity: 'recommended',
      title: 'Configure BIMI to display your brand logo in Gmail / Apple Mail',
      host: `default._bimi.${domain}`,
      recordType: 'TXT',
      ttl: 3600,
      value: `v=BIMI1; l=https://${domain}/bimi-logo.svg; a=;`,
      steps: [
        'Prepare an SVG Tiny PS brand logo and serve it over HTTPS.',
        `Publish the default._bimi.${domain} TXT record (Gmail also requires a VMC or CMC certificate).`,
      ],
    });
  }

  return { provider, patches };
}

module.exports = { generatePatches, detectProviderFromMx };
