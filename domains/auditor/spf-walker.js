// domains/auditor/spf-walker.js — recursive SPF record walker (RFC 7208) using injected resolveTxt
const MAX_DEPTH = 10;
const MAX_NODES = 32;

function tokenizeSpf(record) {
  return String(record || '').trim().split(/\s+/).filter(Boolean);
}

function parseMechanism(token) {
  const lower = token.toLowerCase();
  if (lower === 'v=spf1') return { kind: 'version', raw: token, countsLookup: false };

  if (lower.startsWith('redirect=')) {
    return { kind: 'redirect', target: lower.slice('redirect='.length), raw: token, countsLookup: true };
  }
  if (lower.startsWith('exp=')) {
    return { kind: 'exp', target: lower.slice('exp='.length), raw: token, countsLookup: false };
  }

  let qualifier = '+';
  let body = lower;
  if (/^[+\-~?]/.test(body)) {
    qualifier = body[0];
    body = body.slice(1);
  }

  if (body === 'all') {
    return { kind: 'all', qualifier, raw: `${qualifier}all`, countsLookup: false };
  }
  if (body.startsWith('include:')) {
    return { kind: 'include', qualifier, target: body.slice('include:'.length), raw: token, countsLookup: true };
  }
  if (body === 'a' || body.startsWith('a:') || body.startsWith('a/')) {
    return { kind: 'a', qualifier, target: body.startsWith('a:') ? body.slice(2).split('/')[0] : null, raw: token, countsLookup: true };
  }
  if (body === 'mx' || body.startsWith('mx:') || body.startsWith('mx/')) {
    return { kind: 'mx', qualifier, target: body.startsWith('mx:') ? body.slice(3).split('/')[0] : null, raw: token, countsLookup: true };
  }
  if (body === 'ptr' || body.startsWith('ptr:')) {
    return { kind: 'ptr', qualifier, target: body.startsWith('ptr:') ? body.slice(4) : null, raw: token, countsLookup: true };
  }
  if (body.startsWith('exists:')) {
    return { kind: 'exists', qualifier, target: body.slice('exists:'.length), raw: token, countsLookup: true };
  }
  if (body.startsWith('ip4:') || body.startsWith('ip6:')) {
    return { kind: body.slice(0, 3), qualifier, target: body.slice(4), raw: token, countsLookup: false };
  }
  return { kind: 'other', qualifier, raw: token, countsLookup: false };
}

function isSpfRecord(txt) {
  return /^v=spf1(?:\s|$)/i.test(String(txt || '').trim());
}

async function walkSpf(rootDomain, resolveTxt) {
  const loops = [];
  let lookupCount = 0;
  let voidLookups = 0;
  let hasPtr = false;
  let visitedNodes = 0;
  let rootAllQualifier = null;
  let rootRedirect = null;
  let rootRecords = [];

  async function visit(domain, depth, ancestry) {
    visitedNodes += 1;
    const res = await resolveTxt(domain);
    const txtList = Array.isArray(res?.records) ? res.records : [];
    const spfList = txtList.filter(isSpfRecord);

    if (depth === 0) {
      rootRecords = spfList;
    }

    if (spfList.length === 0) {
      if (depth > 0) voidLookups += 1;
      return {
        domain,
        record: null,
        mechanisms: [],
        lookupCost: 0,
        subtreeLookups: 0,
        children: [],
        voidLookup: depth > 0,
      };
    }

    const record = spfList[0];
    const parsed = tokenizeSpf(record).map(parseMechanism);
    const node = {
      domain,
      record,
      mechanisms: parsed.filter(m => m.kind !== 'version').map(m => m.raw),
      lookupCost: 0,
      subtreeLookups: 0,
      children: [],
    };

    const nextTargets = [];
    for (const m of parsed) {
      if (m.kind === 'all' && depth === 0) {
        rootAllQualifier = m.raw;
      }
      if (m.kind === 'ptr') {
        hasPtr = true;
      }
      if (m.kind === 'redirect' && depth === 0) {
        rootRedirect = m.target;
      }
      if (m.countsLookup) {
        lookupCount += 1;
        node.lookupCost += 1;
        if ((m.kind === 'include' || m.kind === 'redirect') && m.target) {
          // Do not resolve SPF macros like %{i} as literal hostnames, while keeping the lookup counted
          if (!m.target.includes('%')) {
            nextTargets.push(m.target.toLowerCase());
          }
        }
      }
    }

    node.subtreeLookups = node.lookupCost;

    if (depth < MAX_DEPTH) {
      const nextAncestry = new Set(ancestry);
      nextAncestry.add(domain.toLowerCase());

      for (const target of nextTargets) {
        if (nextAncestry.has(target)) {
          loops.push(`${domain} → ${target}`);
          node.children.push({
            domain: target,
            record: null,
            mechanisms: [],
            lookupCost: 0,
            subtreeLookups: 0,
            loop: true,
            children: [],
          });
          continue;
        }
        if (visitedNodes >= MAX_NODES) {
          node.children.push({
            domain: target,
            record: null,
            mechanisms: [],
            lookupCost: 0,
            subtreeLookups: 0,
            truncated: true,
            children: [],
          });
          continue;
        }
        const child = await visit(target, depth + 1, nextAncestry);
        node.children.push(child);
        node.subtreeLookups += child.subtreeLookups;
      }
    }

    return node;
  }

  const tree = await visit(rootDomain, 0, new Set());

  return {
    records: rootRecords,
    raw: rootRecords[0] || null,
    lookupCount,
    voidLookups,
    loops,
    hasPtr,
    allQualifier: rootAllQualifier,
    redirect: rootRedirect,
    tree,
  };
}

module.exports = { walkSpf, tokenizeSpf, parseMechanism, isSpfRecord };
