// domains/auditor/domain-policy.js — pure L0 domain validation policy (SSRF, IP, localhost, and injection protection)

const FORBIDDEN_EXACT = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);

const FORBIDDEN_TLDS = new Set([
  'localhost',
  'local',
  'internal',
  'lan',
  'home',
  'corp',
  'arpa',
  'localdomain',
  'intranet',
  'private',
  'invalid',
  'test',
]);

// Reject URL schemes, paths, whitespace, shell/DNS injections, and control characters
const FORBIDDEN_CHARS_RE = /[\s\x00-\x1f\x7f:/\\?#[\]@!$&'()*+,;=<>"`{}|^~]/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const NUMERIC_IP_RE = /^(?:0x[0-9a-f]+|\d+|0[0-7]+)$/i;
const OCTAL_OR_HEX_QUAD_RE = /^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){1,3}$/i;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/i;

function fail(code, reason) {
  return Object.freeze({ ok: false, code, reason });
}

function validateDomainName(rawDomain) {
  if (typeof rawDomain !== 'string') {
    return fail('invalid_domain', 'domain must be a string');
  }
  const trimmed = rawDomain.trim();
  if (!trimmed) {
    return fail('empty_domain', 'please provide a domain name');
  }
  if (FORBIDDEN_CHARS_RE.test(trimmed)) {
    return fail('injection_blocked', 'invalid characters in domain name (enter a bare domain such as github.com)');
  }

  // Strip a single trailing FQDN dot (e.g., github.com.)
  const normalized = trimmed.endsWith('.') ? trimmed.slice(0, -1).toLowerCase() : trimmed.toLowerCase();

  if (!normalized || normalized.length > 253) {
    return fail('invalid_length', 'domain length must be between 1 and 253 characters');
  }
  if (normalized.includes('..') || normalized.startsWith('.')) {
    return fail('invalid_syntax', 'malformed domain syntax');
  }
  if (IPV4_RE.test(normalized) || NUMERIC_IP_RE.test(normalized) || OCTAL_OR_HEX_QUAD_RE.test(normalized)) {
    return fail('ip_blocked', 'IP addresses are forbidden (SSRF protection): enter a public domain');
  }
  if (FORBIDDEN_EXACT.has(normalized)) {
    return fail('local_blocked', 'local and metadata hostnames are forbidden (SSRF protection)');
  }

  const labels = normalized.split('.');
  if (labels.length < 2) {
    return fail('single_label_blocked', 'single-label and local names are forbidden: enter a full domain with TLD (e.g. company.com)');
  }

  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      return fail('invalid_label', `invalid DNS label "${label}"`);
    }
  }

  const tld = labels[labels.length - 1];
  if (FORBIDDEN_TLDS.has(tld)) {
    return fail('internal_tld_blocked', `internal/local TLD .${tld} is forbidden (SSRF protection)`);
  }
  if (!TLD_RE.test(tld)) {
    return fail('invalid_tld', `invalid top-level domain .${tld}`);
  }

  // Block any localhost / .home.arpa subdomains
  if (labels.includes('localhost')) {
    return fail('local_blocked', 'domains containing a localhost label are forbidden (SSRF protection)');
  }

  return Object.freeze({ ok: true, domain: normalized });
}

function validateDkimSelector(rawSelector) {
  if (rawSelector === undefined || rawSelector === null || rawSelector === '') {
    return Object.freeze({ ok: true, selector: null });
  }
  if (typeof rawSelector !== 'string') {
    return fail('invalid_selector', 'DKIM selector must be a string');
  }
  const s = rawSelector.trim().toLowerCase();
  if (!s) return Object.freeze({ ok: true, selector: null });
  if (s.includes('..') || !SELECTOR_RE.test(s)) {
    return fail('invalid_selector', 'invalid DKIM selector (only ASCII letters, digits, dots, hyphens, and underscores allowed)');
  }
  return Object.freeze({ ok: true, selector: s });
}

function validateScanTarget({ domain, dkimSelector } = {}) {
  const d = validateDomainName(domain);
  if (!d.ok) return d;
  const s = validateDkimSelector(dkimSelector);
  if (!s.ok) return s;
  return Object.freeze({ ok: true, domain: d.domain, dkimSelector: s.selector });
}

module.exports = {
  validateDomainName,
  validateDkimSelector,
  validateScanTarget,
  FORBIDDEN_TLDS,
  FORBIDDEN_EXACT,
};
