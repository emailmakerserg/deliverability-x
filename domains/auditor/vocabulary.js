// domains/auditor/vocabulary.js — auditor territory vocabulary (P28)
const NAMESPACE = 'auditor';

const NODE_TYPES = Object.freeze({
  SCOPE: 'AuditorScope',
  AUDIT: 'DomainAudit',
  STAGE: 'AuditStage',
  PROBE: 'DnsProbe',
});

// completed, failed, cancelled are already in ProcessTree HANDLE_CLASSES — do not redeclare (P27)
const STATUSES = Object.freeze({
  accepting: 'idle',
  closed: 'completed',
  queued: 'idle',
  probing: 'running',
  scoring: 'running',
  rate_limited: 'failed',
});

const DEFAULT_DKIM_SELECTORS = Object.freeze([
  'google',
  'selector1',
  'selector2',
  'default',
  'mail',
  'dkim',
  's1',
  'yandex',
]);

const PRESET_DOMAINS = Object.freeze([
  'gmail.com',
  'github.com',
  'cloudflare.com',
  'demo-broken.example',
]);

module.exports = {
  NAMESPACE,
  NODE_TYPES,
  STATUSES,
  DEFAULT_DKIM_SELECTORS,
  PRESET_DOMAINS,
};
