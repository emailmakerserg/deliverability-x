// domains/diagnostics/vocabulary.js — diagnostics territory vocabulary (P28)
const NAMESPACE = 'diagnostics';

const NODE_TYPES = Object.freeze({
  SCOPE: 'DiagnosticsScope',
});

const STATUSES = Object.freeze({
  ready: 'idle',
  closed: 'completed',
});

module.exports = { NAMESPACE, NODE_TYPES, STATUSES };
