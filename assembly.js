// assembly.js — DeliverabilityX composition root (P3, P6, P20, MSI-4)
const path = require('node:path');
const { ProcessTree } = require('./frame/process-tree');
const { UiMirroring } = require('./frame/ui-mirroring');
const { loggerBridge, retentionBridge } = require('./frame/bridge');
const { routesFrom } = require('./frame/action-spec');
const { scopeStore } = require('./chassis/store-scope');
const { WebServer } = require('./transport/web-server');

const { Auditor } = require('./domains/auditor');
const AUDITOR_VOCAB = require('./domains/auditor/vocabulary');
const { Diagnostics } = require('./domains/diagnostics');
const DIAG_VOCAB = require('./domains/diagnostics/vocabulary');

const ALL_RIGHTS = Object.freeze([
  'auditor.scan',
  'auditor.read',
  'diagnostics.evaluate',
]);

const DECLARATION = Object.freeze({
  port: 4420,
  host: '127.0.0.1',
  publicDir: path.join(__dirname, 'public'),
  actor: { name: 'auditor', rights: ALL_RIGHTS },
  keep: 25,
  poolSize: 8,
  budgetMs: 12_000,
  rateLimit: { windowMs: 60_000, maxRequests: 30 },
});

function assemble(world, declaration = DECLARATION) {
  const {
    clock,
    probe,
    store = null,
    telemetry = null,
    log = null,
    resolveActor = null,
  } = world;
  const cfg = { ...DECLARATION, ...declaration };

  const tree = new ProcessTree({ now: clock.iso });
  tree.declareStatuses({ up: 'idle', down: 'completed' });
  tree.declareStatuses(AUDITOR_VOCAB.STATUSES, AUDITOR_VOCAB.NAMESPACE);
  tree.declareStatuses(DIAG_VOCAB.STATUSES, DIAG_VOCAB.NAMESPACE);

  const mirroring = new UiMirroring(tree);
  const auditorMirror = new UiMirroring(tree, { namespace: AUDITOR_VOCAB.NAMESPACE });

  const bridges = [
    ...(log ? [loggerBridge(tree, log)] : []),
    retentionBridge(tree, {
      nodeType: AUDITOR_VOCAB.NODE_TYPES.AUDIT,
      namespace: AUDITOR_VOCAB.NAMESPACE,
      keep: cfg.keep,
    }),
  ];

  // Diagnostics territory (100% pure L0/L2, internal door MSI-4)
  const diagnostics = new Diagnostics();
  const diagActions = diagnostics.actions();
  const evaluateSpec = diagActions.find(a => a.name === 'Diagnostics.evaluateReport');
  const evaluateReport = (input, ctx) => evaluateSpec.call(input, ctx || { actor: cfg.actor });

  // Auditor territory (receives only narrowed capabilities: clock, probe, evaluateReport, scoped store, telemetry)
  const auditorStore = store ? scopeStore(store, 'auditor') : null;
  const auditor = new Auditor({
    clock,
    probe,
    evaluateReport,
    store: auditorStore,
    telemetry,
    rateLimit: cfg.rateLimit,
    poolSize: cfg.poolSize,
    budgetMs: cfg.budgetMs,
  });

  const allActions = [...auditor.actions(), ...diagActions];
  const actionsByName = Object.fromEntries(allActions.map(spec => [spec.name, spec]));

  const handlers = {
    'POST /api/telemetry': (raw, req) => {
      if (telemetry && raw && typeof raw === 'object' && !Array.isArray(raw)) {
        telemetry.record({
          event: raw.event || 'ui_click',
          domain: raw.domain,
          patchId: raw.patchId,
          ref: raw.ref || req.headers?.referer || undefined,
          utmSource: raw.utmSource,
        });
      }
      return { status: 202, body: { ok: true } };
    },
  };

  const webServer = new WebServer({
    port: cfg.port,
    host: cfg.host,
    publicDir: cfg.publicDir,
    actor: cfg.actor,
    resolveActor,
    streams: {
      'ui-mirroring': mirroring,
      'mirror-auditor': auditorMirror,
    },
    routes: routesFrom(allActions),
    handlers,
  });

  return {
    tree,
    mirroring,
    auditorMirror,
    bridges,
    auditor,
    diagnostics,
    store,
    telemetry,
    actions: actionsByName,
    allActions,
    webServer,
  };
}

function boot(system) {
  system.mirroring.attach();
  system.auditorMirror.attach();
  system.bridges.forEach(bridge => bridge.attach());

  const app = system.tree.root({ nodeType: 'App', kind: 'entity', title: 'DeliverabilityX' });
  app.syncState({ state: 'up' });

  const diagScope = system.tree
    .scope(DIAG_VOCAB.NAMESPACE)
    .root({ nodeType: DIAG_VOCAB.NODE_TYPES.SCOPE, kind: 'entity', title: 'Diagnostics Engine' });
  diagScope.syncState({ state: 'ready' });
  system.diagnostics.open();

  const auditorScope = system.tree
    .scope(AUDITOR_VOCAB.NAMESPACE)
    .root({ nodeType: AUDITOR_VOCAB.NODE_TYPES.SCOPE, kind: 'entity', title: 'Domain Auditor' });
  auditorScope.syncState({ state: 'accepting' });
  system.auditor.open({ parentNode: auditorScope });

  return { ...system, app, scopes: { auditorScope, diagScope } };
}

async function serve(system) {
  if (system.store?.init) await system.store.init();
  if (system.auditor?.restore) await system.auditor.restore();
  await system.webServer.start();
  return system;
}

async function shutdown(system) {
  try {
    await system.webServer.stop();
    await Promise.all([system.auditor.close(), system.diagnostics.close()]);
    if (system.scopes?.auditorScope) system.scopes.auditorScope.syncState({ state: 'closed' });
    if (system.scopes?.diagScope) system.scopes.diagScope.syncState({ state: 'closed' });
    if (system.app) system.app.syncState({ state: 'down' });
  } finally {
    await system.webServer.stop();
    [...system.bridges].reverse().forEach(bridge => bridge.detach());
    system.auditorMirror.detach();
    system.mirroring.detach();
    if (system.store?.close) await system.store.close();
  }
}

module.exports = { DECLARATION, ALL_RIGHTS, assemble, boot, serve, shutdown };
