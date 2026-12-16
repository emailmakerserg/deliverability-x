// domains/auditor/index.js — auditor territory: C17a rate limit + C49a single-flight + C03 pool + C41 fan-out + C02 pipeline
const { ActionSpec, denied } = require('#frame/action-spec');
const { makeSignal } = require('#frame/signal');
const { BudgetedStagePipeline } = require('../../components/C02');
const { ConcurrencyPool } = require('../../components/C03');
const { SlidingWindowRateLimiter } = require('../../components/C17a');
const { runFanOut } = require('../../components/C41');
const { SingleFlightGate } = require('../../components/C49a');

const VOCAB = require('./vocabulary');
const { DomainAudit } = require('./audit-entity');
const { validateScanTarget } = require('./domain-policy');
const { walkSpf } = require('./spf-walker');

const DEFAULT_RATE_LIMIT = Object.freeze({ windowMs: 60_000, maxRequests: 30 });
const DEFAULT_POOL_SIZE = 8;
const DEFAULT_BUDGET_MS = 12_000;
const MAX_IN_MEMORY = 100;

class Auditor {
  constructor({
    clock,
    probe,
    evaluateReport,
    store = null,
    telemetry = null,
    rateLimit = DEFAULT_RATE_LIMIT,
    poolSize = DEFAULT_POOL_SIZE,
    budgetMs = DEFAULT_BUDGET_MS,
  } = {}) {
    if (!clock) throw new Error('Auditor: clock capability is required');
    if (!probe) throw new Error('Auditor: probe capability is required');
    if (typeof evaluateReport !== 'function') throw new Error('Auditor: evaluateReport capability is required');

    this.clock = clock;
    this.probe = probe;
    this.evaluateReport = evaluateReport;
    this.store = store;
    this.telemetry = telemetry;
    this.budgetMs = budgetMs;

    this.rateLimiter = new SlidingWindowRateLimiter({
      clock,
      windowMs: rateLimit.windowMs ?? DEFAULT_RATE_LIMIT.windowMs,
      maxRequests: rateLimit.maxRequests ?? DEFAULT_RATE_LIMIT.maxRequests,
    });
    this.singleFlight = new SingleFlightGate();
    this.pool = new ConcurrencyPool({ size: poolSize, clock });

    this.parentNode = null;
    this.openFlag = false;
    this.shutdownSignal = makeSignal();
    this.seq = 0;
    this.audits = new Map();
    this.auditOrder = [];
  }

  open({ parentNode }) {
    this.parentNode = parentNode;
    this.openFlag = true;
    return this;
  }

  async restore() {
    if (!this.store?.listRecords) return;
    const saved = await this.store.listRecords('audits');
    let maxSeq = this.seq;
    for (const snap of saved) {
      const m = /^A-(\d+)$/.exec(String(snap.id || ''));
      if (m) maxSeq = Math.max(maxSeq, Number(m[1]));
      const audit = DomainAudit.fromSnapshot(snap);
      this.audits.set(audit.id, audit);
      this.auditOrder.push(audit.id);
    }
    this.seq = maxSeq;
  }

  async close() {
    this.openFlag = false;
    this.shutdownSignal.fire('shutdown');
    this.pool.close();
  }

  _nextId() {
    this.seq += 1;
    return `A-${this.seq}`;
  }

  _remember(audit) {
    this.audits.set(audit.id, audit);
    this.auditOrder.push(audit.id);
    while (this.auditOrder.length > MAX_IN_MEMORY) {
      const oldId = this.auditOrder.shift();
      this.audits.delete(oldId);
    }
  }

  async _persist(audit) {
    if (this.store?.saveRecord) {
      await this.store.saveRecord('audits', audit.toSnapshot());
    }
  }

  _emitTelemetry(payload) {
    if (this.telemetry && typeof this.telemetry.record === 'function') {
      try { this.telemetry.record(payload); } catch (_) { /* telemetry must not crash audit */ }
    }
  }

  async _runObservedProbe(parentStageNode, probeKey, title, fn) {
    const node = parentStageNode
      ? parentStageNode.child({ nodeType: VOCAB.NODE_TYPES.PROBE, title, payload: { probe: probeKey } })
      : null;
    const t0 = this.clock.nowMs();
    if (node) node.start();
    try {
      const data = await fn();
      const durationMs = this.clock.nowMs() - t0;
      if (node) node.complete({ probe: probeKey, durationMs, ok: true });
      return { data, durationMs };
    } catch (err) {
      const durationMs = this.clock.nowMs() - t0;
      if (node) node.fail(err, { probe: probeKey, durationMs });
      throw err;
    }
  }

  async _executeProbeFlight(domain, dkimSelector, stageParentNode) {
    const selectors = [...new Set([
      ...(dkimSelector ? [dkimSelector] : []),
      ...VOCAB.DEFAULT_DKIM_SELECTORS,
    ])];

    const stageNode = stageParentNode
      ? stageParentNode.child({ nodeType: VOCAB.NODE_TYPES.STAGE, title: `DNS Fan-Out (${domain})` })
      : null;
    if (stageNode) stageNode.start();

    let fanOutRes;
    try {
      const probeSpecs = [
        {
          id: 'mx',
          title: `MX ${domain}`,
          run: () => this.probe.resolveMx(domain),
        },
        {
          id: 'spf',
          title: `SPF (RFC 7208) ${domain}`,
          run: () => walkSpf(domain, host => this.probe.resolveTxt(host)),
        },
        {
          id: 'dmarc',
          title: `DMARC _dmarc.${domain}`,
          run: () => this.probe.resolveTxt(`_dmarc.${domain}`),
        },
        {
          id: 'dkim',
          title: `DKIM (${selectors.length} selectors)`,
          run: async () => {
            const sub = await runFanOut(
              selectors,
              async sel => {
                const host = `${sel}._domainkey.${domain}`;
                const res = await this.probe.resolveTxt(host);
                const recs = Array.isArray(res?.records) ? res.records : [];
                const dkimRec = recs.find(r => /v=DKIM1|\bp=/i.test(String(r)));
                return dkimRec ? { selector: sel, host, raw: dkimRec } : null;
              },
              { pool: null, signal: this.shutdownSignal, keyOf: sel => sel },
            );
            const found = sub.results.map(r => r.value).filter(Boolean);
            return { probedSelectors: selectors, requestedSelector: dkimSelector, found };
          },
        },
        {
          id: 'mtaSts',
          title: `MTA-STS _mta-sts.${domain}`,
          run: () => this.probe.resolveTxt(`_mta-sts.${domain}`),
        },
        {
          id: 'bimi',
          title: `BIMI default._bimi.${domain}`,
          run: () => this.probe.resolveTxt(`default._bimi.${domain}`),
        },
      ];

      fanOutRes = await runFanOut(
        probeSpecs,
        spec => this._runObservedProbe(stageNode, spec.id, spec.title, spec.run),
        { pool: this.pool, signal: this.shutdownSignal, keyOf: s => s.id },
      );

      if (stageNode) {
        stageNode.complete({
          succeeded: fanOutRes.succeeded,
          failed: fanOutRes.failed,
          total: fanOutRes.total,
        });
      }
    } catch (err) {
      if (stageNode) stageNode.fail(err);
      throw err;
    }

    const byKey = Object.fromEntries(fanOutRes.results.map(r => [r.key, r.value.data]));
    const timings = Object.fromEntries(fanOutRes.results.map(r => [r.key, r.value.durationMs]));

    const mxRecords = Array.isArray(byKey.mx?.records)
      ? byKey.mx.records
      : Array.isArray(byKey.mx)
        ? byKey.mx
        : [];
    const sortedMx = [...mxRecords].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
    const primaryMx = sortedMx[0]?.exchange || null;

    // Stage 2: SMTP STARTTLS probe on primary MX
    const tlsStageNode = stageParentNode
      ? stageParentNode.child({ nodeType: VOCAB.NODE_TYPES.STAGE, title: `SMTP STARTTLS (${primaryMx || 'no MX'})` })
      : null;
    if (tlsStageNode) tlsStageNode.start();

    let starttls = { status: 'no_mx', host: null, supported: null };
    try {
      if (primaryMx) {
        const slot = await this.pool.withSlot(
          () => this._runObservedProbe(tlsStageNode, 'starttls', `STARTTLS ${primaryMx}:25`, () => this.probe.checkStartTls(primaryMx)),
          { signal: this.shutdownSignal, consumerKind: 'starttls', consumerId: domain },
        );
        if (slot.ok) {
          starttls = slot.value.data;
          timings.starttls = slot.value.durationMs;
        } else {
          starttls = { status: 'port25_blocked_or_timeout', host: primaryMx, supported: null, error: slot.reason };
        }
      }
      if (tlsStageNode) tlsStageNode.complete({ status: starttls.status, host: primaryMx });
    } catch (err) {
      starttls = { status: 'port25_blocked_or_timeout', host: primaryMx, supported: null, error: err?.message || 'error' };
      if (tlsStageNode) tlsStageNode.complete({ status: starttls.status, host: primaryMx, note: err?.message });
    }

    return {
      bundle: {
        mx: { records: sortedMx },
        spf: byKey.spf || { records: [], lookupCount: 0 },
        dmarc: byKey.dmarc || { records: [] },
        dkim: byKey.dkim || { probedSelectors: selectors, requestedSelector: dkimSelector, found: [] },
        mtaSts: byKey.mtaSts || { records: [] },
        bimi: byKey.bimi || { records: [] },
        starttls,
      },
      timings,
      probeErrors: fanOutRes.errors,
    };
  }

  async _runScan({ domain, dkimSelector = null, preset = null }, ctx) {
    if (!this.openFlag) return denied('auditor is closed');

    const check = validateScanTarget({ domain, dkimSelector });
    if (!check.ok) {
      return denied(check.reason);
    }

    const cleanDomain = check.domain;
    const cleanSelector = check.dkimSelector;
    const id = this._nextId();
    const audit = new DomainAudit(id, {
      domain: cleanDomain,
      dkimSelector: cleanSelector,
      preset,
      createdAt: this.clock.iso(),
    });
    this._remember(audit);

    const auditNode = this.parentNode
      ? this.parentNode.child({
          nodeType: VOCAB.NODE_TYPES.AUDIT,
          kind: 'entity',
          title: `${cleanDomain} (${id})`,
          payload: audit.toNodeState(),
        })
      : null;
    if (auditNode) auditNode.syncState(audit.toNodeState());

    // C17a SlidingWindowRateLimiter — flood protection
    const actorKey = ctx?.actor?.name || 'public';
    const rl = this.rateLimiter.checkAndConsume(actorKey);
    if (!rl.allowed) {
      audit.apply('rateLimit', { reason: rl.reason, finishedAt: this.clock.iso() });
      if (auditNode) auditNode.syncState(audit.toNodeState());
      await this._persist(audit);
      return {
        kind: 'RateLimited',
        auditId: audit.id,
        domain: cleanDomain,
        retryAfterMs: rl.retryAfterMs,
        reason: rl.reason,
      };
    }

    const t0 = this.clock.nowMs();
    audit.apply('beginProbe', { startedAt: this.clock.iso() });
    if (auditNode) auditNode.syncState(audit.toNodeState());

    const flightKey = `${cleanDomain}|${cleanSelector || ''}`;

    const pipeline = new BudgetedStagePipeline({
      clock: this.clock,
      budgetMs: this.budgetMs,
      stages: [
        {
          name: 'probe_singleflight',
          run: async () => {
            const flight = await this.singleFlight.runWithMeta(flightKey, () =>
              this._executeProbeFlight(cleanDomain, cleanSelector, auditNode),
            );
            return {
              sharedFlight: flight.shared,
              probeResult: flight.value,
            };
          },
        },
        {
          name: 'diagnostics_scoring',
          run: async stageCtx => {
            const scoreNode = auditNode
              ? auditNode.child({ nodeType: VOCAB.NODE_TYPES.STAGE, title: `Scoring & DNS Patches (${cleanDomain})` })
              : null;
            if (scoreNode) scoreNode.start();
            try {
              audit.apply('probeFinished', {
                sharedFlight: stageCtx.sharedFlight,
                probeSummary: {
                  timings: stageCtx.probeResult.timings,
                  probeErrors: stageCtx.probeResult.probeErrors,
                },
              });
              if (auditNode) auditNode.syncState(audit.toNodeState());

              const evalRes = await this.evaluateReport({
                domain: cleanDomain,
                payloadJson: JSON.stringify(stageCtx.probeResult.bundle),
              }, ctx);
              if (!evalRes?.ok || evalRes.receipt?.kind !== 'ReportEvaluated') {
                throw new Error(evalRes?.detail?.reason || evalRes?.detail?.message || 'diagnostics evaluation error');
              }
              const report = evalRes.receipt.report;
              if (scoreNode) scoreNode.complete({ score: report.score, grade: report.grade, patches: report.patches.length });
              return { report };
            } catch (err) {
              if (scoreNode) scoreNode.fail(err);
              throw err;
            }
          },
        },
      ],
    });

    const pipeRes = await pipeline.run({}, { signal: this.shutdownSignal });

    if (!pipeRes.ok) {
      const elapsedMs = this.clock.nowMs() - t0;
      if (pipeRes.kind === 'Cancelled') {
        audit.apply('cancel', { reason: pipeRes.reason, finishedAt: this.clock.iso() });
      } else {
        audit.apply('fail', { error: pipeRes.reason || pipeRes.kind, elapsedMs, finishedAt: this.clock.iso() });
      }
      if (auditNode) auditNode.syncState(audit.toNodeState());
      await this._persist(audit);
      return denied(`audit of ${cleanDomain} did not complete: ${pipeRes.reason || pipeRes.kind}`);
    }

    const elapsedMs = this.clock.nowMs() - t0;
    const report = pipeRes.ctx.report;
    audit.apply('complete', {
      report,
      elapsedMs,
      finishedAt: this.clock.iso(),
    });
    if (auditNode) auditNode.syncState(audit.toNodeState());
    await this._persist(audit);

    this._emitTelemetry({
      event: preset ? 'preset_scan' : 'domain_scan',
      domain: cleanDomain,
      score: report.score,
      grade: report.grade,
      sharedFlight: audit.sharedFlight,
      elapsedMs,
    });

    return {
      kind: 'AuditCompleted',
      auditId: audit.id,
      domain: cleanDomain,
      elapsedMs,
      sharedFlight: audit.sharedFlight,
      timings: pipeRes.ctx.probeResult.timings,
      rateLimitRemaining: rl.remaining,
      report,
    };
  }

  explain() {
    return Object.freeze({
      rateLimiter: this.rateLimiter.explain(),
      singleFlight: this.singleFlight.explain(),
      pool: this.pool.explain(),
      storedAudits: this.audits.size,
      budgetMs: this.budgetMs,
    });
  }

  actions() {
    return [
      new ActionSpec({
        name: 'Auditor.scanDomain',
        kind: 'command',
        title: 'Audit domain',
        permission: 'auditor.scan',
        input: {
          domain: { required: true, maxLength: 253, label: 'Domain' },
          dkimSelector: { maxLength: 63, label: 'DKIM selector' },
        },
        output: ['AuditCompleted', 'RateLimited', 'Denied'],
        run: (input, ctx) => this._runScan(input, ctx),
      }),
      new ActionSpec({
        name: 'Auditor.runPreset',
        kind: 'command',
        title: 'Run preset',
        permission: 'auditor.scan',
        input: {
          preset: { required: true, oneOf: [...VOCAB.PRESET_DOMAINS], label: 'Preset' },
        },
        output: ['AuditCompleted', 'RateLimited', 'Denied'],
        run: ({ preset }, ctx) => this._runScan({ domain: preset, preset }, ctx),
      }),
      new ActionSpec({
        name: 'Auditor.inspect',
        kind: 'query',
        title: 'Inspect audit',
        permission: 'auditor.read',
        input: {
          auditId: { required: true, maxLength: 64, label: 'Audit ID' },
        },
        output: ['Audit', 'NotFound'],
        run: ({ auditId }) => {
          const audit = this.audits.get(auditId);
          if (!audit) return { kind: 'NotFound', auditId };
          return { kind: 'Audit', audit: audit.toSnapshot() };
        },
      }),
      new ActionSpec({
        name: 'Auditor.listRecent',
        kind: 'query',
        title: 'Recent audits',
        permission: 'auditor.read',
        input: {
          limit: { type: 'number', integer: true, min: 1, max: 50, label: 'Limit' },
        },
        output: ['AuditList'],
        run: ({ limit = 10 }) => {
          const ids = [...this.auditOrder].reverse().slice(0, limit);
          const items = ids.map(id => {
            const a = this.audits.get(id);
            return {
              auditId: a.id,
              domain: a.domain,
              state: a.state,
              score: a.report?.score ?? null,
              grade: a.report?.grade ?? null,
              elapsedMs: a.elapsedMs,
              sharedFlight: a.sharedFlight,
              finishedAt: a.finishedAt,
            };
          });
          return { kind: 'AuditList', items };
        },
      }),
      new ActionSpec({
        name: 'Auditor.stats',
        kind: 'query',
        title: 'Engine stats',
        permission: 'auditor.read',
        input: {},
        output: ['EngineStats'],
        run: () => ({ kind: 'EngineStats', stats: this.explain() }),
      }),
    ];
  }
}

module.exports = { Auditor };
