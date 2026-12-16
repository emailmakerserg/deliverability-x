// domains/auditor/audit-entity.js — DomainAudit state-machine entity (P49, declarative ARCS)
const { ELSE, arc, derive, choose } = require('#frame/arcs');

const ARCS = [
  arc('start_probe', 'beginProbe', ['queued'], ELSE, 'probing', 'ProbeStarted', (a, f) => {
    a.startedAt = f.startedAt || a.startedAt;
  }),
  arc('reject_rate_limit', 'rateLimit', ['queued'], ELSE, 'rate_limited', 'AuditRateLimited', (a, f) => {
    a.reason = f.reason || 'rate_limited';
    a.finishedAt = f.finishedAt || null;
  }),
  arc('finish_probe', 'probeFinished', ['probing'], ELSE, 'scoring', 'ProbeFinished', (a, f) => {
    a.sharedFlight = Boolean(f.sharedFlight);
    a.probeSummary = f.probeSummary || null;
  }),
  arc('complete_audit', 'complete', ['scoring'], ELSE, 'completed', 'AuditCompleted', (a, f) => {
    a.report = f.report || null;
    a.elapsedMs = Number.isFinite(f.elapsedMs) ? f.elapsedMs : 0;
    a.finishedAt = f.finishedAt || null;
  }),
  arc('fail_audit', 'fail', ['queued', 'probing', 'scoring'], ELSE, 'failed', 'AuditFailed', (a, f) => {
    a.error = f.error || 'unknown_error';
    a.elapsedMs = Number.isFinite(f.elapsedMs) ? f.elapsedMs : 0;
    a.finishedAt = f.finishedAt || null;
  }),
  arc('cancel_audit', 'cancel', ['queued', 'probing', 'scoring'], ELSE, 'cancelled', 'AuditCancelled', (a, f) => {
    a.reason = f.reason || 'cancelled';
    a.finishedAt = f.finishedAt || null;
  }),
];

const AUTOMATON = derive(ARCS);
const TERMINAL = new Set(AUTOMATON.terminal);

class DomainAudit {
  constructor(id, { domain, dkimSelector = null, preset = null, createdAt = null } = {}) {
    this.id = id;
    this.domain = domain;
    this.dkimSelector = dkimSelector;
    this.preset = preset;
    this.state = 'queued';
    this.version = 1;
    this.createdAt = createdAt;
    this.startedAt = null;
    this.finishedAt = null;
    this.elapsedMs = 0;
    this.sharedFlight = false;
    this.probeSummary = null;
    this.report = null;
    this.error = null;
    this.reason = null;
  }

  isClosed() {
    return TERMINAL.has(this.state);
  }

  apply(input, facts = {}) {
    const chosen = choose(AUTOMATON, this.state, input, this, facts);
    if (!chosen) {
      throw new Error(`DomainAudit(${this.id}): transition ${input} from state ${this.state} is forbidden`);
    }
    const from = this.state;
    chosen.body(this, facts);
    this.state = chosen.to;
    this.version += 1;
    return {
      arc: chosen.name,
      event: chosen.event,
      from,
      to: this.state,
      version: this.version,
    };
  }

  toNodeState() {
    return {
      id: this.id,
      domain: this.domain,
      state: this.state,
      version: this.version,
      score: this.report?.score ?? null,
      grade: this.report?.grade ?? null,
      elapsedMs: this.elapsedMs,
      sharedFlight: this.sharedFlight,
      patchCount: this.report?.patches?.length ?? 0,
      spfLookups: this.report?.checks?.spf?.lookupCount ?? null,
      error: this.error,
      reason: this.reason,
    };
  }

  toSnapshot() {
    return {
      id: this.id,
      domain: this.domain,
      dkimSelector: this.dkimSelector,
      preset: this.preset,
      state: this.state,
      version: this.version,
      createdAt: this.createdAt,
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      elapsedMs: this.elapsedMs,
      sharedFlight: this.sharedFlight,
      probeSummary: this.probeSummary,
      report: this.report,
      error: this.error,
      reason: this.reason,
    };
  }

  static fromSnapshot(snap) {
    const audit = new DomainAudit(snap.id, {
      domain: snap.domain,
      dkimSelector: snap.dkimSelector ?? null,
      preset: snap.preset ?? null,
      createdAt: snap.createdAt ?? null,
    });
    audit.state = snap.state;
    audit.version = snap.version || 1;
    audit.startedAt = snap.startedAt ?? null;
    audit.finishedAt = snap.finishedAt ?? null;
    audit.elapsedMs = snap.elapsedMs || 0;
    audit.sharedFlight = Boolean(snap.sharedFlight);
    audit.probeSummary = snap.probeSummary ?? null;
    audit.report = snap.report ?? null;
    audit.error = snap.error ?? null;
    audit.reason = snap.reason ?? null;
    return audit;
  }
}

module.exports = { DomainAudit, ARCS, AUTOMATON };
