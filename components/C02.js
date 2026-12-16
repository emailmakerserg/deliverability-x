// C02_budgeted_stage_pipeline/index.js — single-file drop-in stage pipeline with time budget, retries, and cancellation (P20, P23, P38, P39)

function makeLocalSignal() {
  let firedReason = null;
  const listeners = new Set();
  return {
    get fired() { return firedReason; },
    fire(reason) {
      if (firedReason !== null) return false;
      firedReason = String(reason);
      for (const fn of [...listeners]) {
        try { fn(firedReason); } catch (_) { /* observer must not crash signal */ }
      }
      listeners.clear();
      return true;
    },
    onFire(fn) {
      if (firedReason !== null) { fn(firedReason); return () => {}; }
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
  };
}

class BudgetedStagePipeline {
  constructor({ clock, stages, budgetMs = null, onStage = null } = {}) {
    if (!clock || typeof clock.nowMs !== 'function' || typeof clock.timerAt !== 'function') {
      throw new Error('BudgetedStagePipeline: clock capability (nowMs, timerAt) is required');
    }
    if (!Array.isArray(stages) || stages.length === 0) {
      throw new Error('BudgetedStagePipeline: non-empty stages array is required');
    }
    for (const s of stages) {
      if (!s || !s.name || typeof s.run !== 'function') {
        throw new Error('BudgetedStagePipeline: each stage requires name and run()');
      }
    }
    this.clock = clock;
    this.stages = stages.map(s => ({
      name: String(s.name),
      run: s.run,
      maxAttempts: Math.max(1, Math.floor(s.maxAttempts ?? 1)),
    }));
    this.budgetMs = budgetMs;
    this.onStage = onStage;
    this.totalRuns = 0;
    this.succeeded = 0;
    this.timedOut = 0;
    this.cancelled = 0;
    this.failed = 0;
  }

  _emit(evt) {
    if (this.onStage) {
      try { this.onStage(evt); } catch (_) { /* observer must not crash pipeline */ }
    }
  }

  async run(initialCtx = {}, { signal = null, budgetMs = this.budgetMs } = {}) {
    this.totalRuns += 1;
    const startedAt = this.clock.nowMs();
    const deadlineMs = Number.isFinite(budgetMs) ? startedAt + Math.max(0, budgetMs) : null;
    const runSignal = makeLocalSignal();
    const ctx = { ...initialCtx };
    const trace = [];

    let stopKind = null; // 'TimedOut' | 'Cancelled'
    let stopReason = null;
    let timer = null;
    let unsubExternal = null;
    let resolveStop;
    const stopPromise = new Promise(r => { resolveStop = r; });

    const triggerStop = (kind, reason) => {
      if (stopKind) return;
      stopKind = kind;
      stopReason = reason;
      runSignal.fire(reason);
      resolveStop({ __stopped: true, kind, reason });
    };

    if (signal?.fired) {
      triggerStop('Cancelled', signal.fired);
    } else if (signal && typeof signal.onFire === 'function') {
      unsubExternal = signal.onFire(reason => triggerStop('Cancelled', reason));
    }

    if (!stopKind && deadlineMs !== null) {
      timer = this.clock.timerAt(deadlineMs);
      timer.fired.then(() => triggerStop('TimedOut', `time budget exceeded (${budgetMs} ms)`));
    }

    const finish = (ok, kind, extra = {}) => {
      if (kind === 'Completed') this.succeeded += 1;
      else if (kind === 'TimedOut') this.timedOut += 1;
      else if (kind === 'Cancelled') this.cancelled += 1;
      else this.failed += 1;
      return Object.freeze({
        ok,
        kind,
        ctx,
        trace: Object.freeze(trace),
        elapsedMs: this.clock.nowMs() - startedAt,
        ...extra,
      });
    };

    try {
      for (const stage of this.stages) {
        if (stopKind) {
          return finish(false, stopKind, { failedStage: stage.name, reason: stopReason });
        }

        let stageDone = false;
        let lastErr = null;
        for (let attempt = 1; attempt <= stage.maxAttempts; attempt += 1) {
          if (stopKind) {
            return finish(false, stopKind, { failedStage: stage.name, reason: stopReason });
          }
          const remainingMs = deadlineMs === null ? Infinity : Math.max(0, deadlineMs - this.clock.nowMs());
          const stageStarted = this.clock.nowMs();
          this._emit({ stage: stage.name, attempt, status: 'started' });

          try {
            const raceRes = await Promise.race([
              Promise.resolve().then(() => stage.run(ctx, { signal: runSignal, attempt, remainingMs })),
              stopPromise,
            ]);

            if (raceRes && raceRes.__stopped) {
              trace.push({ stage: stage.name, attempt, status: raceRes.kind === 'TimedOut' ? 'timed_out' : 'cancelled', durationMs: this.clock.nowMs() - stageStarted });
              this._emit({ stage: stage.name, attempt, status: raceRes.kind === 'TimedOut' ? 'timed_out' : 'cancelled', reason: raceRes.reason });
              return finish(false, raceRes.kind, { failedStage: stage.name, reason: raceRes.reason });
            }

            if (raceRes && typeof raceRes === 'object' && !Array.isArray(raceRes)) {
              Object.assign(ctx, raceRes);
            }
            trace.push({ stage: stage.name, attempt, status: 'succeeded', durationMs: this.clock.nowMs() - stageStarted });
            this._emit({ stage: stage.name, attempt, status: 'succeeded' });
            stageDone = true;
            break;
          } catch (err) {
            lastErr = err;
            const status = attempt < stage.maxAttempts ? 'retrying' : 'failed';
            trace.push({ stage: stage.name, attempt, status, error: err?.message || String(err), durationMs: this.clock.nowMs() - stageStarted });
            this._emit({ stage: stage.name, attempt, status, error: err?.message || String(err) });
          }
        }

        if (!stageDone) {
          return finish(false, 'StageFailed', { failedStage: stage.name, reason: lastErr?.message || String(lastErr) });
        }
      }

      return finish(true, 'Completed');
    } finally {
      if (timer) timer.cancel();
      if (unsubExternal) unsubExternal();
    }
  }

  explain() {
    return Object.freeze({
      stageCount: this.stages.length,
      stageNames: Object.freeze(this.stages.map(s => s.name)),
      totalRuns: this.totalRuns,
      succeeded: this.succeeded,
      timedOut: this.timedOut,
      cancelled: this.cancelled,
      failed: this.failed,
    });
  }
}

module.exports = { BudgetedStagePipeline };
