// frame/signal.js — reference code from app-frame-canon.md, section 3
function makeSignal() {
  const listeners = new Set();
  return {
    fired: null,                                            // reason once fired
    fire(reason) { if (this.fired) return; this.fired = reason; for (const listener of [...listeners]) listener(reason); },
    onFire(listener) { if (this.fired) listener(this.fired); else listeners.add(listener); return () => listeners.delete(listener); },
  };
}

function anySignal(...signals) {                            // compose multiple signals (e.g., ctx.signal + pauseSignal)
  const combined = makeSignal();
  const unsubs = signals.filter(Boolean).map(s => s.onFire(reason => combined.fire(reason)));
  combined.dispose = () => { for (const off of unsubs) off(); };
  return combined;
}

function sleepUnlessFired(clock, ms, signal) {              // signal-aware sleep: null if completed, otherwise fire reason
  return new Promise(resolve => {
    const timer = clock.timerAt(clock.nowMs() + ms);
    const off = signal.onFire(reason => { timer.cancel(); resolve(reason); });
    timer.fired.then(() => { off(); resolve(null); });
  });
}

module.exports = { makeSignal, anySignal, sleepUnlessFired };
