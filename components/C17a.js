// C17a_sliding_window_rate_limiter/index.js — single-file drop-in sliding-window rate limiter backed by clock.nowMs() (P20)

class SlidingWindowRateLimiter {
  constructor({ clock, windowMs = 60_000, maxRequests = 20 } = {}) {
    if (!clock || typeof clock.nowMs !== 'function') {
      throw new Error('SlidingWindowRateLimiter: clock capability with nowMs() is required');
    }
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new Error('SlidingWindowRateLimiter: windowMs must be a positive finite number');
    }
    if (!Number.isFinite(maxRequests) || maxRequests < 1) {
      throw new Error('SlidingWindowRateLimiter: maxRequests must be >= 1');
    }
    this.clock = clock;
    this.windowMs = windowMs;
    this.maxRequests = Math.floor(maxRequests);
    this._hits = new Map(); // key -> number[]
    this.totalAllowed = 0;
    this.totalRejected = 0;
  }

  _activeHits(key, now) {
    const cutoff = now - this.windowMs;
    const raw = this._hits.get(key);
    if (!raw || raw.length === 0) return [];
    const active = raw.filter(t => t > cutoff);
    if (active.length === 0) this._hits.delete(key);
    else if (active.length !== raw.length) this._hits.set(key, active);
    return active;
  }

  peek(key) {
    const k = String(key ?? 'default');
    const now = this.clock.nowMs();
    const active = this._activeHits(k, now);
    if (active.length >= this.maxRequests) {
      const retryAfterMs = Math.max(1, active[0] + this.windowMs - now);
      return Object.freeze({ allowed: false, count: active.length, remaining: 0, retryAfterMs });
    }
    return Object.freeze({
      allowed: true,
      count: active.length,
      remaining: this.maxRequests - active.length,
      retryAfterMs: 0,
    });
  }

  checkAndConsume(key) {
    const k = String(key ?? 'default');
    const now = this.clock.nowMs();
    const active = this._activeHits(k, now);
    if (active.length >= this.maxRequests) {
      this.totalRejected += 1;
      const retryAfterMs = Math.max(1, active[0] + this.windowMs - now);
      return Object.freeze({
        allowed: false,
        remaining: 0,
        retryAfterMs,
        reason: `rate limit exceeded: ${this.maxRequests} requests per ${Math.round(this.windowMs / 1000)}s`,
      });
    }
    active.push(now);
    this._hits.set(k, active);
    this.totalAllowed += 1;
    return Object.freeze({
      allowed: true,
      remaining: this.maxRequests - active.length,
      retryAfterMs: 0,
      reason: null,
    });
  }

  prune() {
    const now = this.clock.nowMs();
    const before = this._hits.size;
    for (const k of [...this._hits.keys()]) this._activeHits(k, now);
    return before - this._hits.size;
  }

  reset(key = undefined) {
    if (key === undefined) this._hits.clear();
    else this._hits.delete(String(key));
  }

  snapshot() {
    this.prune();
    const entries = {};
    for (const [k, hits] of this._hits.entries()) entries[k] = [...hits];
    return { hits: entries, totalAllowed: this.totalAllowed, totalRejected: this.totalRejected };
  }

  restore(snap) {
    if (!snap || typeof snap !== 'object') return;
    this._hits.clear();
    if (snap.hits && typeof snap.hits === 'object') {
      for (const [k, arr] of Object.entries(snap.hits)) {
        if (Array.isArray(arr)) this._hits.set(k, arr.filter(Number.isFinite));
      }
    }
    if (Number.isFinite(snap.totalAllowed)) this.totalAllowed = snap.totalAllowed;
    if (Number.isFinite(snap.totalRejected)) this.totalRejected = snap.totalRejected;
    this.prune();
  }

  explain() {
    return Object.freeze({
      windowMs: this.windowMs,
      maxRequests: this.maxRequests,
      trackedKeys: this._hits.size,
      totalAllowed: this.totalAllowed,
      totalRejected: this.totalRejected,
    });
  }
}

module.exports = { SlidingWindowRateLimiter };
