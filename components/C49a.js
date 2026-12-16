// C49a_single_flight_gate/index.js — single-file drop-in concurrent call deduplication by key (singleflight)

class SingleFlightGate {
  constructor({ onCoalesced = null } = {}) {
    this.onCoalesced = onCoalesced;
    this._inFlight = new Map(); // key -> Promise
    this.executions = 0;
    this.coalesced = 0;
    this.errors = 0;
  }

  has(key) {
    return this._inFlight.has(String(key));
  }

  async runWithMeta(key, fn) {
    const k = String(key);
    if (!k) throw new Error('SingleFlightGate: key must be non-empty');
    if (typeof fn !== 'function') throw new Error('SingleFlightGate: fn must be a function');

    const existing = this._inFlight.get(k);
    if (existing) {
      this.coalesced += 1;
      if (this.onCoalesced) {
        try { this.onCoalesced(k); } catch (_) { /* observer must not crash flight */ }
      }
      const value = await existing;
      return { key: k, value, shared: true };
    }

    this.executions += 1;
    const flight = Promise.resolve()
      .then(() => fn())
      .catch(err => {
        this.errors += 1;
        throw err;
      })
      .finally(() => {
        if (this._inFlight.get(k) === flight) this._inFlight.delete(k);
      });

    this._inFlight.set(k, flight);
    const value = await flight;
    return { key: k, value, shared: false };
  }

  async run(key, fn) {
    const { value } = await this.runWithMeta(key, fn);
    return value;
  }

  explain() {
    return Object.freeze({
      inFlight: this._inFlight.size,
      executions: this.executions,
      coalesced: this.coalesced,
      errors: this.errors,
    });
  }
}

module.exports = { SingleFlightGate };
