// C41_fault_tolerant_fan_out_aggregator/index.js — single-file drop-in scatter-gather with fault isolation

async function runFanOut(
  targets,
  worker,
  {
    pool = null,
    signal = null,
    keyOf = (target, idx) => (target && typeof target === 'object' && target.id ? String(target.id) : String(idx)),
  } = {},
) {
  if (!Array.isArray(targets)) throw new Error('runFanOut: targets must be an array');
  if (typeof worker !== 'function') throw new Error('runFanOut: worker must be a function');

  const outcomes = await Promise.all(
    targets.map(async (target, idx) => {
      const key = keyOf(target, idx);
      try {
        let value;
        if (pool && typeof pool.withSlot === 'function') {
          const slot = await pool.withSlot(() => worker(target, idx), { signal, consumerKind: 'fanout', consumerId: key });
          if (!slot.ok) {
            return { ok: false, key, target, error: slot.reason || 'slot denied' };
          }
          value = slot.value;
        } else {
          if (signal?.fired) return { ok: false, key, target, error: `cancelled: ${signal.fired}` };
          value = await worker(target, idx);
        }
        return { ok: true, key, target, value };
      } catch (err) {
        return { ok: false, key, target, error: err?.message || String(err) };
      }
    }),
  );

  const results = [];
  const errors = [];
  for (const item of outcomes) {
    if (item.ok) results.push({ key: item.key, value: item.value });
    else errors.push({ key: item.key, error: item.error });
  }

  return Object.freeze({
    ok: errors.length === 0,
    total: targets.length,
    succeeded: results.length,
    failed: errors.length,
    results,
    errors,
  });
}

module.exports = { runFanOut };
