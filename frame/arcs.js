// frame/arcs.js — reference code from app-frame-canon.md, section 4
const ELSE = Object.freeze({ name: 'else', holds: () => true });

function arc(name, input, from, guard, to, event, body = () => ({})) {
  return Object.freeze({ name, input, from: Object.freeze([...from]), guard, to, event, body });
}

function derive(arcs) {
  const states = [...new Set(arcs.flatMap(a => [...a.from, a.to]))];
  const inputs = [...new Set(arcs.map(a => a.input))];
  const table = Object.fromEntries(states.map(s => [s, {}]));
  for (const a of arcs) for (const s of a.from) (table[s][a.input] = table[s][a.input] || []).push(a);
  const from = Object.fromEntries(inputs.map(i => [i, states.filter(s => table[s][i])]));
  const terminal = states.filter(s => Object.keys(table[s]).length === 0);
  const graph = arcs.flatMap(a => a.from.map(s => ({ arc: a.name, input: a.input, from: s, guard: a.guard.name, to: a.to })));
  return { arcs, states, inputs, table, from, terminal, graph };
}

function choose(derived, state, input, subject, facts) {    // first arc in order whose guard holds; empty cell -> null
  return ((derived.table[state] || {})[input] || []).find(a => a.guard.holds(subject, facts)) || null;
}

function orderProblems(derived) {                           // ordering lock: exactly one ELSE and it must be last; no duplicate guards
  const problems = [];
  for (const state of derived.states) for (const [input, cell] of Object.entries(derived.table[state])) {
    const elseAt = cell.map((a, i) => (a.guard === ELSE ? i : -1)).filter(i => i >= 0);
    if (elseAt.length !== 1) problems.push(`${state} × ${input}: must have exactly one ELSE guard`);
    else if (elseAt[0] !== cell.length - 1) problems.push(`${state} × ${input}: ELSE guard must be last`);
    if (new Set(cell.map(a => a.guard.name)).size !== cell.length) problems.push(`${state} × ${input}: duplicate guard`);
  }
  return problems;
}

function deadEnds(derived) {                                // liveness lock: states with no path to any terminal state
  const terminals = new Set(derived.terminal);
  if (!terminals.size) return [...derived.states];
  const rev = Object.fromEntries(derived.states.map(s => [s, []]));
  for (const a of derived.arcs) for (const s of a.from) rev[a.to].push(s);
  const canEscape = new Set(terminals);
  const queue = [...terminals];
  while (queue.length) {
    const cur = queue.shift();
    for (const prev of rev[cur] || []) {
      if (!canEscape.has(prev)) { canEscape.add(prev); queue.push(prev); }
    }
  }
  return derived.states.filter(s => !canEscape.has(s));
}

function hasDeadEnd(derived) { return deadEnds(derived).length > 0; }

module.exports = { ELSE, arc, derive, choose, orderProblems, deadEnds, hasDeadEnd };
