// test/frame-primitives.test.js — frame primitive locks: ActionSpec (integer/min/max/internal), anySignal, acquireAll (P22, P48)
const test = require('node:test');
const assert = require('node:assert/strict');
const { ActionSpec, routesFrom } = require('../frame/action-spec');
const { makeSignal, anySignal } = require('../frame/signal');
const { ResourcePool, acquireAll } = require('../frame/waiting');

test('ActionSpec: integer/min/max, digits in verb name, and internal filtering in routesFrom (P48)', async () => {
  const pub = new ActionSpec({
    name: 'Pay.cutoverV2',
    permission: 'pay.write',
    input: { amount: { required: true, type: 'number', integer: true, min: 1, max: 1000 } },
    output: ['Ok'],
    run: input => ({ kind: 'Ok', amount: input.amount }),
  });
  const priv = new ActionSpec({
    name: 'Pay.settleInternal',
    permission: 'pay.internal',
    internal: true,
    input: {},
    output: ['Ok'],
    run: () => ({ kind: 'Ok' }),
  });

  const ctx = { actor: { name: 'op', rights: ['pay.write', 'pay.internal'] } };
  assert.equal((await pub.call({ amount: 10.5 }, ctx)).code, 'bad_input');
  assert.equal((await pub.call({ amount: 0 }, ctx)).code, 'bad_input');
  assert.equal((await pub.call({ amount: 1001 }, ctx)).code, 'bad_input');
  assert.equal((await pub.call({ amount: 500 }, ctx)).ok, true);

  const routes = routesFrom([pub, priv]);
  assert.deepEqual(routes.map(r => r.passport.name), ['Pay.cutoverV2']);
});

test('ActionSpec: type boolean accepts true/false and "true"/"false" strings while rejecting junk (P48)', async () => {
  const spec = new ActionSpec({
    name: 'Flags.set',
    permission: 'flags.write',
    input: {
      active: { required: true, type: 'boolean' },
      silent: { type: 'boolean' },
    },
    output: ['Ok'],
    run: input => ({ kind: 'Ok', ...input }),
  });
  const ctx = { actor: { name: 'op', rights: ['flags.write'] } };
  assert.equal((await spec.call({}, ctx)).code, 'bad_input');
  assert.equal((await spec.call({ active: 'yes' }, ctx)).code, 'bad_input');
  assert.equal((await spec.call({ active: 1 }, ctx)).code, 'bad_input');
  const r1 = await spec.call({ active: false, silent: 'true' }, ctx);
  assert.equal(r1.ok, true);
  assert.equal(r1.receipt.active, false);
  assert.equal(r1.receipt.silent, true);
});

test('anySignal: combines multiple signals and unsubscribes cleanly', () => {
  const s1 = makeSignal();
  const s2 = makeSignal();
  const both = anySignal(s1, s2);
  assert.equal(both.fired, null);
  s2.fire('pause');
  assert.equal(both.fired, 'pause');
  both.dispose();
});

test('acquireAll: acquires 2 pools in canonical order without deadlock under crossed requests (P22)', async () => {
  const pools = {
    gpu: new ResourcePool({ nodeType: 'Gpu', title: 'GPU', size: 1 }),
    db: new ResourcePool({ nodeType: 'Db', title: 'DB', size: 1 }),
  };
  const sig = makeSignal();
  const done = [];
  await Promise.all([
    acquireAll(pools, ['gpu', 'db'], sig, async () => { done.push('A'); }),
    acquireAll(pools, ['db', 'gpu'], sig, async () => { done.push('B'); }),
  ]);
  assert.deepEqual(done.sort(), ['A', 'B']);
  assert.equal(pools.gpu.free, 1);
  assert.equal(pools.db.free, 1);
});

test('package.json imports: #frame/* resolves regardless of cartridge nesting depth', () => {
  const viaSubpath = require('#frame/action-spec');
  assert.equal(viaSubpath.ActionSpec, ActionSpec);
});

test('WebServer: rawHandlers for binary streams and configurable bodyLimit (P9)', async () => {
  const { WebServer } = require('../transport/web-server');
  const pub = new ActionSpec({
    name: 'Echo.put', permission: 'echo.write',
    input: { text: { required: true, maxLength: 100000 } },
    output: ['Ok'],
    run: ({ text }) => ({ kind: 'Ok', len: text.length }),
  });
  const srv = new WebServer({
    port: 0, publicDir: __dirname, streams: {}, routes: routesFrom([pub]),
    actor: { name: 'op', rights: ['echo.write'] },
    bodyLimit: 128 * 1024,
    rawHandlers: [
      async (req, res, url) => {
        if (req.method === 'GET' && url.pathname === '/raw/bin') {
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
          res.end(Buffer.from([0x25, 0x50, 0x44, 0x46]));
          return true;
        }
        return false;
      },
    ],
  });
  await srv.start();
  try {
    const base = srv.address();
    const raw = await fetch(`${base}/raw/bin`);
    assert.equal(raw.status, 200);
    assert.equal(Buffer.from(await raw.arrayBuffer()).toString('ascii'), '%PDF');

    const big = 'x'.repeat(70000); // > 64KB, yet < 128KB
    const res = await fetch(`${base}/api/echo/put`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: big }),
    }).then(r => r.json());
    assert.equal(res.ok, true);
    assert.equal(res.receipt.len, 70000);
  } finally {
    await srv.stop();
  }
});
