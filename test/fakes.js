// test/fakes.js — world test doubles for DeliverabilityX (app-frame-canon.md §3)
const { memoryStore } = require('../world/store-memory');
const { DEMO_BROKEN_MX, DEMO_BROKEN_TXT } = require('../world/dns-probe');
const { assemble, boot, ALL_RIGHTS } = require('../assembly');

const turn = () => new Promise(resolve => setImmediate(resolve));

function fakeClock(startMs = Date.UTC(2026, 0, 1, 9)) {
  let now = startMs, seq = 0, timers = [];
  const clock = {
    nowMs: () => now,
    iso: () => new Date(now).toISOString(),
    advance(ms) {
      now += ms;
    },
    timerAt(atMs) {
      const timer = { at: atMs, seq: seq++ };
      const fired = new Promise(resolve => { timer.resolve = resolve; });
      timers.push(timer);
      return { fired, cancel: () => { timers = timers.filter(t => t !== timer); } };
    },
    sleep(ms) { return this.timerAt(now + ms).fired; },
    pending: () => timers.length,
    async step() {
      await turn();
      if (!timers.length) return false;
      const next = [...timers].sort((a, b) => a.at - b.at || a.seq - b.seq)[0];
      timers = timers.filter(t => t !== next);
      now = Math.max(now, next.at);
      next.resolve();
      await turn();
      return true;
    },
    async runUntil(condition, what = 'condition') {
      await turn();
      for (let guard = 0; !condition(); guard += 1) {
        if (guard > 10000 || !(await clock.step())) throw new Error(`clock: timers exhausted before ${what} occurred`);
      }
    },
  };
  return clock;
}

function scriptedChance(script = {}) {
  const queues = Object.fromEntries(Object.entries(script).map(([name, answers]) => [name, [...answers]]));
  return { happens: (name, rate) => (queues[name]?.length ? queues[name].shift() : rate >= 0.5) };
}

const DEFAULT_FAKE_MX = {
  ...DEMO_BROKEN_MX,
  'healthy.example': [
    { exchange: 'aspmx.l.google.com', priority: 1 },
    { exchange: 'alt1.aspmx.l.google.com', priority: 5 },
  ],
  'github.com': [
    { exchange: 'aspmx.l.google.com', priority: 1 },
    { exchange: 'alt1.aspmx.l.google.com', priority: 5 },
  ],
  'gmail.com': [
    { exchange: 'gmail-smtp-in.l.google.com', priority: 5 },
  ],
  'cloudflare.com': [
    { exchange: 'aspmx.l.google.com', priority: 1 },
  ],
};

const STRONG_RSA_PUB = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'A'.repeat(320);

const DEFAULT_FAKE_TXT = {
  ...DEMO_BROKEN_TXT,
  'healthy.example': ['v=spf1 include:_spf.healthy.example -all'],
  '_spf.healthy.example': ['v=spf1 ip4:198.51.100.0/24 -all'],
  '_dmarc.healthy.example': ['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@healthy.example; adkim=s; aspf=s'],
  'google._domainkey.healthy.example': [`v=DKIM1; k=rsa; p=${STRONG_RSA_PUB}`],
  '_mta-sts.healthy.example': ['v=STSv1; id=20260101T000000'],
  'default._bimi.healthy.example': ['v=BIMI1; l=https://healthy.example/logo.svg; a=https://healthy.example/cert.pem'],

  'github.com': ['v=spf1 ip4:192.30.252.0/22 include:_spf.google.com ~all'],
  '_spf.google.com': ['v=spf1 include:_netblocks.google.com ~all'],
  '_netblocks.google.com': ['v=spf1 ip4:35.190.247.0/24 ~all'],
  '_dmarc.github.com': ['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@github.com'],
  'google._domainkey.github.com': [`v=DKIM1; k=rsa; p=${STRONG_RSA_PUB}`],
  '_mta-sts.github.com': ['v=STSv1; id=20250101'],

  'gmail.com': ['v=spf1 redirect=_spf.google.com'],
  '_dmarc.gmail.com': ['v=DMARC1; p=none; sp=quarantine; rua=mailto:mailauth-reports@google.com'],
  '_mta-sts.gmail.com': ['v=STSv1; id=20190429T010101'],

  'cloudflare.com': ['v=spf1 include:_spf.mx.cloudflare.net -all'],
  '_spf.mx.cloudflare.net': ['v=spf1 ip4:104.30.0.0/19 ~all'],
  '_dmarc.cloudflare.com': ['v=DMARC1; p=reject; rua=mailto:dmarc@cloudflare.com'],
  'google._domainkey.cloudflare.com': [`v=DKIM1; k=rsa; p=${STRONG_RSA_PUB}`],
};

function fakeProbe({ mx = {}, txt = {}, starttls = {}, onCall = null, delayMs = 0 } = {}) {
  const mxMap = { ...DEFAULT_FAKE_MX, ...mx };
  const txtMap = { ...DEFAULT_FAKE_TXT, ...txt };
  const tlsMap = {
    'mail.demo-broken.example': {
      status: 'unsupported',
      host: 'mail.demo-broken.example',
      supported: false,
      banner: '220 mail.demo-broken.example ESMTP',
      latencyMs: 5,
    },
    ...starttls,
  };
  const calls = { resolveMx: [], resolveTxt: [], checkStartTls: [] };

  const maybeDelay = async () => {
    if (delayMs > 0) await new Promise(r => setTimeout(r, delayMs));
  };

  return {
    calls,
    async resolveMx(domain) {
      const h = String(domain).toLowerCase();
      calls.resolveMx.push(h);
      if (onCall) await onCall('resolveMx', h);
      await maybeDelay();
      return { records: (mxMap[h] || []).map(r => ({ ...r })) };
    },
    async resolveTxt(host) {
      const h = String(host).toLowerCase();
      calls.resolveTxt.push(h);
      if (onCall) await onCall('resolveTxt', h);
      await maybeDelay();
      return { records: [...(txtMap[h] || [])] };
    },
    async checkStartTls(mxHost) {
      const h = String(mxHost).toLowerCase();
      calls.checkStartTls.push(h);
      if (onCall) await onCall('checkStartTls', h);
      await maybeDelay();
      if (Object.hasOwn(tlsMap, h)) return { ...tlsMap[h] };
      return {
        status: 'supported',
        host: h,
        supported: true,
        banner: `220 ${h} ESMTP`,
        tlsProtocol: 'TLSv1.3',
        cipher: 'TLS_AES_256_GCM_SHA384',
        certSubject: h,
        certIssuer: 'GTS CA 1C3',
        certValidTo: 'Dec 31 23:59:59 2027 GMT',
        certAuthorized: true,
        latencyMs: 12,
      };
    },
  };
}

function fakeTelemetry() {
  const events = [];
  return {
    events,
    record(entry) { events.push(entry); },
  };
}

const OPERATOR = Object.freeze({ name: 'operator', rights: ALL_RIGHTS });

function buildTestSystem({ store = memoryStore(), probe = fakeProbe(), telemetry = fakeTelemetry(), declaration } = {}) {
  const clock = fakeClock();
  const chance = scriptedChance();
  const system = boot(assemble({ clock, chance, probe, store, telemetry }, { port: 0, ...(declaration || {}) }));
  return { system, clock, probe, store, telemetry, ctx: { actor: OPERATOR } };
}

module.exports = {
  turn,
  fakeClock,
  scriptedChance,
  fakeProbe,
  fakeTelemetry,
  STRONG_RSA_PUB,
  OPERATOR,
  buildTestSystem,
};
