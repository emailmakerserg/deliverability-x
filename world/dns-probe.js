// world/dns-probe.js — real network capability using native node:dns/promises, node:net, node:tls
// + built-in deterministic demo-broken.example case (offline, for instant error & patch demo)
const dns = require('node:dns/promises');
const net = require('node:net');
const tls = require('node:tls');

const DEMO_BROKEN_MX = Object.freeze({
  'demo-broken.example': [
    { exchange: 'mail.demo-broken.example', priority: 10 },
  ],
});

const DEMO_BROKEN_TXT = Object.freeze({
  'demo-broken.example': [
    'v=spf1 include:_spf-corp.demo-broken.example include:_spf-mktg.demo-broken.example include:_spf-crm.demo-broken.example include:_spf-support.demo-broken.example mx a +all',
    'v=spf1 include:_spf-legacy.demo-broken.example ~all',
  ],
  '_spf-corp.demo-broken.example': [
    'v=spf1 include:_net1.demo-broken.example include:_net2.demo-broken.example ip4:203.0.113.0/24 ~all',
  ],
  '_net1.demo-broken.example': [
    'v=spf1 a:smtp1.demo-broken.example ip4:198.51.100.10 ~all',
  ],
  '_net2.demo-broken.example': [
    'v=spf1 ip4:198.51.100.20 ~all',
  ],
  '_spf-mktg.demo-broken.example': [
    'v=spf1 include:_esp.demo-broken.example mx ~all',
  ],
  '_esp.demo-broken.example': [
    'v=spf1 ip4:192.0.2.0/24 ~all',
  ],
  '_spf-crm.demo-broken.example': [
    'v=spf1 include:_crm-eu.demo-broken.example ~all',
  ],
  '_crm-eu.demo-broken.example': [
    'v=spf1 ip4:203.0.113.50 ~all',
  ],
  '_spf-support.demo-broken.example': [
    'v=spf1 ip4:203.0.113.80 ~all',
  ],
  '_dmarc.demo-broken.example': [
    'v=DMARC1; p=none',
  ],
});

function isDemoBrokenHost(host) {
  const h = String(host || '').toLowerCase();
  return h === 'demo-broken.example' || h.endsWith('.demo-broken.example');
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`${label}: timeout after ${ms}ms`);
      err.code = 'ETIMEDOUT';
      reject(err);
    }, ms);
    if (typeof timer.unref === 'function') timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function readSmtpResponse(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buffer = '';
    const onData = chunk => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      // Check whether the multiline SMTP response is complete (3-digit code + space)
      for (let i = lines.length - 2; i >= 0; i -= 1) {
        const line = lines[i];
        if (/^\d{3} /.test(line)) {
          cleanup();
          return resolve(buffer.trim());
        }
      }
    };
    const onError = err => { cleanup(); reject(err); };
    const onClose = () => { cleanup(); reject(Object.assign(new Error('SMTP connection closed'), { code: 'ECONNRESET' })); };
    const timer = setTimeout(() => {
      cleanup();
      reject(Object.assign(new Error('SMTP read timeout'), { code: 'ETIMEDOUT' }));
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    const cleanup = () => {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    };

    socket.on('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

async function probeSmtpStartTls(mxHost, { port = 25, timeoutMs = 3200 } = {}) {
  if (isDemoBrokenHost(mxHost)) {
    return {
      status: 'unsupported',
      host: mxHost,
      supported: false,
      banner: '220 mail.demo-broken.example ESMTP Postfix (plaintext only)',
      latencyMs: 14,
    };
  }

  const startedAt = Date.now();
  let tcpSocket = null;
  let tlsSocket = null;

  try {
    tcpSocket = await withTimeout(
      new Promise((resolve, reject) => {
        const sock = net.createConnection({ host: mxHost, port });
        sock.once('connect', () => resolve(sock));
        sock.once('error', reject);
      }),
      timeoutMs,
      `TCP ${mxHost}:${port}`,
    );

    const remaining = () => Math.max(400, timeoutMs - (Date.now() - startedAt));
    const banner = await readSmtpResponse(tcpSocket, remaining());
    if (!banner.startsWith('220')) {
      return {
        status: 'port25_blocked_or_timeout',
        host: mxHost,
        supported: null,
        banner: banner.slice(0, 160),
        error: 'UNEXPECTED_BANNER',
      };
    }

    tcpSocket.write('EHLO deliverability-x.local\r\n');
    const ehlo = await readSmtpResponse(tcpSocket, remaining());
    const hasStartTls = /(?:^|\n)250[- ]STARTTLS\b/i.test(ehlo);

    if (!hasStartTls) {
      try { tcpSocket.write('QUIT\r\n'); } catch (_) {}
      return {
        status: 'unsupported',
        host: mxHost,
        supported: false,
        banner: banner.split(/\r?\n/)[0].slice(0, 160),
        latencyMs: Date.now() - startedAt,
      };
    }

    tcpSocket.write('STARTTLS\r\n');
    const startResp = await readSmtpResponse(tcpSocket, remaining());
    if (!startResp.startsWith('220')) {
      return {
        status: 'unsupported',
        host: mxHost,
        supported: false,
        banner: banner.split(/\r?\n/)[0].slice(0, 160),
        error: `STARTTLS_REJECTED: ${startResp.slice(0, 80)}`,
        latencyMs: Date.now() - startedAt,
      };
    }

    tlsSocket = await withTimeout(
      new Promise((resolve, reject) => {
        const sock = tls.connect({
          socket: tcpSocket,
          servername: mxHost,
          rejectUnauthorized: false,
        });
        sock.once('secureConnect', () => resolve(sock));
        sock.once('error', reject);
      }),
      remaining(),
      `TLS ${mxHost}`,
    );

    const protocol = tlsSocket.getProtocol ? tlsSocket.getProtocol() : null;
    const cipherObj = tlsSocket.getCipher ? tlsSocket.getCipher() : null;
    const cert = tlsSocket.getPeerCertificate ? tlsSocket.getPeerCertificate() : {};
    const authorized = Boolean(tlsSocket.authorized);

    try { tlsSocket.write('QUIT\r\n'); } catch (_) {}

    return {
      status: 'supported',
      host: mxHost,
      supported: true,
      banner: banner.split(/\r?\n/)[0].slice(0, 160),
      tlsProtocol: protocol,
      cipher: cipherObj?.name || null,
      certSubject: cert?.subject?.CN || null,
      certIssuer: cert?.issuer?.O || cert?.issuer?.CN || null,
      certValidTo: cert?.valid_to || null,
      certAuthorized: authorized,
      latencyMs: Date.now() - startedAt,
    };
  } catch (err) {
    return {
      status: 'port25_blocked_or_timeout',
      host: mxHost,
      supported: null,
      error: err?.code || err?.message || 'TIMEOUT',
      latencyMs: Date.now() - startedAt,
    };
  } finally {
    if (tlsSocket && !tlsSocket.destroyed) tlsSocket.destroy();
    if (tcpSocket && !tcpSocket.destroyed) tcpSocket.destroy();
  }
}

function createDnsProbe({ dnsTimeoutMs = 3000, smtpTimeoutMs = 3200 } = {}) {
  return {
    async resolveMx(domain) {
      const host = String(domain || '').toLowerCase();
      if (isDemoBrokenHost(host)) {
        return { records: (DEMO_BROKEN_MX[host] || []).map(r => ({ ...r })) };
      }
      try {
        const res = await withTimeout(dns.resolveMx(host), dnsTimeoutMs, `MX ${host}`);
        const records = res
          .map(r => ({ exchange: String(r.exchange || '').replace(/\.$/, '').toLowerCase(), priority: r.priority }))
          .sort((a, b) => a.priority - b.priority);
        return { records };
      } catch (err) {
        if (['ENOTFOUND', 'ENODATA', 'NODATA', 'NOTFOUND'].includes(err?.code)) {
          return { records: [], code: err.code };
        }
        return { records: [], code: err?.code || 'DNS_ERROR', error: err?.message };
      }
    },

    async resolveTxt(hostname) {
      const host = String(hostname || '').toLowerCase();
      if (isDemoBrokenHost(host)) {
        return { records: [...(DEMO_BROKEN_TXT[host] || [])] };
      }
      try {
        const chunks = await withTimeout(dns.resolveTxt(host), dnsTimeoutMs, `TXT ${host}`);
        const records = chunks.map(parts => (Array.isArray(parts) ? parts.join('') : String(parts)));
        return { records };
      } catch (err) {
        if (['ENOTFOUND', 'ENODATA', 'NODATA', 'NOTFOUND'].includes(err?.code)) {
          return { records: [], code: err.code };
        }
        return { records: [], code: err?.code || 'DNS_ERROR', error: err?.message };
      }
    },

    checkStartTls(mxHost) {
      return probeSmtpStartTls(mxHost, { timeoutMs: smtpTimeoutMs });
    },
  };
}

module.exports = { createDnsProbe, DEMO_BROKEN_MX, DEMO_BROKEN_TXT };
