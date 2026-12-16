// public/app.js — DeliverabilityX client UI + live ProcessTree SSE mirror (MirrorKit)
(function () {
  const esc = t => String(t ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));

  const $ = id => document.getElementById(id);

  const formEl = $('scan-form');
  const domainInput = $('domain-input');
  const selectorInput = $('selector-input');
  const scanBtn = $('scan-btn');
  const bannerEl = $('status-banner');
  const reportRoot = $('report-root');

  let activeDomain = null;

  function sendTelemetry(payload) {
    try {
      const qs = new URLSearchParams(location.search);
      const body = {
        app: 'deliverability-x-en',
        ...payload,
        utmSource: qs.get('utm_source') || undefined,
      };
      fetch('./api/telemetry', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        keepalive: true,
      }).catch(() => {});
    } catch (_) {}
  }

  function showBanner(text, kind = 'info') {
    bannerEl.textContent = text;
    bannerEl.className = `dx-banner ${kind}`;
    bannerEl.classList.remove('hidden');
  }

  function hideBanner() {
    bannerEl.classList.add('hidden');
  }

  function statusPill(status, labelOverride = null) {
    const map = {
      pass: { cls: 'dx-pill-emerald', txt: 'PASS' },
      warn: { cls: 'dx-pill-amber', txt: 'WARN' },
      fail: { cls: 'dx-pill-rose', txt: 'FAIL' },
      inconclusive: { cls: 'dx-pill-cyan', txt: 'NEUTRAL' },
      info: { cls: 'dx-pill-muted', txt: 'INFO' },
    };
    const item = map[status] || map.info;
    return `<span class="dx-pill ${item.cls}">${esc(labelOverride || item.txt)}</span>`;
  }

  function severityPill(sev) {
    if (sev === 'critical') return '<span class="dx-pill dx-pill-rose">CRITICAL</span>';
    if (sev === 'warn') return '<span class="dx-pill dx-pill-amber">WARN</span>';
    if (sev === 'recommended') return '<span class="dx-pill dx-pill-cyan">RECOMMENDED</span>';
    return '<span class="dx-pill dx-pill-muted">INFO</span>';
  }

  function gradeClass(grade) {
    const g = String(grade || 'F').toLowerCase()[0];
    if (['a', 'b', 'c', 'd', 'f'].includes(g)) return `grade-${g}`;
    return 'grade-f';
  }

  function renderSpfTree(node) {
    if (!node) return '';
    const badge = node.loop
      ? ' <span class="loop">[LOOP]</span>'
      : node.voidLookup
        ? ' <span class="loop">[VOID]</span>'
        : node.truncated
          ? ' <span class="loop">[TRUNCATED]</span>'
          : ` <span class="cost">(+${node.lookupCost} lookups)</span>`;
    const childrenHtml = Array.isArray(node.children) && node.children.length
      ? `<ul class="dx-spf-tree">${node.children.map(renderSpfTree).join('')}</ul>`
      : '';
    return `<li>${esc(node.domain)}${badge}${childrenHtml}</li>`;
  }

  function renderReport(receipt) {
    const { report, elapsedMs, sharedFlight, timings = {} } = receipt;
    const { checks } = report;
    activeDomain = report.domain;

    const spfPct = Math.min(100, Math.round((checks.spf.lookupCount / checks.spf.lookupLimit) * 100));
    const spfBarCls = checks.spf.lookupCount > checks.spf.lookupLimit
      ? 'fail'
      : checks.spf.lookupCount > 8
        ? 'warn'
        : 'ok';

    const mxRows = checks.mx.records.length
      ? checks.mx.records.slice(0, 5).map(r => `<div class="dx-kv"><span>prio ${esc(r.priority)}</span><span>${esc(r.exchange)}</span></div>`).join('')
      : '<div class="dx-muted">No MX records found</div>';

    const dkimRows = checks.dkim.found.length
      ? checks.dkim.found.map(f => {
          const bits = f.keyBitsEstimate ? `${f.keyBitsEstimate}-bit ${f.keyType.toUpperCase()}` : f.keyType.toUpperCase();
          return `<div class="dx-kv"><span>${esc(f.selector)}._domainkey</span><span>${esc(bits)} (${esc(f.strength)})</span></div>`;
        }).join('')
      : `<div class="dx-muted">No active keys found across ${checks.dkim.probedSelectors.length} selectors (${esc(checks.dkim.probedSelectors.join(', '))}).</div>`;

    let tlsBody = '';
    if (checks.starttls.status === 'pass') {
      tlsBody = `
        <div class="dx-kv-list">
          <div class="dx-kv"><span>Host</span><span>${esc(checks.starttls.host)}</span></div>
          <div class="dx-kv"><span>TLS</span><span>${esc(checks.starttls.tlsProtocol || 'STARTTLS OK')}</span></div>
          <div class="dx-kv"><span>Cipher</span><span>${esc(checks.starttls.cipher || '—')}</span></div>
          <div class="dx-kv"><span>Certificate</span><span>${esc(checks.starttls.certSubject || '—')} (${checks.starttls.certAuthorized ? 'trusted' : 'unverified'})</span></div>
          <div class="dx-kv"><span>Expires</span><span>${esc(checks.starttls.certValidTo || '—')}</span></div>
        </div>`;
    } else if (checks.starttls.reason === 'port25_blocked_or_timeout') {
      tlsBody = `
        <div class="dx-kv-list">
          <div class="dx-kv"><span>Host</span><span>${esc(checks.starttls.host || '—')}</span></div>
          <div class="dx-kv"><span>Status</span><span>port25_blocked_or_timeout</span></div>
        </div>
        <div class="dx-muted">${esc(checks.starttls.detail)}</div>`;
    } else if (checks.starttls.reason === 'no_mx') {
      tlsBody = '<div class="dx-muted">No MX host available to probe SMTP STARTTLS.</div>';
    } else {
      tlsBody = `
        <div class="dx-kv-list">
          <div class="dx-kv"><span>Host</span><span>${esc(checks.starttls.host || '—')}</span></div>
          <div class="dx-kv"><span>STARTTLS</span><span>NOT SUPPORTED</span></div>
        </div>
        ${checks.starttls.banner ? `<div class="dx-raw-box">${esc(checks.starttls.banner)}</div>` : ''}`;
    }

    const issuesHtml = report.issues.length
      ? report.issues.map(iss => `
          <div class="dx-issue-item">
            <div>${severityPill(iss.severity)}</div>
            <div>
              <div class="dx-issue-title">${esc(iss.title)}</div>
              <div class="dx-issue-detail">${esc(iss.detail)}</div>
            </div>
          </div>`).join('')
      : '<div class="dx-muted">No critical issues or warnings detected.</div>';

    const patchesHtml = report.patches.length
      ? report.patches.map(p => `
          <article class="dx-patch-card">
            <div class="dx-patch-head">
              <div class="dx-patch-title">
                ${severityPill(p.severity)}
                <span class="dx-pill dx-pill-muted">${esc(p.category)}</span>
                <span>${esc(p.title)}</span>
              </div>
            </div>
            <div class="dx-patch-record-grid">
              <div><span class="lbl">Type</span>${esc(p.recordType)}</div>
              <div><span class="lbl">Host</span>${esc(p.host)}</div>
              <div><span class="lbl">TTL</span>${esc(p.ttl)}</div>
            </div>
            <div class="dx-patch-value-row">
              <pre class="dx-patch-code">${esc(p.value)}</pre>
              <button type="button" class="dx-copy-btn" data-copy-value="${esc(p.value)}" data-patch-id="${esc(p.id)}">Copy</button>
            </div>
            <ol class="dx-steps">
              ${(p.steps || []).map(st => `<li>${esc(st)}</li>`).join('')}
            </ol>
          </article>`).join('')
      : '<div class="dx-muted">No critical DNS patches needed — your domain is well configured!</div>';

    const timingSummary = Object.entries(timings)
      .map(([k, v]) => `${k}: ${v}ms`)
      .join(' · ');

    reportRoot.innerHTML = `
      <section class="dx-score-banner">
        <div class="dx-grade-badge ${gradeClass(report.grade)}">
          <div class="dx-grade-letter">${esc(report.grade)}</div>
          <div class="dx-grade-pts">${esc(report.score)} / 100</div>
        </div>
        <div class="dx-score-meta">
          <div class="dx-score-domain">
            <h2>${esc(report.domain)}</h2>
            <span class="dx-pill dx-pill-cyan">${esc(report.provider?.name || 'Custom SMTP')}</span>
            ${sharedFlight ? '<span class="dx-pill dx-pill-emerald">C49a SingleFlight coalesced</span>' : ''}
            <span class="dx-pill dx-pill-muted">${esc(elapsedMs)} ms</span>
          </div>
          <p class="dx-verdict">${esc(report.verdict)}</p>
          <div class="dx-meta-strip">
            <span>Audit ID: ${esc(receipt.auditId)}</span>
            <span>Critical: ${esc(report.summary.criticalCount)}</span>
            <span>Warnings: ${esc(report.summary.warnCount)}</span>
            <span>DNS patches: ${esc(report.summary.patchCount)}</span>
          </div>
          ${timingSummary ? `<div class="dx-muted" style="margin-top:6px;font-family:var(--mono)">C41 timings: ${esc(timingSummary)}</div>` : ''}
        </div>
      </section>

      <section class="dx-checks-grid">
        <div class="dx-check-card st-${esc(checks.mx.status)}">
          <div class="dx-check-top">
            <span class="dx-check-title">MX Records</span>
            <div>${statusPill(checks.mx.status)} <span class="dx-check-score">${checks.mx.score}/${checks.mx.maxScore}</span></div>
          </div>
          <div class="dx-kv-list">${mxRows}</div>
        </div>

        <div class="dx-check-card st-${esc(checks.spf.status)}">
          <div class="dx-check-top">
            <span class="dx-check-title">SPF (RFC 7208)</span>
            <div>${statusPill(checks.spf.status)} <span class="dx-check-score">${checks.spf.score}/${checks.spf.maxScore}</span></div>
          </div>
          <div class="dx-spf-meter">
            <div class="dx-spf-meter-head">
              <span>SPF DNS lookups</span>
              <strong>${checks.spf.lookupCount} / ${checks.spf.lookupLimit}</strong>
            </div>
            <div class="dx-spf-bar-track">
              <div class="dx-spf-bar-fill ${spfBarCls}" style="width:${spfPct}%"></div>
            </div>
          </div>
          <div class="dx-kv-list">
            <div class="dx-kv"><span>all mechanism</span><span>${esc(checks.spf.allQualifier || 'none')}</span></div>
            <div class="dx-kv"><span>SPF records</span><span>${esc(checks.spf.recordCount)}</span></div>
          </div>
          ${checks.spf.raw ? `<div class="dx-raw-box">${esc(checks.spf.raw)}</div>` : ''}
          ${checks.spf.tree && checks.spf.tree.children?.length ? `<details><summary class="dx-muted" style="cursor:pointer">include: tree (${checks.spf.lookupCount} lookups)</summary><ul class="dx-spf-tree">${renderSpfTree(checks.spf.tree)}</ul></details>` : ''}
        </div>

        <div class="dx-check-card st-${esc(checks.dmarc.status)}">
          <div class="dx-check-top">
            <span class="dx-check-title">DMARC (_dmarc)</span>
            <div>${statusPill(checks.dmarc.status)} <span class="dx-check-score">${checks.dmarc.score}/${checks.dmarc.maxScore}</span></div>
          </div>
          <div class="dx-kv-list">
            <div class="dx-kv"><span>Policy (p=)</span><span>${esc(checks.dmarc.policy || 'missing')}</span></div>
            <div class="dx-kv"><span>Subdomains (sp=)</span><span>${esc(checks.dmarc.subdomainPolicy || '—')}</span></div>
            <div class="dx-kv"><span>Coverage (pct=)</span><span>${checks.dmarc.pct !== null ? `${checks.dmarc.pct}%` : '—'}</span></div>
            <div class="dx-kv"><span>Reports (rua=)</span><span>${checks.dmarc.rua.length ? esc(checks.dmarc.rua.join(', ')) : 'not configured'}</span></div>
          </div>
          ${checks.dmarc.raw ? `<div class="dx-raw-box">${esc(checks.dmarc.raw)}</div>` : ''}
        </div>

        <div class="dx-check-card st-${esc(checks.dkim.status)}">
          <div class="dx-check-top">
            <span class="dx-check-title">DKIM (${checks.dkim.activeCount} found)</span>
            <div>${statusPill(checks.dkim.status)} <span class="dx-check-score">${checks.dkim.score}/${checks.dkim.maxScore}</span></div>
          </div>
          <div class="dx-kv-list">${dkimRows}</div>
        </div>

        <div class="dx-check-card st-${esc(checks.starttls.status)}">
          <div class="dx-check-top">
            <span class="dx-check-title">SMTP STARTTLS (port 25)</span>
            <div>${statusPill(checks.starttls.status, checks.starttls.reason === 'port25_blocked_or_timeout' ? 'PORT 25 BLOCKED' : null)} <span class="dx-check-score">${checks.starttls.score}/${checks.starttls.maxScore}</span></div>
          </div>
          ${tlsBody}
        </div>

        <div class="dx-check-card st-${checks.mtaSts.present || checks.bimi.present ? 'pass' : 'info'}">
          <div class="dx-check-top">
            <span class="dx-check-title">MTA-STS &amp; BIMI</span>
            <div><span class="dx-check-score">${checks.mtaSts.score + checks.bimi.score}/${checks.mtaSts.maxScore + checks.bimi.maxScore}</span></div>
          </div>
          <div class="dx-kv-list">
            <div class="dx-kv"><span>MTA-STS (_mta-sts)</span><span>${checks.mtaSts.present ? 'Configured (STSv1)' : 'Not found'}</span></div>
            <div class="dx-kv"><span>BIMI (default._bimi)</span><span>${checks.bimi.present ? 'Configured (BIMI1)' : 'Not found'}</span></div>
          </div>
          ${checks.mtaSts.raw ? `<div class="dx-raw-box">${esc(checks.mtaSts.raw)}</div>` : ''}
          ${checks.bimi.raw ? `<div class="dx-raw-box">${esc(checks.bimi.raw)}</div>` : ''}
        </div>
      </section>

      <section class="dx-patches-section">
        <h3 class="dx-section-title">Ready-to-use copy-paste DNS patches <span class="dx-pill dx-pill-cyan">${report.patches.length}</span></h3>
        ${patchesHtml}
      </section>

      <section class="dx-issues-section">
        <h3 class="dx-section-title">Diagnostics &amp; findings <span class="dx-pill dx-pill-muted">${report.issues.length}</span></h3>
        ${issuesHtml}
      </section>
    `;
  }

  async function refreshEngineStats() {
    try {
      const res = await fetch('./api/auditor/stats').then(r => r.json());
      if (!res.ok || !res.receipt?.stats) return;
      const st = res.receipt.stats;
      $('stat-pool').textContent = st.pool.size;
      $('stat-sf-exec').textContent = st.singleFlight.executions;
      $('stat-sf-coal').textContent = st.singleFlight.coalesced;
      $('stat-rl-window').textContent = `${st.rateLimiter.maxRequests} req / ${Math.round(st.rateLimiter.windowMs / 1000)}s`;
    } catch (_) {}
  }

  async function runScanRequest(endpoint, body) {
    hideBanner();
    scanBtn.disabled = true;
    scanBtn.textContent = 'Scanning DNS…';
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const env = await resp.json();
      if (!env.ok) {
        const msg = env.detail?.reason || (env.detail?.errors || []).join('; ') || env.detail?.message || env.code;
        showBanner(`Audit rejected: ${msg}`, 'error');
        return;
      }
      if (env.receipt.kind === 'RateLimited') {
        const sec = Math.ceil((env.receipt.retryAfterMs || 1000) / 1000);
        showBanner(`Rate limit (C17a): ${env.receipt.reason}. Retry in ${sec}s.`, 'warn');
        return;
      }
      if (env.receipt.kind === 'AuditCompleted') {
        renderReport(env.receipt);
        refreshEngineStats();
      }
    } catch (err) {
      showBanner(`Network error: ${err.message}`, 'error');
    } finally {
      scanBtn.disabled = false;
      scanBtn.textContent = 'Audit domain';
    }
  }

  formEl.addEventListener('submit', e => {
    e.preventDefault();
    const domain = domainInput.value.trim();
    const dkimSelector = selectorInput.value.trim();
    if (!domain) return;
    const payload = dkimSelector ? { domain, dkimSelector } : { domain };
    runScanRequest('./api/auditor/scanDomain', payload);
  });

  document.querySelectorAll('button[data-preset]').forEach(btn => {
    btn.addEventListener('click', () => {
      const preset = btn.dataset.preset;
      domainInput.value = preset;
      selectorInput.value = '';
      runScanRequest('./api/auditor/runPreset', { preset });
    });
  });

  reportRoot.addEventListener('click', async e => {
    const copyBtn = e.target.closest('button[data-copy-value]');
    if (!copyBtn) return;
    const val = copyBtn.dataset.copyValue;
    const patchId = copyBtn.dataset.patchId;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(val);
      } else {
        const ta = document.createElement('textarea');
        ta.value = val;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      copyBtn.textContent = 'Copied ✓';
      copyBtn.classList.add('copied');
      sendTelemetry({ event: 'patch_copy', domain: activeDomain, patchId });
      setTimeout(() => {
        copyBtn.textContent = 'Copy';
        copyBtn.classList.remove('copied');
      }, 1800);
    } catch (_) {
      copyBtn.textContent = 'Copy failed';
    }
  });

  document.querySelectorAll('[data-telemetry="hub_click"]').forEach(link => {
    link.addEventListener('click', () => sendTelemetry({ event: 'hub_click', domain: activeDomain }));
  });

  // Initialize live ProcessTree SSE mirror + load initial engine stats
  (async function bootUi() {
    sendTelemetry({ event: 'page_open' });
    try {
      const res = await fetch('./api/doors').then(r => r.json());
      const doors = Object.fromEntries((res.doors || []).map(d => [d.name, { ...d, path: String(d.path || '').replace(/^\//, './') }]));
      window.MirrorKit.mountMirror($('panel-auditor'), {
        namespace: 'auditor',
        stream: './api/mirror-auditor',
        doors,
        skins: window.MirrorSkins,
        kits: window.MirrorKits,
        skin: 'tree',
        kit: 'paper',
      });
    } catch (_) {}
    refreshEngineStats();

    // Support ?domain=github.com query parameter for shareable links
    const urlDomain = new URLSearchParams(location.search).get('domain');
    if (urlDomain) {
      domainInput.value = urlDomain;
      runScanRequest('./api/auditor/scanDomain', { domain: urlDomain });
    }
  })();
})();
