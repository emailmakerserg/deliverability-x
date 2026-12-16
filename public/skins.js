// public/skins.js — view registry: Cards (default) and File Tree (tree) (process-tree-ui-canon.md §8, process-tree-tree-skin.md)
(function (global) {
  const registry = new Map();
  const skins = {
    register(id, skin) {
      if (typeof skin.renderNode !== 'function') throw new Error(`skin "${id}" must provide renderNode`);
      registry.set(id, skin);
    },
    get: id => registry.get(id) || null,
    list: () => [...registry.keys()],
  };

  function renderPayload(payload, esc, kit) {
    if (!payload || typeof payload !== 'object') return '';
    const progressFields = Array.isArray(payload.progress_fields) ? payload.progress_fields : [];
    const entries = Object.entries(payload)
      .filter(([k, v]) => v !== null && v !== undefined && k !== 'doors' && k !== 'progress_fields')
      .slice(0, 10);
    if (!entries.length) return '';
    return `<dl class="payload">${entries.map(([k, v]) => {
      if (progressFields.includes(k) && typeof v === 'number') {
        const html = kit?.progress
          ? kit.progress({ key: k, value: v }, esc)
          : `<progress value="${Math.max(0, Math.min(100, v))}" max="100"></progress> ${v}%`;
        return `<dt>${esc(k)}</dt><dd>${html}</dd>`;
      }
      const raw = typeof v === 'object' ? JSON.stringify(v) : String(v);
      const short = raw.length > 160 ? raw.slice(0, 160) + '…' : raw;
      return `<dt>${esc(k)}</dt><dd title="${esc(raw)}">${esc(short)}</dd>`;
    }).join('')}</dl>`;
  }

  function compactSummary(payload, esc, kit) {
    if (!payload || typeof payload !== 'object') return '';
    const progressFields = Array.isArray(payload.progress_fields) ? payload.progress_fields : [];
    const skip = new Set(['doors', 'progress_fields', 'id', 'state', 'version', 'trace', 'arc']);
    const parts = [];
    for (const [k, v] of Object.entries(payload)) {
      if (v === null || v === undefined || skip.has(k)) continue;
      if (progressFields.includes(k) && typeof v === 'number') {
        parts.push(kit?.progress ? kit.progress({ key: k, value: v }, esc) : `${esc(k)} ${v}%`);
        continue;
      }
      if (typeof v === 'object') continue;
      const s = String(v);
      parts.push(`${esc(k)}=${esc(s.length > 32 ? s.slice(0, 32) + '…' : s)}`);
      if (parts.length >= 4) break;
    }
    return parts.join(' · ');
  }

  skins.register('default', {
    label: 'Cards',
    renderNode(node, helpers) {
      const { esc, children, actions, kit } = helpers;
      const kids = children(node);
      const st = node.displayStatus || 'unknown';
      const badge = kit?.statusBadge
        ? kit.statusBadge({ status: node.status, displayStatus: st }, esc)
        : `<span class="badge st-${esc(st)}">${esc(node.status)}</span>`;
      const cls = `node kind-${esc(node.kind)} st-${esc(st)}`;
      return `<div class="${cls}" data-node="${esc(node.nodeId)}">
        <div class="node-head">
          <span class="node-title">${esc(node.title)}</span>
          ${badge}
        </div>
        <div class="node-meta">${esc(node.nodeType)} · ${esc(node.updatedAt || '')}</div>
        ${renderPayload(node.payload, esc, kit)}
        <div class="node-actions">${actions(node)}</div>
        ${kids.length ? `<div class="node-children">${kids.map(k => this.renderNode(k, helpers)).join('')}</div>` : ''}
      </div>`;
    },
  });

  skins.register('tree', {
    label: 'Tree',
    renderRoot(roots, helpers) {
      if (!roots.length) return '<p class="empty">no nodes yet</p>';
      return `<ul class="tree-list" role="tree">${roots.map(n => this.renderNode(n, helpers)).join('')}</ul>`;
    },
    renderNode(node, helpers) {
      const { esc, children, childCount, isCollapsed, isDetailOpen, quickActions, formActions, kit } = helpers;
      const kids = children(node);
      const hasKids = kids.length > 0;
      const collapsed = hasKids && Boolean(isCollapsed && isCollapsed(node.nodeId));
      const detailOpen = Boolean(isDetailOpen && isDetailOpen(node.nodeId));
      const st = node.displayStatus || 'unknown';
      const badge = kit?.statusBadge
        ? kit.statusBadge({ status: node.status, displayStatus: st }, esc)
        : `<span class="badge st-${esc(st)}">${esc(node.status)}</span>`;
      const toggle = hasKids
        ? `<button type="button" class="tree-btn tree-toggle" data-toggle-collapse="${esc(node.nodeId)}" aria-expanded="${collapsed ? 'false' : 'true'}" title="Expand/collapse">${collapsed ? '▸' : '▾'}</button>`
        : '<span class="tree-leaf" aria-hidden="true">•</span>';
      const hiddenCount = collapsed && typeof childCount === 'function'
        ? `<span class="tree-count" title="Hidden descendants">+${esc(childCount(node))}</span>`
        : '';
      const quickHtml = typeof quickActions === 'function' ? quickActions(node) : '';
      const formsHtml = typeof formActions === 'function' ? formActions(node) : '';
      const summaryHtml = compactSummary(node.payload, esc, kit);
      const drawerHtml = detailOpen
        ? `<div class="tree-drawer">
            <div class="node-meta">${esc(node.nodeType)} · ${esc(node.updatedAt || '')}</div>
            ${renderPayload(node.payload, esc, kit)}
            ${formsHtml ? `<div class="node-actions">${formsHtml}</div>` : ''}
          </div>`
        : '';
      const detailLabel = formsHtml ? (detailOpen ? 'Hide' : 'Form / Details') : (detailOpen ? 'Hide' : 'Details');
      return `<li class="tree-item" role="treeitem" data-node="${esc(node.nodeId)}">
        <div class="tree-row">
          <div class="tree-row-main">
            ${toggle}
            <span class="tree-st-pip st-${esc(st)}" aria-hidden="true"></span>
            <span class="tree-title" title="${esc(node.title)}">${esc(node.title)}</span>
            ${hiddenCount}
            ${summaryHtml ? `<span class="tree-summary">${summaryHtml}</span>` : ''}
          </div>
          <div class="tree-row-end">
            ${badge}
            ${quickHtml}
            <button type="button" class="tree-btn" data-toggle-detail="${esc(node.nodeId)}" aria-expanded="${detailOpen ? 'true' : 'false'}">${detailLabel}</button>
          </div>
        </div>
        ${drawerHtml}
        ${hasKids && !collapsed ? `<ul class="tree-children" role="group">${kids.map(k => this.renderNode(k, helpers)).join('')}</ul>` : ''}
      </li>`;
    },
  });

  global.MirrorSkins = skins;
})(window);
