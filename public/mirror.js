// public/mirror.js — reference code from process-tree-ui-canon.md (§6, §8.1), process-tree-ui-kits.md, and process-tree-tree-skin.md
(function (global) {
  function accept(msg, lastRevision) {
    const { kind, revision, prevRevision } = msg.sync;
    if (kind === 'snapshot') return { apply: true, lastRevision: revision };
    if (lastRevision === undefined) return { resync: 'missing_snapshot' };
    if (revision <= lastRevision) return { skip: 'already_in_snapshot' };
    if (prevRevision !== lastRevision) return { resync: 'revision_gap' };
    return { apply: true, lastRevision: revision };
  }

  function partitionDoorInputs(passport, node) {
    const bound = {}, promptFields = [], payload = node.payload || {};
    for (const [key, rule] of Object.entries(passport.input || {})) {
      const canBind = rule.fromNode || key === 'id' || key === 'version';
      if (canBind && payload[key] !== undefined) bound[key] = payload[key];
      else promptFields.push([key, rule]);
    }
    return { bound, promptFields };
  }

  function dirtyFormKey(doorName, boundAttr) {
    try {
      const obj = JSON.parse(boundAttr || '{}');
      delete obj.version;
      return `${doorName}:${JSON.stringify(obj)}`;
    } catch (_) {
      return `${doorName}:${boundAttr || '{}'}`;
    }
  }

  const FALLBACK_PRIMITIVES = {
    statusBadge({ status, displayStatus }, esc) {
      return `<span class="badge st-${esc(displayStatus || 'unknown')}">${esc(status)}</span>`;
    },
    progress({ key, value }, esc) {
      const pct = Math.max(0, Math.min(100, Number(value) || 0));
      return `<progress value="${pct}" max="100" title="${esc(key)}"></progress> ${pct}%`;
    },
    actionButton({ doorName, title, boundAttr, className = '', saveFirst = '' }, esc) {
      const extraCls = className ? ` ${esc(className)}` : '';
      const sfAttr = saveFirst ? ` data-save-first="${esc(saveFirst)}"` : '';
      return `<button type="button" class="door-btn${extraCls}" data-door="${esc(doorName)}" data-bound="${boundAttr}"${sfAttr}>${esc(title)}</button>`;
    },
    field({ key, label, rule, value = '' }, esc) {
      const req = rule.required ? 'required' : '';
      if (Array.isArray(rule.oneOf)) {
        const optsHtml = rule.oneOf.map(v => `<option value="${esc(v)}" ${String(value) === String(v) ? 'selected' : ''}>${esc(v)}</option>`).join('');
        return `<label><span>${esc(label)}</span><select name="${esc(key)}" ${req}>${optsHtml}</select></label>`;
      }
      if (rule.multiline) {
        const maxLen = rule.maxLength ? `maxlength="${esc(rule.maxLength)}"` : '';
        return `<label class="field-wide"><span>${esc(label)}</span><textarea name="${esc(key)}" rows="3" ${maxLen} ${req}>${esc(value)}</textarea></label>`;
      }
      const type = rule.type === 'number' ? 'number' : rule.type === 'date' ? 'date' : 'text';
      const maxLen = rule.maxLength ? `maxlength="${esc(rule.maxLength)}"` : '';
      const numAttrs = rule.type === 'number'
        ? `${rule.min !== undefined ? `min="${esc(rule.min)}" ` : ''}${rule.max !== undefined ? `max="${esc(rule.max)}" ` : ''}${rule.integer ? 'step="1" ' : ''}`
        : '';
      const valAttr = value !== '' ? `value="${esc(value)}"` : '';
      return `<label><span>${esc(label)}</span><input name="${esc(key)}" type="${type}" ${numAttrs}${maxLen} ${valAttr} ${req}></label>`;
    },
    receipt({ text, ok }, esc) {
      return `<div class="receipt ${ok === false ? 'receipt-err' : 'receipt-ok'}">${esc(text)}</div>`;
    },
    connection({ link }, esc) {
      return `<span class="link">${esc(link)}</span>`;
    },
  };

  function resolveInitialPref(paramName, storageKey, fallback, validator) {
    try {
      const urlVal = typeof location !== 'undefined' ? new URLSearchParams(location.search).get(paramName) : null;
      if (urlVal && validator(urlVal)) return urlVal;
      const stored = typeof localStorage !== 'undefined' ? localStorage.getItem(storageKey) : null;
      if (stored && validator(stored)) return stored;
    } catch (_) {}
    return fallback;
  }

  function savePref(storageKey, value) {
    try { if (typeof localStorage !== 'undefined') localStorage.setItem(storageKey, value); } catch (_) {}
  }

  function mountMirror(container, { stream, namespace = null, doors = {}, actor = null, skin = 'default', kit = 'default', skins, kits = global.MirrorKits }) {
    const nsKey = namespace || 'root';
    const initialSkin = resolveInitialPref('skin', `mirror:skin:${nsKey}`, skin, id => Boolean(skins?.get?.(id)));
    const initialKit = resolveInitialPref('kit', `mirror:kit:${nsKey}`, kit, id => !kits || kits.list().some(k => k.id === id));

    const state = {
      nodesById: {}, recent: [], stats: null, lastRevision: undefined,
      loading: false, buffer: [], skin: initialSkin, kit: initialKit,
      link: 'offline', receipt: '', receiptOk: true,
    };
    const dirtyForms = new Map();
    const uiState = { collapsed: new Set(), detailsOpen: new Set() };
    const streamUrl = stream || (namespace ? `/api/mirror-${namespace}` : '/api/ui-mirroring');
    const esc = t => String(t).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const born = n => Number(n.nodeId.slice(n.nodeId.lastIndexOf('_') + 1));
    const allowed = door => !actor || !actor.rights || actor.rights.includes(door.permission);
    const activeKit = () => (kits?.get ? kits.get(state.kit).primitives : FALLBACK_PRIMITIVES);
    const children = parent => Object.values(state.nodesById)
      .filter(n => n.parentNodeId === (parent ? parent.nodeId : null))
      .sort((a, b) => born(a) - born(b));

    const childCount = (node, seen = new Set()) => {
      if (!node || seen.has(node.nodeId)) return 0;
      seen.add(node.nodeId);
      const kids = children(node);
      let count = kids.length;
      for (const k of kids) count += childCount(k, seen);
      return count;
    };

    const splitNodeDoors = node => {
      const quick = [], forms = [];
      for (const name of (Array.isArray(node?.payload?.doors) ? node.payload.doors : [])) {
        const door = doors[name];
        if (!door || !allowed(door)) continue;
        const { promptFields } = partitionDoorInputs(door, node);
        if (promptFields.length === 0) quick.push(name);
        else forms.push(name);
      }
      return { quick, forms };
    };

    const renderDoor = (doorName, node, opts = {}) => {
      const door = doors[doorName];
      if (!door || !allowed(door)) return '';
      const kitPrim = activeKit();
      const part = partitionDoorInputs(door, node);
      const bound = { ...part.bound, ...(opts.preset || {}) };
      const presetKeys = new Set(Object.keys(opts.preset || {}));
      const promptFields = part.promptFields.filter(([key, rule]) => {
        if (presetKeys.has(key)) return false;
        if (opts.hideOptional && !rule.required) return false;
        return true;
      });
      const boundAttr = esc(JSON.stringify(bound));
      const extraCls = opts.className ? ` ${esc(opts.className)}` : '';
      const btnLabel = opts.label || door.title;
      if (!promptFields.length) {
        return kitPrim.actionButton({
          doorName,
          title: btnLabel,
          boundAttr,
          className: opts.className || '',
          saveFirst: opts.saveFirst || '',
          kind: door.kind,
        }, esc);
      }
      const payload = node.payload || {};
      const fieldsHtml = promptFields.map(([key, rule]) => {
        const preVal = opts.prefill && payload[key] !== undefined && payload[key] !== null ? String(payload[key]) : '';
        return kitPrim.field({ key, label: rule.label || key, rule, value: preVal }, esc);
      }).join(' ');
      return `<form class="door-form${extraCls}" data-door="${esc(doorName)}" data-bound="${boundAttr}">${fieldsHtml}<button type="submit">${esc(btnLabel)}</button></form>`;
    };

    const render = () => {
      container.dataset.kit = state.kit;
      container.dataset.skin = state.skin;
      const kitPrim = activeKit();
      const renderer = skins.get(state.skin) || skins.get('default');
      const helpers = {
        esc,
        actor,
        kit: kitPrim,
        children,
        childCount,
        isCollapsed: nodeId => uiState.collapsed.has(nodeId),
        isDetailOpen: nodeId => uiState.detailsOpen.has(nodeId),
        nodes: () => Object.values(state.nodesById),
        renderDoor: (doorName, node, opts) => (
          node && Array.isArray(node.payload?.doors) && node.payload.doors.includes(doorName)
            ? renderDoor(doorName, node, opts)
            : ''
        ),
        quickActions: node => splitNodeDoors(node).quick.map(name => renderDoor(name, node)).join(' '),
        formActions: node => splitNodeDoors(node).forms.map(name => renderDoor(name, node)).join(' '),
        actions: node => (Array.isArray(node.payload?.doors) ? node.payload.doors.map(name => renderDoor(name, node)).join(' ') : ''),
      };
      const roots = children(null);
      const counts = state.stats?.statusCounts
        ? Object.entries(state.stats.statusCounts).map(([k, v]) => `<span class="stat st-${esc(k)}">${esc(k)}: ${v}</span>`).join(' ')
        : '';
      const bodyHtml = typeof renderer.renderRoot === 'function'
        ? renderer.renderRoot(roots, helpers)
        : (roots.length ? roots.map(n => renderer.renderNode(n, helpers)).join('') : '<p class="empty">no nodes yet</p>');
      const activeEl = typeof document !== 'undefined' ? document.activeElement : null;
      const activeForm = activeEl && container.contains(activeEl) ? activeEl.closest('form[data-door]') : null;
      const focusKey = activeForm && activeEl.name
        ? { fk: dirtyFormKey(activeForm.dataset.door, activeForm.dataset.bound), name: activeEl.name, selStart: activeEl.selectionStart, selEnd: activeEl.selectionEnd }
        : null;
      const skinList = typeof skins?.list === 'function' ? skins.list() : [];
      const skinSwitcher = skinList.length > 1
        ? `<span class="skin-switcher">${skinList.map(id => {
            const label = skins.get(id)?.label || id;
            const active = id === state.skin ? ' active' : '';
            return `<button type="button" class="skin-btn${active}" data-skin="${esc(id)}">${esc(label)}</button>`;
          }).join('')}</span>`
        : '';
      const kitList = typeof kits?.list === 'function' ? kits.list() : [];
      const kitSwitcher = kitList.length > 1
        ? `<span class="kit-switcher">${kitList.map(({ id, label }) => {
            const active = id === state.kit ? ' active' : '';
            return `<button type="button" class="kit-btn${active}" data-kit-pick="${esc(id)}">${esc(label)}</button>`;
          }).join('')}</span>`
        : '';

      container.innerHTML = `<div class="mirror-head">
        <div><b>${esc(namespace || 'system')}</b> ${kitPrim.connection({ link: state.link }, esc)} ${counts}</div>
        <div class="mirror-tools">${skinSwitcher} ${kitSwitcher} <button type="button" data-resync="1">Refresh</button></div>
      </div>
      ${state.receipt ? kitPrim.receipt({ text: state.receipt, ok: state.receiptOk }, esc) : ''}
      <div class="mirror-tree">${bodyHtml}</div>`;

      for (const form of container.querySelectorAll('form[data-door]')) {
        const fk = dirtyFormKey(form.dataset.door, form.dataset.bound);
        const saved = dirtyForms.get(fk);
        if (saved) {
          for (const [k, v] of Object.entries(saved)) {
            const el = form.elements.namedItem(k);
            if (el && 'value' in el) el.value = v;
          }
        }
        if (focusKey && fk === focusKey.fk) {
          const el = form.elements.namedItem(focusKey.name);
          if (el && typeof el.focus === 'function') {
            el.focus();
            if (typeof focusKey.selStart === 'number' && typeof el.setSelectionRange === 'function') {
              try { el.setSelectionRange(focusKey.selStart, focusKey.selEnd); } catch (_) {}
            }
          }
        }
      }
    };

    const sendDoor = async (doorName, raw) => {
      const door = doors[doorName];
      if (!door) return { ok: false };
      const url = door.method === 'GET' ? `${door.path}?${new URLSearchParams(raw)}` : door.path;
      const opts = door.method === 'GET' ? { method: 'GET' } : { method: door.method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(raw) };
      const env = await (await fetch(url, opts)).json();
      state.receiptOk = Boolean(env.ok);
      state.receipt = env.ok ? `${door.title}: ${JSON.stringify(env.receipt)}` : `${door.title}: rejected ${env.code} — ${JSON.stringify(env.detail)}`;
      render();
      return env;
    };

    const onInput = e => {
      const form = e.target.closest('form[data-door]');
      if (!form) return;
      const fk = dirtyFormKey(form.dataset.door, form.dataset.bound);
      dirtyForms.set(fk, Object.fromEntries(new FormData(form)));
    };
    const onClick = async e => {
      if (e.target.closest('button[data-resync]')) { resync(); return; }
      const skinBtn = e.target.closest('button[data-skin]');
      if (skinBtn) { setSkin(skinBtn.dataset.skin); return; }
      const kitBtn = e.target.closest('button[data-kit-pick]');
      if (kitBtn) { setKit(kitBtn.dataset.kitPick); return; }
      const colBtn = e.target.closest('[data-toggle-collapse]');
      if (colBtn) {
        const id = colBtn.dataset.toggleCollapse;
        if (uiState.collapsed.has(id)) uiState.collapsed.delete(id);
        else uiState.collapsed.add(id);
        render();
        return;
      }
      const detBtn = e.target.closest('[data-toggle-detail]');
      if (detBtn) {
        const id = detBtn.dataset.toggleDetail;
        if (uiState.detailsOpen.has(id)) uiState.detailsOpen.delete(id);
        else uiState.detailsOpen.add(id);
        render();
        return;
      }
      const btn = e.target.closest('button[data-door]');
      if (!btn || btn.closest('form')) return;
      const saveFirst = btn.dataset.saveFirst;
      if (saveFirst) {
        const form = container.querySelector(`form[data-door="${CSS.escape(saveFirst)}"]`);
        if (form) {
          const fk = dirtyFormKey(form.dataset.door, form.dataset.bound);
          if (dirtyForms.has(fk)) {
            const rawSave = { ...JSON.parse(form.dataset.bound || '{}'), ...Object.fromEntries(new FormData(form)) };
            const savedEnv = await sendDoor(saveFirst, rawSave);
            if (!savedEnv?.ok) return;
            dirtyForms.delete(fk);
          }
        }
      }
      sendDoor(btn.dataset.door, JSON.parse(btn.dataset.bound || '{}'));
    };
    const onSubmit = async e => {
      const form = e.target.closest('form[data-door]');
      if (!form) return;
      e.preventDefault();
      const fk = dirtyFormKey(form.dataset.door, form.dataset.bound);
      const raw = { ...JSON.parse(form.dataset.bound || '{}'), ...Object.fromEntries(new FormData(form)) };
      const env = await sendDoor(form.dataset.door, raw);
      if (env?.ok) dirtyForms.delete(fk);
    };
    const setSkin = id => {
      if (skins?.get(id)) {
        state.skin = id;
        savePref(`mirror:skin:${nsKey}`, id);
        render();
      }
    };
    const getSkin = () => state.skin;
    const setKit = id => {
      if (!kits || kits.list().some(k => k.id === id)) {
        state.kit = id;
        savePref(`mirror:kit:${nsKey}`, id);
        render();
      }
    };
    const getKit = () => state.kit;

    container.addEventListener('input', onInput);
    container.addEventListener('change', onInput);
    container.addEventListener('click', onClick);
    container.addEventListener('submit', onSubmit);

    const pruneUiState = () => {
      for (const id of uiState.collapsed) if (!state.nodesById[id]) uiState.collapsed.delete(id);
      for (const id of uiState.detailsOpen) if (!state.nodesById[id]) uiState.detailsOpen.delete(id);
    };

    const apply = msg => {
      if (msg.sync.kind === 'snapshot') {
        state.nodesById = { ...msg.nodesById };
        state.recent = [...msg.recentEvents];
        pruneUiState();
      } else {
        if (msg.node) state.nodesById[msg.node.nodeId] = msg.node;
        for (const id of msg.forgottenIds || []) {
          delete state.nodesById[id];
          uiState.collapsed.delete(id);
          uiState.detailsOpen.delete(id);
        }
        state.recent = [...state.recent, msg.event].slice(-50);
      }
      state.stats = msg.stats;
    };
    const take = msg => {
      if (state.loading) { state.buffer.push(msg); return; }
      const v = accept(msg, state.lastRevision);
      if (v.resync) { resync(); return; }
      if (v.skip) return;
      state.lastRevision = v.lastRevision;
      apply(msg);
      render();
    };
    const resync = async () => {
      if (state.loading) return;
      state.loading = true; state.link = 'resyncing'; render();
      try {
        const snap = await (await fetch(streamUrl)).json();
        state.loading = false; state.link = 'online';
        take(snap);
        for (const msg of state.buffer.splice(0)) take(msg);
      } catch (_) { state.loading = false; state.link = 'offline'; render(); }
    };

    const live = new EventSource(`${streamUrl}/live`);
    live.onopen = resync;
    live.onmessage = e => take(JSON.parse(e.data));
    live.onerror = () => { state.link = 'offline'; state.lastRevision = undefined; render(); };

    return {
      resync,
      setSkin,
      getSkin,
      setKit,
      getKit,
      sendDoor,
      unmount() {
        live.close();
        uiState.collapsed.clear();
        uiState.detailsOpen.clear();
        dirtyForms.clear();
        container.removeEventListener('input', onInput);
        container.removeEventListener('change', onInput);
        container.removeEventListener('click', onClick);
        container.removeEventListener('submit', onSubmit);
        container.innerHTML = '';
      },
    };
  }

  global.MirrorKit = { accept, partitionDoorInputs, dirtyFormKey, mountMirror };
})(window);
