// public/kits.js — swappable UI kits (process-tree-ui-kits.md): pure (model, esc) -> HTML functions only
(function (global) {
  const basePrimitives = {
    statusBadge({ status, displayStatus }, esc) {
      const st = esc(displayStatus || 'unknown');
      return `<span class="badge st-${st}">${esc(status)}</span>`;
    },
    progress({ key, value }, esc) {
      const pct = Math.max(0, Math.min(100, Number(value) || 0));
      return `<span class="mk-progress" title="${esc(key)}: ${pct}%">`
        + `<span class="mk-progress-track"><span class="mk-progress-fill" style="width:${pct}%"></span></span>`
        + `<span class="mk-progress-val">${pct}%</span></span>`;
    },
    actionButton({ doorName, title, boundAttr, className = '', saveFirst = '' }, esc) {
      const extraCls = className ? ` ${esc(className)}` : '';
      const sfAttr = saveFirst ? ` data-save-first="${esc(saveFirst)}"` : '';
      return `<button type="button" class="door-btn${extraCls}" data-door="${esc(doorName)}" data-bound="${boundAttr}"${sfAttr}>${esc(title)}</button>`;
    },
    field({ key, label, rule, value = '' }, esc) {
      const req = rule.required ? 'required' : '';
      if (Array.isArray(rule.oneOf)) {
        const optsHtml = rule.oneOf
          .map(v => `<option value="${esc(v)}" ${String(value) === String(v) ? 'selected' : ''}>${esc(v)}</option>`)
          .join('');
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

  const kitRegistry = new Map();
  const MirrorKits = {
    basePrimitives,
    register(id, kit) {
      if (!kit || typeof kit !== 'object') throw new Error(`kit "${id}" must be an object`);
      kitRegistry.set(id, { id, label: kit.label || id, primitives: kit.primitives || {} });
    },
    get(id) {
      const found = kitRegistry.get(id) || kitRegistry.get('default');
      return {
        id: found?.id || 'default',
        label: found?.label || 'Slate',
        primitives: { ...basePrimitives, ...(found?.primitives || {}) },
      };
    },
    list: () => [...kitRegistry.values()].map(({ id, label }) => ({ id, label })),
  };

  // 1. Slate (default dark ops dashboard)
  MirrorKits.register('default', { label: 'Slate', primitives: {} });

  // 2. Paper (light minimalist editorial)
  MirrorKits.register('paper', {
    label: 'Paper',
    primitives: {
      statusBadge({ status, displayStatus }, esc) {
        const st = esc(displayStatus || 'unknown');
        return `<span class="badge badge-chip st-${st}"><i class="mk-dot st-${st}"></i>${esc(status)}</span>`;
      },
    },
  });

  // 3. Terminal (amber/green monitoring console)
  MirrorKits.register('terminal', {
    label: 'Terminal',
    primitives: {
      statusBadge({ status, displayStatus }, esc) {
        const st = esc(displayStatus || 'unknown');
        return `<span class="badge badge-term st-${st}">[${esc(String(status).toUpperCase())}]</span>`;
      },
      progress({ key, value }, esc) {
        const pct = Math.max(0, Math.min(100, Number(value) || 0));
        const filled = Math.round(pct / 10);
        const bar = '#'.repeat(filled) + '-'.repeat(10 - filled);
        return `<span class="mk-seg" title="${esc(key)}: ${pct}%">[${bar}] ${pct}%</span>`;
      },
    },
  });

  // 4. Radial (modern SaaS with circular SVG rings and glowing dots)
  MirrorKits.register('radial', {
    label: 'Radial',
    primitives: {
      statusBadge({ status, displayStatus }, esc) {
        const st = esc(displayStatus || 'unknown');
        return `<span class="badge badge-glow st-${st}"><i class="mk-dot st-${st}"></i>${esc(status)}</span>`;
      },
      progress({ key, value }, esc) {
        const pct = Math.max(0, Math.min(100, Number(value) || 0));
        const r = 11, c = 2 * Math.PI * r, off = c * (1 - pct / 100);
        return `<span class="mk-ring" title="${esc(key)}: ${pct}%">`
          + `<svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true">`
          + `<circle cx="14" cy="14" r="${r}" class="mk-ring-bg"/>`
          + `<circle cx="14" cy="14" r="${r}" class="mk-ring-fg" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}"/>`
          + `</svg><span class="mk-progress-val">${pct}%</span></span>`;
      },
    },
  });

  // 5. Studio (clean light SaaS palette with violet accent)
  MirrorKits.register('studio', {
    label: 'Studio',
    primitives: {
      statusBadge({ status, displayStatus }, esc) {
        const st = esc(displayStatus || 'unknown');
        return `<span class="badge badge-pill st-${st}"><i class="mk-dot st-${st}"></i>${esc(status)}</span>`;
      },
    },
  });

  global.MirrorKits = MirrorKits;
})(window);
