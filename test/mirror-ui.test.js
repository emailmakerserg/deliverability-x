// test/mirror-ui.test.js — Lock #6: client-side MirrorKit, UI kits (MirrorKits), and tree macro skin
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function loadClientBundle() {
  const pub = path.join(__dirname, '..', 'public');
  const kitsCode = fs.readFileSync(path.join(pub, 'kits.js'), 'utf8');
  const skinsCode = fs.readFileSync(path.join(pub, 'skins.js'), 'utf8');
  const mirrorCode = fs.readFileSync(path.join(pub, 'mirror.js'), 'utf8');
  const sandbox = { window: {} };
  vm.runInNewContext(kitsCode, sandbox);
  vm.runInNewContext(skinsCode, sandbox);
  vm.runInNewContext(mirrorCode, sandbox);
  return {
    kit: sandbox.window.MirrorKit,
    kits: sandbox.window.MirrorKits,
    skins: sandbox.window.MirrorSkins,
    kitsCode,
    skinsCode,
    mirrorCode,
  };
}

const ESC = t => String(t).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

test('MirrorKit: partitionDoorInputs separates fromNode/id/version from human input fields', () => {
  const { kit } = loadClientBundle();
  const passport = {
    input: {
      id: { required: true, fromNode: true },
      version: { type: 'number', fromNode: true },
      reason: { maxLength: 100, label: 'Reason' },
    },
  };
  const node = { payload: { id: 'S-1', version: 3 } };
  const { bound, promptFields } = kit.partitionDoorInputs(passport, node);
  assert.deepEqual({ ...bound }, { id: 'S-1', version: 3 });
  assert.deepEqual(Array.from(promptFields, ([k]) => k), ['reason']);
});

test('MirrorKit: supports unsaved input guard (dirtyForms without version), setSkin, setKit, uiState, sendDoor, and saveFirst', () => {
  const { kit, mirrorCode } = loadClientBundle();
  assert.equal(typeof kit.mountMirror, 'function');
  assert.equal(typeof kit.dirtyFormKey, 'function');
  assert.equal(
    kit.dirtyFormKey('Flows.edit', JSON.stringify({ id: 'F-1', version: 1 })),
    kit.dirtyFormKey('Flows.edit', JSON.stringify({ id: 'F-1', version: 2 })),
  );
  for (const token of ['dirtyForms', 'saveFirst', 'setSkin', 'setKit', 'getKit', 'sendDoor', 'uiState', 'data-toggle-collapse', 'data-toggle-detail', 'step="1"', 'min="', 'max="']) {
    assert.ok(mirrorCode.includes(token), `mirror.js must contain ${token}`);
  }
});

test('MirrorKits: harmlessness, delegation attributes, and XSS escaping across all kits (process-tree-ui-kits.md §8)', () => {
  const { kits, kitsCode } = loadClientBundle();
  const forbidden = [/fetch\(/, /\bEventSource\b/, /\bsetInterval\b/, /\bsetTimeout\b/, /\baddEventListener\b/];
  for (const re of forbidden) {
    assert.equal(re.test(kitsCode), false, `kits.js must not contain ${re}`);
  }
  const allKits = kits.list();
  assert.ok(allKits.length >= 4, 'at least 4 built-in UI kits must be registered');
  for (const { id } of allKits) {
    const p = kits.get(id).primitives;
    const btn = p.actionButton({ doorName: 'Sample.start', title: '<script>x</script>', boundAttr: '{"id":"S-1"}' }, ESC);
    assert.ok(btn.includes('data-door="Sample.start"'), `${id}: actionButton lost data-door`);
    assert.ok(btn.includes('data-bound='), `${id}: actionButton lost data-bound`);
    assert.equal(btn.includes('<script>'), false, `${id}: XSS in actionButton`);

    const fld = p.field({ key: 'reason', label: '<script>l</script>', rule: { required: true }, value: '' }, ESC);
    assert.ok(fld.includes('name="reason"'), `${id}: field lost name="reason"`);
    assert.equal(fld.includes('<script>'), false, `${id}: XSS in field`);

    const badge = p.statusBadge({ status: '<script>st</script>', displayStatus: 'running' }, ESC);
    assert.equal(badge.includes('<script>'), false, `${id}: XSS in statusBadge`);

    const prog = p.progress({ key: '<script>p</script>', value: 42 }, ESC);
    assert.equal(prog.includes('<script>'), false, `${id}: XSS in progress`);
  }
});

test('MirrorSkins tree: harmlessness, tree topology, +N collapse, detail drawer, and escaping (process-tree-tree-skin.md §6)', () => {
  const { kits, skins, skinsCode } = loadClientBundle();
  const forbidden = [/fetch\(/, /\bEventSource\b/, /\bsetInterval\b/, /\bsetTimeout\b/, /\baddEventListener\b/];
  for (const re of forbidden) {
    assert.equal(re.test(skinsCode), false, `skins.js must not contain ${re}`);
  }
  const treeSkin = skins.get('tree');
  assert.ok(treeSkin, 'tree skin must be registered');

  const root = {
    nodeId: 'ns:root_1', parentNodeId: null, nodeType: 'Root', kind: 'entity',
    title: '<script>Root</script>', status: 'accepting', displayStatus: 'idle',
    updatedAt: '2026-01-01T00:00:00Z', payload: { total: 2, progress: 50, progress_fields: ['progress'] },
  };
  const leaf = {
    nodeId: 'ns:item_2', parentNodeId: 'ns:root_1', nodeType: 'Item', kind: 'entity',
    title: 'Child Item', status: 'working', displayStatus: 'running',
    updatedAt: '2026-01-01T00:00:01Z', payload: { owner: 'anna' },
  };
  const makeHelpers = ({ collapsed = false, detail = false }) => ({
    esc: ESC,
    kit: kits.get('radial').primitives,
    children: n => (n === root ? [leaf] : []),
    childCount: n => (n === root ? 1 : 0),
    isCollapsed: id => collapsed && id === root.nodeId,
    isDetailOpen: id => detail && id === root.nodeId,
    quickActions: () => '<button data-door="A.go" data-bound="{}">Go</button>',
    formActions: () => '<form data-door="A.edit" data-bound="{}"><input name="x"></form>',
    actions: () => '',
  });

  // 1. Expanded tree with open detail drawer
  const openHtml = treeSkin.renderRoot([root], makeHelpers({ collapsed: false, detail: true }));
  assert.ok(openHtml.includes('tree-list'));
  assert.ok(openHtml.includes('tree-item'));
  assert.ok(openHtml.includes('tree-row'));
  assert.ok(openHtml.includes('tree-children'));
  assert.ok(openHtml.includes('tree-drawer'));
  assert.ok(openHtml.includes('data-toggle-collapse="ns:root_1"'));
  assert.ok(openHtml.includes('tree-leaf'));
  assert.equal(openHtml.includes('<script>'), false, 'XSS in tree skin');

  // 2. Collapsed branch: hides tree-children and shows +1
  const collapsedHtml = treeSkin.renderRoot([root], makeHelpers({ collapsed: true, detail: false }));
  assert.equal(collapsedHtml.includes('tree-children'), false);
  assert.ok(collapsedHtml.includes('+1'));
  assert.equal(collapsedHtml.includes('tree-drawer'), false);
});
