// chassis/store-scope.js — cartridge storage isolation by prefix store.scope(prefix) (05 §3)
function scopeStore(store, prefix) {
  if (!store) return null;
  if (!prefix || !/^[a-z0-9_-]+$/i.test(prefix)) throw new Error(`store.scope: invalid prefix "${prefix}"`);
  const key = collection => `${prefix}__${collection}`;
  return {
    prefix,
    init: () => (store.init ? store.init() : Promise.resolve()),
    close: () => (store.close ? store.close() : Promise.resolve()),
    saveRecord: (col, record) => store.saveRecord(key(col), record),
    listRecords: col => store.listRecords(key(col)),
    getRecord: store.getRecord ? (col, id) => store.getRecord(key(col), id) : undefined,
    saveSetting: store.saveSetting ? (k, v) => store.saveSetting(key(k), v) : undefined,
    getSetting: store.getSetting ? k => store.getSetting(key(k)) : undefined,
    withTransaction: store.withTransaction
      ? fn => store.withTransaction(tx => fn(scopeStore(tx, prefix)))
      : undefined,
  };
}

module.exports = { scopeStore };
