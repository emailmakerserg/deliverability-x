// chassis/compatibility.js — pre-start validation of cartridge manifests (05 §4, §8, H2, H6)
function parseMajor(ver) {
  const m = /^(\d+)/.exec(String(ver || ''));
  return m ? Number(m[1]) : null;
}

function validateCartridges({ manifests, providedCaps = {}, scarceOwners = {}, frameApi = '1.0' }) {
  const errors = [];
  const chassisMajor = parseMajor(frameApi);
  const seenNames = new Set();
  const seenNamespaces = new Map();
  const seenPrefixes = new Map();
  const seenTruths = new Map();
  const seenDoors = new Map();
  const seenRights = new Map();
  const ownedScarce = new Map(Object.entries(scarceOwners)); // capName -> ownerName

  for (const m of manifests) {
    if (!m || !m.name) { errors.push('manifest is missing a name'); continue; }
    if (seenNames.has(m.name)) errors.push(`duplicate cartridge name: ${m.name}`);
    seenNames.add(m.name);

    // 1. Validate frameApi
    const reqMajor = parseMajor(m.frameApi);
    if (reqMajor === null || reqMajor !== chassisMajor) {
      errors.push(`${m.name}: incompatible frameApi "${m.frameApi}" (chassis: ${frameApi})`);
    }

    // 2. Validate requires (capabilities + scarce resources)
    for (const req of m.requires || []) {
      const cap = typeof req === 'string' ? req : req.cap;
      if (!Object.hasOwn(providedCaps, cap) || providedCaps[cap] === undefined || providedCaps[cap] === null) {
        errors.push(`${m.name}: required capability "${cap}" is not provided`);
      }
      if (req.scarce && !ownedScarce.has(cap)) {
        errors.push(`${m.name}: scarce resource "${cap}" has no single owner on the chassis (P22)`);
      }
    }

    // 3. Validate declared ownership of scarce resources (multiple owners forbidden, P22, H6)
    for (const scarceCap of m.ownsScarce || []) {
      if (ownedScarce.has(scarceCap)) {
        errors.push(`scarce resource conflict "${scarceCap}": already owned by "${ownedScarce.get(scarceCap)}", claimed by "${m.name}"`);
      } else {
        ownedScarce.set(scarceCap, m.name);
      }
    }

    // 4. Validate truth ownership uniqueness (owns, 05 §7, P14)
    for (const truth of m.owns || []) {
      if (seenTruths.has(truth)) {
        errors.push(`truth owner conflict "${truth}": "${seenTruths.get(truth)}" and "${m.name}"`);
      } else {
        seenTruths.set(truth, m.name);
      }
    }

    // 5. Validate storage.prefix uniqueness (05 §3)
    const prefix = m.storage?.prefix;
    if (!prefix) {
      errors.push(`${m.name}: storage.prefix is not declared`);
    } else if (seenPrefixes.has(prefix)) {
      errors.push(`storage.prefix conflict "${prefix}": "${seenPrefixes.get(prefix)}" and "${m.name}"`);
    } else {
      seenPrefixes.set(prefix, m.name);
    }

    // 6. Validate namespace uniqueness (emits)
    for (const em of m.emits || []) {
      if (seenNamespaces.has(em.namespace)) {
        errors.push(`namespace conflict "${em.namespace}": "${seenNamespaces.get(em.namespace)}" and "${m.name}"`);
      } else {
        seenNamespaces.set(em.namespace, m.name);
      }
    }

    // 7. Validate doors (provides) and permissions (rights) uniqueness
    for (const door of m.provides || []) {
      const doorName = typeof door === 'string' ? door : door.name;
      if (seenDoors.has(doorName)) {
        errors.push(`door name conflict "${doorName}": "${seenDoors.get(doorName)}" and "${m.name}"`);
      } else {
        seenDoors.set(doorName, m.name);
      }
    }
    for (const right of m.rights || []) {
      if (seenRights.has(right)) {
        errors.push(`permission conflict "${right}": "${seenRights.get(right)}" and "${m.name}"`);
      } else {
        seenRights.set(right, m.name);
      }
    }
  }

  return errors.length ? { ok: false, errors } : { ok: true, errors: [] };
}

module.exports = { validateCartridges, parseMajor };
