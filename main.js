// main.js — sole place reading process.env; launches DeliverabilityX with the real world
const { realClock, seededChance } = require('./world/real');
const { memoryStore } = require('./world/store-memory');
const { makeActorResolver } = require('./world/auth');
const { createDnsProbe } = require('./world/dns-probe');
const { createTelemetry } = require('./world/click-telemetry');
const { DECLARATION, ALL_RIGHTS, assemble, boot, serve, shutdown } = require('./assembly');

function buildWorldFromEnv(seed) {
  const clock = realClock();
  let store = memoryStore();
  if (process.env.DATABASE_URL) {
    const { pgStore } = require('./world/store-pg');
    store = pgStore({ connectionString: process.env.DATABASE_URL });
  }
  const tokens = process.env.OPERATOR_TOKEN
    ? { [process.env.OPERATOR_TOKEN]: { name: 'operator', rights: ALL_RIGHTS } }
    : {};
  const telemetry = createTelemetry({
    logPath: process.env.TELEMETRY_LOG || undefined,
    app: 'deliverability-x-en',
    clock,
  });
  return {
    clock,
    chance: seededChance(seed),
    probe: createDnsProbe({
      dnsTimeoutMs: Number(process.env.DNS_TIMEOUT_MS) || 3000,
      smtpTimeoutMs: Number(process.env.SMTP_TIMEOUT_MS) || 3200,
    }),
    store,
    telemetry,
    log: console,
    resolveActor: makeActorResolver({ defaultActor: DECLARATION.actor, tokens }),
  };
}

async function main() {
  const seed = Number(process.env.SEED) || Date.now();
  const declaration = {
    ...DECLARATION,
    port: Number(process.env.PORT) || DECLARATION.port,
    host: process.env.HOST || DECLARATION.host,
  };
  const system = await serve(boot(assemble(buildWorldFromEnv(seed), declaration)));
  console.log(`DeliverabilityX listening at ${system.webServer.address()} (seed ${seed})`);

  const stop = async () => {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
    process.on('SIGINT', () => process.exit(130));
    await shutdown(system);
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

if (require.main === module) main().catch(err => { console.error(err); process.exit(1); });
module.exports = { main, buildWorldFromEnv };
