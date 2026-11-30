/**
 * Demostración end-to-end de Colmena v2.0.
 *
 * Recorre los seis vértices con peticiones HTTP reales contra la app Express
 * (sin abrir puertos, vía supertest) y muestra por consola cada decisión.
 *
 *   npm run demo
 */
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { silentLogger } from '../src/core/logger.js';
import { buildServices } from '../src/services.js';
import { solveChallenge } from '../src/vertices/v4-friction/proof-of-work.js';

const OOB = 'demo-oob-secret-0123456789abcdef';
const GATEWAY = 'demo-gateway-secret-0123456789';
const GATEWAY_HEADERS = {
  'x-colmena-zone': 'dmz',
  'x-colmena-mtls': 'true',
  'x-colmena-asn': 'AS-64500',
  'x-colmena-gateway': GATEWAY,
};
const ADMIN_HEADERS = {
  'x-colmena-oob-key': OOB,
  'x-colmena-zone': 'admin',
  'x-colmena-gateway': GATEWAY,
};

function title(index: number, text: string): void {
  process.stdout.write(`\n\x1b[36m[${index}]\x1b[0m \x1b[1m${text}\x1b[0m\n`);
}

function ok(text: string): void {
  process.stdout.write(`    \x1b[32m✓\x1b[0m ${text}\n`);
}

function info(label: string, value: unknown): void {
  const rendered = typeof value === 'string' ? value : JSON.stringify(value);
  process.stdout.write(`    · ${label}: ${rendered}\n`);
}

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(`Demostración fallida: ${message}`);
}

async function main(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'colmena-demo-'));
  const config = loadConfig({
    env: 'development',
    demoMode: true,
    oobSecret: OOB,
    gatewaySecret: GATEWAY,
    token: {
      secret: 'demo-token-secret-0123456789abcdef',
      ttlSeconds: 120,
      maxTtlSeconds: 900,
    },
    paths: {
      dataDir: join(process.cwd(), 'data'),
      backupDir: join(dir, 'backups'),
      auditLog: join(dir, 'var', 'audit.log'),
      killSwitchState: join(dir, 'var', 'killswitch.json'),
      killSwitchTrigger: join(dir, 'var', 'killswitch.trigger'),
    },
    friction: {
      enabled: true,
      delayMs: 0,
      powDifficulty: 2,
      powMaxDifficulty: 2,
    },
    rateLimit: {
      ip: { capacity: 10_000, refillPerSecond: 10_000 },
      asn: { capacity: 10_000, refillPerSecond: 10_000 },
      token: { capacity: 10_000, refillPerSecond: 10_000 },
      errorQuota: { maxErrors: 1_000, windowSeconds: 60 },
    },
    logLevel: 'error',
  });

  const services = buildServices(config, { logger: silentLogger });
  const app = createApp(services);

  process.stdout.write(
    '\n\x1b[35m⬡ COLMENA v2.0\x1b[0m — defensa hexagonal contra enjambres de agentes\n',
  );
  info('Directorio de estado', dir);

  // ---------------------------------------------------------------- V2 + V6
  title(1, 'V6 · El sistema arranca operativo (nivel 0)');
  const health = await request(app).get('/healthz').expect(200);
  info('healthz', health.body);
  ok('Kill Switch en nivel 0, API en línea.');

  title(2, 'V2 · Token efímero de la capa pública');
  const publicTokenResponse = await request(app)
    .post('/api/v1/auth/token')
    .send({ role: 'agente_lectura_estadisticas' })
    .expect(201);
  const publicToken = publicTokenResponse.body.token as string;
  info('TTL', `${publicTokenResponse.body.ttlSeconds}s (máx. 900)`);
  info('Alcances', publicTokenResponse.body.scopes);

  const stats = await request(app)
    .get('/api/v1/public/stats')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${publicToken}`)
    .expect(200);
  ok(`Estadísticas públicas servidas (${stats.body.requestsObserved} eventos observados).`);

  title(3, 'V2 · Un token público no puede tocar el núcleo');
  const denied = await request(app)
    .get('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${publicToken}`)
    .expect(403);
  info('Motivos', denied.body.reasons);
  ok('Deny-by-default: alcance insuficiente y MFA ausente.');

  title(4, 'V2 · El plano OOB emite un token de núcleo con MFA');
  const coreTokenResponse = await request(app)
    .post('/admin/tokens')
    .set(ADMIN_HEADERS)
    .send({
      subject: 'svc-nucleo',
      role: 'agente_nucleo',
      scopes: ['core:transactions:read', 'core:transactions:write'],
      ttlSeconds: 120,
      mfa: true,
    })
    .expect(201);
  const coreToken = coreTokenResponse.body.token as string;
  info('Clave de firma', coreTokenResponse.body.keyId);

  const list = await request(app)
    .get('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${coreToken}`)
    .expect(200);
  ok(`Lectura del núcleo autorizada (${list.body.items.length} transacciones).`);

  const created = await request(app)
    .post('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${coreToken}`)
    .send({ account: 'ES9121000418450200051332', amount: 250.75, concept: 'demo' })
    .expect(201);
  ok(`Transacción ${created.body.id} aceptada por ${created.body.acceptedBy}.`);

  // -------------------------------------------------------------------- V4
  title(5, 'V4 · Fricción progresiva ante un patrón sincronizado');
  const now = services.clock();
  // Enumeración distribuida low-and-slow: 15 subredes contra un mismo recurso.
  for (let index = 0; index < 15; index += 1) {
    services.detector.register({
      ts: now,
      ip: `10.0.${index}.5`,
      subnet: `10.0.${index}.0/24`,
      asn: `AS-${200 + index}`,
      endpoint: 'GET /api/v1/public/stats',
      uaHash: 'ua-bot',
      method: 'GET',
    });
  }

  const challengeResponse = await request(app)
    .get('/api/v1/public/stats')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${publicToken}`)
    .expect(428);
  const challenge = challengeResponse.body.challenge as {
    id: string;
    challenge: string;
    difficulty: number;
  };
  info('Proof-of-Work', `dificultad ${challenge.difficulty} (${'0'.repeat(challenge.difficulty)}…)`);
  const solution = solveChallenge(challenge.challenge, challenge.difficulty);
  assert(solution !== undefined, 'no se encontró solución al PoW');
  info('Nonce resuelto', `${solution.nonce} (${solution.attempts} intentos)`);

  const solved = await request(app)
    .get('/api/v1/public/stats')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${publicToken}`)
    .set('x-colmena-pow-id', challenge.id)
    .set('x-colmena-pow-nonce', String(solution.nonce))
    .expect(200);
  ok(`Fricción superada; petición servida (acción ${solved.headers['x-colmena-action']}).`);

  // -------------------------------------------------------------------- V3
  title(6, 'V3 · Enjambre coordinado multi-subred → aislamiento');
  services.detector.reset();
  services.limiter.reset();
  services.errorQuota.reset();

  const simulated = await request(app)
    .post('/admin/swarm/simulate')
    .set(ADMIN_HEADERS)
    .send({ requests: 60, subnets: 20, endpoint: '/api/v1/public/stats' })
    .expect(200);
  info('Métricas', {
    total: simulated.body.assessment.metrics.total,
    subredes: simulated.body.assessment.metrics.subnets,
    entropía: simulated.body.assessment.metrics.endpointEntropy.toFixed(2),
  });
  info('Acción', `${simulated.body.assessment.action} (riesgo ${simulated.body.assessment.riskScore})`);
  ok(simulated.body.assessment.reasons[0]);

  const swarmBlocked = await request(app)
    .get('/api/v1/public/stats')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${publicToken}`)
    .expect(403);
  info('Respuesta', swarmBlocked.body.code);
  ok('El patrón de enjambre queda aislado antes de llegar al núcleo.');

  // Limpieza de la simulación
  for (const entry of services.quarantine.list()) {
    if (entry.source === 'swarm-detector') services.quarantine.remove(entry.target);
  }
  services.detector.reset();
  services.limiter.reset();
  services.errorQuota.reset();

  // -------------------------------------------------------------------- V1
  title(7, 'V1 · Microsegmentación: público → núcleo está prohibido');
  info(
    'public → core',
    services.isolation.canCommunicate({ from: 'public', to: 'core' }),
  );
  info(
    'dmz → core vía proxy-inspeccion:8443',
    services.isolation.canCommunicate({
      from: 'dmz',
      to: 'core',
      via: 'proxy-inspeccion',
      port: 8443,
    }),
  );

  // -------------------------------------------------------------------- V5
  title(8, 'V5 · Copia 3-2-1-1-0 con WORM y verificación de hashes');
  const backup = await request(app)
    .post('/admin/backup/run')
    .set(ADMIN_HEADERS)
    .expect(201);
  info('Cumplimiento', backup.body.manifest.compliance);
  info('Verificación', {
    ok: backup.body.verification.ok,
    ficheros: backup.body.verification.checkedFiles,
    errores: backup.body.verification.errors,
  });
  ok('Cuatro copias, dos medios, dos fuera de sitio, una inmutable, cero errores.');

  // -------------------------------------------------------------------- V6
  title(9, 'V6 · Kill Switch nivel 2: solo lectura y rotación de claves');
  const activation = await request(app)
    .post('/admin/killswitch/level')
    .set(ADMIN_HEADERS)
    .send({ level: 2, reason: 'contención de demostración', confirm: 'ACTIVAR' })
    .expect(200);
  info('Estado', activation.body.state);

  const blockedWrite = await request(app)
    .post('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${coreToken}`)
    .send({ account: 'ES9121000418450200051332', amount: 1 })
    .expect(503);
  info('Escritura bloqueada', blockedWrite.body.code);

  const introspection = await request(app)
    .post('/admin/tokens/introspect')
    .set(ADMIN_HEADERS)
    .send({ token: coreToken })
    .expect(200);
  info('Token anterior', introspection.body);
  ok('La rotación de claves invalida todas las sesiones activas.');

  const freshTokenResponse = await request(app)
    .post('/admin/tokens')
    .set(ADMIN_HEADERS)
    .send({
      subject: 'svc-nucleo',
      role: 'agente_nucleo',
      scopes: ['core:transactions:read', 'core:transactions:write'],
      mfa: true,
    })
    .expect(201);
  const freshToken = freshTokenResponse.body.token as string;

  await request(app)
    .get('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${freshToken}`)
    .expect(200);
  ok('L2 permite lectura con un token nuevo (modo estático).');

  const blockedWrite2 = await request(app)
    .post('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${freshToken}`)
    .send({ account: 'ES9121000418450200051332', amount: 1 })
    .expect(503);
  info('Escritura bloqueada', blockedWrite2.body.code);
  ok('L2 bloquea toda escritura de datos.');

  await request(app)
    .post('/admin/killswitch/deactivate')
    .set(ADMIN_HEADERS)
    .send({ confirm: 'DESACTIVAR' })
    .expect(200);
  await request(app)
    .post('/api/v1/core/transactions')
    .set(GATEWAY_HEADERS)
    .set('authorization', `Bearer ${freshToken}`)
    .send({ account: 'ES9121000418450200051332', amount: 10 })
    .expect(201);
  ok('Sistema reactivado; la escritura vuelve a estar permitida.');

  // ------------------------------------------------------------- Auditoría
  title(10, 'Auditoría · Cadena de hashes íntegra');
  const audit = await request(app)
    .get('/admin/audit/verify')
    .set(ADMIN_HEADERS)
    .expect(200);
  info('Entradas', audit.body.entries);
  ok(audit.body.valid ? 'Cadena verificada sin manipulaciones.' : '¡Cadena rota!');

  const hexagon = await request(app)
    .get('/admin/status')
    .set(ADMIN_HEADERS)
    .expect(200);
  process.stdout.write('\n\x1b[35m⬡ Estado final del hexágono\x1b[0m\n');
  for (const vertex of hexagon.body.hexagon.vertices) {
    const mark = vertex.healthy ? '\x1b[32m●\x1b[0m' : '\x1b[33m●\x1b[0m';
    process.stdout.write(`  ${mark} ${vertex.id} ${vertex.name}: ${vertex.detail}\n`);
  }
  info('Backups en disco', readdirSync(join(dir, 'backups')).length);
  process.stdout.write(
    '\n\x1b[32mDemostración completada.\x1b[0m Estado efímero en ' + dir + '\n\n',
  );
}

main().catch((error: unknown) => {
  process.stderr.write(
    `\n\x1b[31mError en la demostración:\x1b[0m ${
      error instanceof Error ? error.stack ?? error.message : String(error)
    }\n`,
  );
  process.exitCode = 1;
});
