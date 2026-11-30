import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { OOB_HEADER, OOB_SECRET, createTestEnv } from './helpers.js';

const GATEWAY_HEADERS = {
  'x-colmena-zone': 'dmz',
  'x-colmena-mtls': 'true',
  'x-colmena-asn': 'AS-64500',
};

const ADMIN_HEADERS = {
  [OOB_HEADER]: OOB_SECRET,
  'x-colmena-zone': 'admin',
};

async function issueDemoToken(app: ReturnType<typeof createTestEnv>['app']): Promise<string> {
  const response = await request(app)
    .post('/api/v1/auth/token')
    .send({ role: 'agente_lectura_estadisticas' })
    .expect(201);
  return response.body.token as string;
}

async function issueCoreToken(
  app: ReturnType<typeof createTestEnv>['app'],
  scopes: string[],
): Promise<string> {
  const response = await request(app)
    .post('/admin/tokens')
    .set(ADMIN_HEADERS)
    .send({
      subject: 'svc-nucleo',
      role: 'agente_nucleo',
      scopes,
      ttlSeconds: 120,
      mfa: true,
    })
    .expect(201);
  return response.body.token as string;
}

describe('API Colmena (e2e)', () => {
  it('expone healthz sin autenticación', async () => {
    const { app } = createTestEnv();
    const response = await request(app).get('/healthz').expect(200);
    expect(response.body).toMatchObject({
      status: 'ok',
      service: 'colmena',
      killSwitchLevel: 0,
    });
  });

  it('deniega el acceso a la API sin token (deny-by-default)', async () => {
    const { app } = createTestEnv();
    const response = await request(app)
      .get('/api/v1/public/stats')
      .set(GATEWAY_HEADERS)
      .expect(401);
    expect(response.body.code).toBe('NO_AUTENTICADO');
    expect(response.body.reasons).toContain('token_ausente');
  });

  it('permite estadísticas públicas con token y mTLS', async () => {
    const { app } = createTestEnv();
    const token = await issueDemoToken(app);

    const response = await request(app)
      .get('/api/v1/public/stats')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${token}`)
      .expect(200);

    expect(response.body).toHaveProperty('requestsObserved');
    expect(response.headers['x-colmena-zone']).toBe('dmz');
    expect(response.headers['x-colmena-kill-level']).toBe('0');
  });

  it('deniega el núcleo a un token de solo estadísticas', async () => {
    const { app } = createTestEnv();
    const token = await issueDemoToken(app);

    const response = await request(app)
      .get('/api/v1/core/transactions')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${token}`)
      .expect(403);

    expect(response.body.code).toBe('POLITICA_DENEGADA');
    expect(response.body.reasons).toContain('alcance_insuficiente');
    expect(response.body.reasons).toContain('mfa_requerido');
  });

  it('permite leer y escribir en el núcleo con token MFA y alcance correcto', async () => {
    const { app } = createTestEnv();
    const readToken = await issueCoreToken(app, ['core:transactions:read']);

    const list = await request(app)
      .get('/api/v1/core/transactions')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${readToken}`)
      .expect(200);
    expect(list.body.items.length).toBeGreaterThan(0);

    const writeToken = await issueCoreToken(app, ['core:transactions:write']);
    const created = await request(app)
      .post('/api/v1/core/transactions')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${writeToken}`)
      .send({ account: 'ES9121000418450200051332', amount: 250.75, concept: 'prueba' })
      .expect(201);

    expect(created.body).toMatchObject({
      account: 'ES9121000418450200051332',
      amount: 250.75,
      currency: 'EUR',
      status: 'ACEPTADA',
      acceptedBy: 'svc-nucleo',
    });
  });

  it('rechaza un cuerpo inválido con 400', async () => {
    const { app } = createTestEnv();
    const token = await issueCoreToken(app, ['core:transactions:write']);

    const response = await request(app)
      .post('/api/v1/core/transactions')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${token}`)
      .send({ account: 'x', amount: -5 })
      .expect(400);

    expect(response.body.code).toBe('BAD_REQUEST');
  });

  it('protege el plano de administración con secreto fuera de banda', async () => {
    const { app } = createTestEnv();

    await request(app).get('/admin/status').expect(401);

    const response = await request(app)
      .get('/admin/status')
      .set(ADMIN_HEADERS)
      .expect(200);

    expect(response.body.hexagon.vertices).toHaveLength(6);
    expect(response.body.killSwitch.level).toBe(0);
    expect(response.body.audit.valid).toBe(true);
  });

  it('el Kill Switch L2 bloquea escrituras y rota claves', async () => {
    const { app } = createTestEnv();
    const token = await issueCoreToken(app, ['core:transactions:write']);

    const activation = await request(app)
      .post('/admin/killswitch/level')
      .set(ADMIN_HEADERS)
      .send({ level: 2, reason: 'prueba de contención', confirm: 'ACTIVAR' })
      .expect(200);
    expect(activation.body.state.level).toBe(2);
    expect(activation.body.state.staticMode).toBe(true);

    const blocked = await request(app)
      .post('/api/v1/core/transactions')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${token}`)
      .send({ account: 'ES9121000418450200051332', amount: 10 })
      .expect(503);
    expect(blocked.body.code).toBe('KILL_SWITCH_L2');

    // La rotación de claves deja inservible el token previo.
    const introspection = await request(app)
      .post('/admin/tokens/introspect')
      .set(ADMIN_HEADERS)
      .send({ token })
      .expect(200);
    expect(introspection.body.valid).toBe(false);
    expect(introspection.body.reason).toBe('clave_revocada');

    await request(app)
      .post('/admin/killswitch/deactivate')
      .set(ADMIN_HEADERS)
      .send({ confirm: 'DESACTIVAR' })
      .expect(200);

    const newToken = await issueCoreToken(app, ['core:transactions:write']);
    await request(app)
      .post('/api/v1/core/transactions')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${newToken}`)
      .send({ account: 'ES9121000418450200051332', amount: 10 })
      .expect(201);
  });

  it('aplica cuarentena manual y bloquea el tráfico de la zona', async () => {
    const { app } = createTestEnv();
    const token = await issueDemoToken(app);

    await request(app)
      .post('/admin/isolation/quarantine')
      .set(ADMIN_HEADERS)
      .send({ target: 'zone:public', reason: 'prueba de aislamiento' })
      .expect(201);

    const blocked = await request(app)
      .get('/api/v1/public/stats')
      .set('authorization', `Bearer ${token}`)
      .expect(403);
    expect(blocked.body.code).toBe('CUARENTENA_ACTIVA');

    await request(app)
      .delete('/admin/isolation/quarantine/zone:public')
      .set(ADMIN_HEADERS)
      .expect(200);

    await request(app)
      .get('/api/v1/public/stats')
      .set(GATEWAY_HEADERS)
      .set('authorization', `Bearer ${token}`)
      .expect(200);
  });

  it('ejecuta una copia verificada 3-2-1-1-0 desde el plano OOB', async () => {
    const { app } = createTestEnv();
    const response = await request(app)
      .post('/admin/backup/run')
      .set(ADMIN_HEADERS)
      .expect(201);

    expect(response.body.manifest.compliance).toMatchObject({
      rule: '3-2-1-1-0',
      compliant: true,
    });
    expect(response.body.verification.ok).toBe(true);
    expect(response.body.verification.errors).toBe(0);
  });

  it('simula un enjambre y lo clasifica como aislamiento', async () => {
    const { app } = createTestEnv();
    const response = await request(app)
      .post('/admin/swarm/simulate')
      .set(ADMIN_HEADERS)
      .send({ requests: 60, subnets: 20, endpoint: '/api/v1/public/stats' })
      .expect(200);

    expect(response.body.inserted).toBe(60);
    expect(response.body.assessment.action).toBe('ISOLATE');
    expect(response.body.assessment.metrics.subnets).toBe(20);
  });

  it('mantiene la auditoría íntegra tras toda la actividad', async () => {
    const { app } = createTestEnv();
    await issueDemoToken(app);
    const response = await request(app)
      .get('/admin/audit/verify')
      .set(ADMIN_HEADERS)
      .expect(200);
    expect(response.body.valid).toBe(true);
    expect(response.body.entries).toBeGreaterThan(0);
  });

  it('devuelve 404 con formato Colmena', async () => {
    const { app } = createTestEnv();
    const response = await request(app).get('/ruta/inexistente').expect(404);
    expect(response.body.code).toBe('NOT_FOUND');
  });
});
