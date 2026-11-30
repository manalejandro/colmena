import { Router } from 'express';
import { z } from 'zod';
import { conflict } from '../core/errors.js';
import { buildHexagonStatus } from '../core/hexagon.js';
import { newId } from '../core/ids.js';
import { requireOob } from '../middleware/oob-guard.js';
import type { ColmenaServices } from '../services.js';

const killActivateSchema = z.object({
  level: z.number().int().min(1).max(3),
  reason: z.string().min(3).max(280),
  targets: z.array(z.string().min(1)).max(50).optional(),
  confirm: z.literal('ACTIVAR'),
});

const killDeactivateSchema = z.object({
  confirm: z.literal('DESACTIVAR'),
});

const issueTokenSchema = z.object({
  subject: z.string().min(1).max(128),
  role: z.string().min(1).max(64),
  scopes: z.array(z.string().min(1)).min(1).max(20),
  ttlSeconds: z.number().int().min(1).max(900).optional(),
  mfa: z.boolean().optional(),
  chainDepth: z.number().int().min(0).max(10).optional(),
  origin: z.string().min(1).max(64).optional(),
});

const revokeSchema = z
  .object({
    subject: z.string().min(1).optional(),
    jti: z.string().min(1).optional(),
  })
  .refine((value) => value.subject !== undefined || value.jti !== undefined, {
    message: 'Indica subject o jti.',
  });

const sandboxSchema = z.object({
  name: z.string().min(1).max(64),
  ttlSeconds: z.number().int().min(1).max(3_600).optional(),
  egressAllowlist: z.array(z.string().min(1)).max(20).optional(),
  networkEnabled: z.boolean().optional(),
});

const flowSchema = z.object({
  from: z.enum(['public', 'dmz', 'core', 'admin', 'sandbox']),
  to: z.enum(['public', 'dmz', 'core', 'admin', 'sandbox']),
  via: z.string().min(1).max(64).optional(),
  port: z.number().int().min(1).max(65_535).optional(),
  target: z.string().min(1).max(128).optional(),
});

const quarantineSchema = z.object({
  target: z.string().min(1).max(128),
  reason: z.string().min(3).max(280),
  ttlSeconds: z.number().int().min(1).max(86_400).optional(),
});

const simulateSchema = z.object({
  requests: z.number().int().min(1).max(500).default(60),
  subnets: z.number().int().min(1).max(100).default(20),
  endpoint: z.string().min(1).max(128).default('/api/v1/public/stats'),
});

export function adminRouter(services: ColmenaServices): Router {
  const router = Router();
  router.use(requireOob(services.config));

  router.get('/status', (_req, res) => {
    const backup = services.backups.status();
    res.json({
      hexagon: buildHexagonStatus(services),
      killSwitch: services.killSwitch.getState(),
      tokens: services.tokens.stats,
      isolation: services.isolation.snapshot(),
      quarantine: services.quarantine.list(),
      swarm: services.detector.snapshot(),
      rateLimit: { buckets: services.limiter.size },
      backups: {
        copies: backup.copies,
        compliant: backup.compliant,
        lastId: backup.last?.id,
        verification: backup.verification,
      },
      audit: services.audit.verify(),
    });
  });

  // --- V6: Kill Switch -----------------------------------------------------
  router.get('/killswitch', (_req, res) => {
    res.json(services.killSwitch.getState());
  });

  router.post('/killswitch/level', (req, res) => {
    const body = killActivateSchema.parse(req.body);
    const state = services.killSwitch.activate(body.level as 1 | 2 | 3, {
      reason: body.reason,
      actor: 'admin-oob',
      targets: body.targets,
    });
    res.json({ activated: true, state: services.killSwitch.getState() });
  });

  router.post('/killswitch/deactivate', (req, res) => {
    killDeactivateSchema.parse(req.body);
    const state = services.killSwitch.deactivate('admin-oob');
    res.json({ deactivated: true, state: services.killSwitch.getState() });
  });

  // --- V2: Tokens ----------------------------------------------------------
  router.post('/tokens', (req, res) => {
    const body = issueTokenSchema.parse(req.body);
    const issued = services.tokens.issue({
      subject: body.subject,
      role: body.role,
      scopes: body.scopes,
      ttlSeconds: body.ttlSeconds,
      mfa: body.mfa,
      chainDepth: body.chainDepth,
      origin: body.origin ?? 'admin-oob',
    });
    services.audit.append('token.issued', {
      subject: issued.claims.sub,
      role: issued.claims.role,
      scopes: issued.claims.scopes,
      keyId: issued.keyId,
      origin: issued.claims.origin,
    });
    res.status(201).json({
      token: issued.token,
      keyId: issued.keyId,
      claims: issued.claims,
      ttlSeconds: Math.round((issued.claims.exp - issued.claims.iat) / 1000),
    });
  });

  router.post('/tokens/rotate', (_req, res) => {
    const keyId = services.tokens.rotateKeys();
    services.audit.append('token.rotated', {
      reason: 'admin-request',
      activeKeyId: keyId,
    });
    res.json({ rotated: true, activeKeyId: keyId });
  });

  router.post('/tokens/revoke', (req, res) => {
    const body = revokeSchema.parse(req.body);
    if (body.subject) services.tokens.revokeSubject(body.subject);
    if (body.jti) services.tokens.revokeToken(body.jti);
    services.audit.append('token.revoked', body);
    res.json({ revoked: true, ...body });
  });

  // --- V5: Copias inmutables ----------------------------------------------
  router.post('/backup/run', (_req, res) => {
    const manifest = services.backups.run();
    const verification = services.backups.verify(manifest.id);
    services.audit.append('backup.created', {
      id: manifest.id,
      copies: manifest.copies.length,
      lockedUntil: manifest.lockedUntil,
      compliance: manifest.compliance,
    });
    services.audit.append('backup.verified', {
      id: manifest.id,
      ok: verification.ok,
      errors: verification.errors,
      checkedFiles: verification.checkedFiles,
    });
    res.status(201).json({
      manifest: {
        id: manifest.id,
        createdAt: manifest.createdAt,
        lockedUntil: manifest.lockedUntil,
        retentionDays: manifest.retentionDays,
        copies: manifest.copies.map((copy) => ({
          name: copy.name,
          media: copy.media,
          offsite: copy.offsite,
          immutable: copy.immutable,
          files: copy.files.length,
        })),
        compliance: manifest.compliance,
      },
      verification,
    });
  });

  router.get('/backup', (_req, res) => {
    const status = services.backups.status();
    res.json({
      copies: status.copies,
      compliant: status.compliant,
      last: status.last
        ? {
            id: status.last.id,
            createdAt: status.last.createdAt,
            lockedUntil: status.last.lockedUntil,
            compliance: status.last.compliance,
            copies: status.last.copies.map((copy) => ({
              name: copy.name,
              media: copy.media,
              offsite: copy.offsite,
              immutable: copy.immutable,
              files: copy.files.length,
            })),
          }
        : null,
      verification: status.verification,
    });
  });

  router.post('/backup/prune', (_req, res) => {
    const result = services.backups.prune();
    services.audit.append('backup.pruned', result);
    res.json(result);
  });

  router.delete('/backup/:id', (req, res) => {
    const result = services.backups.delete(req.params.id);
    if (!result.deleted) {
      throw conflict(result.reason, { id: req.params.id });
    }
    services.audit.append('backup.deleted', { id: req.params.id });
    res.json(result);
  });

  // --- Auditoría -----------------------------------------------------------
  router.get('/audit/verify', (_req, res) => {
    res.json(services.audit.verify());
  });

  router.get('/audit', (req, res) => {
    const raw = req.query.limit;
    const limit = typeof raw === 'string' ? Number.parseInt(raw, 10) : 50;
    const safeLimit = Number.isFinite(limit) ? Math.min(Math.max(limit, 1), 500) : 50;
    res.json({ entries: services.audit.read(safeLimit) });
  });

  // --- V1: Aislamiento -----------------------------------------------------
  router.get('/isolation', (_req, res) => {
    res.json({
      snapshot: services.isolation.snapshot(),
      sandboxes: services.isolation.listSandboxes(),
      quarantine: services.quarantine.list(),
    });
  });

  router.post('/isolation/check', (req, res) => {
    const body = flowSchema.parse(req.body);
    res.json(services.isolation.canCommunicate(body));
  });

  router.post('/isolation/sandbox', (req, res) => {
    const body = sandboxSchema.parse(req.body);
    const sandbox = services.isolation.registerSandbox(body);
    services.audit.append('sandbox.created', {
      id: sandbox.id,
      name: sandbox.name,
      expiresAt: sandbox.expiresAt,
    });
    res.status(201).json(sandbox);
  });

  router.post('/isolation/sandbox/:id/egress', (req, res) => {
    const schema = z.object({ host: z.string().min(1).max(255) });
    const body = schema.parse(req.body);
    res.json(services.isolation.checkEgress(req.params.id, body.host));
  });

  router.post('/isolation/quarantine', (req, res) => {
    const body = quarantineSchema.parse(req.body);
    const entry = services.quarantine.add(body.target, {
      reason: body.reason,
      source: 'admin',
      ttlSeconds: body.ttlSeconds,
    });
    services.audit.append('quarantine.added', { ...entry });
    res.status(201).json(entry);
  });

  router.delete('/isolation/quarantine/:target', (req, res) => {
    const removed = services.quarantine.remove(req.params.target);
    services.audit.append('quarantine.removed', {
      target: req.params.target,
      removed,
    });
    res.json({ target: req.params.target, removed });
  });

  // --- V3 / V4: observabilidad y simulación --------------------------------
  router.get('/swarm', (_req, res) => {
    res.json(services.detector.snapshot());
  });

  router.post('/swarm/reset', (_req, res) => {
    services.detector.reset();
    services.limiter.reset();
    services.errorQuota.reset();
    services.audit.append('swarm.reset', { actor: 'admin-oob' });
    res.json({ reset: true });
  });

  router.post('/swarm/simulate', (req, res) => {
    const body = simulateSchema.parse(req.body);
    const now = services.clock();
    let last = services.detector.assess(now);
    for (let index = 0; index < body.requests; index += 1) {
      const subnetIndex = index % body.subnets;
      last = services.detector.register({
        ts: now + index * 5,
        ip: `10.20.${subnetIndex}.${(index % 250) + 1}`,
        subnet: `10.20.${subnetIndex}.0/24`,
        asn: `AS-${1000 + (index % body.subnets)}`,
        endpoint: `GET ${body.endpoint}`,
        uaHash: `sim-${index % 3}`,
        method: 'GET',
      });
    }
    services.audit.append('swarm.simulated', {
      requests: body.requests,
      subnets: body.subnets,
      action: last.action,
      riskScore: last.riskScore,
    });
    res.json({ inserted: body.requests, assessment: last });
  });

  // --- Utilidades ----------------------------------------------------------
  router.post('/tokens/introspect', (req, res) => {
    const schema = z.object({ token: z.string().min(1) });
    const body = schema.parse(req.body);
    res.json(services.tokens.verify(body.token));
  });

  router.post('/sandbox/self-test', (_req, res) => {
    const sandbox = services.isolation.registerSandbox({
      name: `self-test-${newId('run')}`,
      ttlSeconds: 60,
    });
    res.json({
      sandbox,
      egressDefaultDeny: services.isolation.checkEgress(sandbox.id, 'example.com'),
    });
  });

  return router;
}
