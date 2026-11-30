import type { RequestHandler } from 'express';
import { sha256Hex } from '../core/hash.js';
import type { ColmenaServices } from '../services.js';
import { resolveContext, ensureColmenaState } from '../http/context.js';
import type { ColmenaRequest } from '../http/types.js';
import type { TokenClaims } from '../vertices/v2-zero-trust/token-service.js';
import type { SwarmAssessment } from '../vertices/v3-defensive-ai/swarm-detector.js';

export function contextMiddleware(services: ColmenaServices): RequestHandler {
  return (req, res, next) => {
    const context = resolveContext(req, services.config);
    ensureColmenaState(req, context);
    res.setHeader('x-colmena-request-id', context.requestId);
    res.setHeader('x-colmena-zone', context.zone);
    next();
  };
}

function extractBearer(headerValue: string | undefined): string | undefined {
  if (!headerValue) return undefined;
  const match = /^Bearer\s+(.+)$/i.exec(headerValue.trim());
  return match?.[1];
}

function routeCost(method: string, path: string): number {
  if (path.startsWith('/api/v1/core/transactions')) {
    return method === 'POST' ? 10 : 5;
  }
  if (path.startsWith('/api/v1/auth/')) return 2;
  return 1;
}

/**
 * Guardián Colmena: aplica en orden los seis vértices sobre cada petición.
 * V6 (corte) -> V1 (cuarentena) -> V4 (cuotas) -> V3 (detección/fricción)
 * -> V2 (política Zero Trust) -> auditoría inmutable.
 */
export function colmenaGuard(services: ColmenaServices): RequestHandler {
  return async (req, res, next) => {
    const typed = req as ColmenaRequest;
    const context = typed.colmena.context;
    const { method, path } = context;

    let assessment: SwarmAssessment | undefined;
    let tarpitMs = 0;

    res.on('finish', () => {
      if (res.statusCode >= 400 && res.statusCode < 500 && res.statusCode !== 429) {
        services.errorQuota.record(context.ip);
      }
      services.audit.append(
        'request',
        {
          method,
          path,
          status: res.statusCode,
          zone: context.zone,
          ip: context.ip,
          subnet: context.subnet,
          asn: context.asn,
          action: assessment?.action ?? 'ALLOW',
          riskScore: assessment?.riskScore ?? 0,
          tarpitMs,
          durationMs: Date.now() - context.startedAt,
        },
        'http',
      );
    });

    res.setHeader('x-colmena-kill-level', String(services.killSwitch.getState().level));

    if (path === '/healthz') {
      next();
      return;
    }

    // --- V6: Kill Switch (siempre primero) ---------------------------------
    const killCheck = services.killSwitch.checkRequest({
      method,
      path,
      zone: context.zone,
    });
    if (!killCheck.allowed) {
      res.status(killCheck.status).json({
        error: 'BLOQUEO_COLMENA',
        code: `KILL_SWITCH_L${services.killSwitch.getState().level}`,
        message: killCheck.reason,
        requestId: context.requestId,
      });
      return;
    }

    // --- V1: cuarentena activa ---------------------------------------------
    const quarantinedTarget = [context.ip, context.subnet, `zone:${context.zone}`].find(
      (target) => services.quarantine.has(target),
    );
    if (quarantinedTarget) {
      const entry = services.quarantine.get(quarantinedTarget);
      res.status(403).json({
        error: 'BLOQUEO_COLMENA',
        code: 'CUARENTENA_ACTIVA',
        message: `Objetivo aislado: ${entry?.reason ?? quarantinedTarget}`,
        requestId: context.requestId,
      });
      return;
    }

    // --- V4: cuota de errores 4xx (anti-enumeración) ------------------------
    const quota = services.errorQuota.check(context.ip);
    if (quota.blocked) {
      res.setHeader('retry-after', String(quota.retryAfterSeconds));
      res.status(429).json({
        error: 'BLOQUEO_COLMENA',
        code: 'CUOTA_ERRORES_EXCEDIDA',
        message: 'Demasiados errores 4xx: enumeración bloqueada (POL-COL-04.3).',
        retryAfterSeconds: quota.retryAfterSeconds,
        requestId: context.requestId,
      });
      return;
    }

    // --- V4: rate limiting multinivel --------------------------------------
    const cost = routeCost(method, path);
    const authHeader = req.get('authorization');
    const tokenKey = authHeader ? `tok:${sha256Hex(authHeader).slice(0, 16)}` : undefined;

    const ipResult = services.limiter.consume(
      `ip:${context.ip}`,
      services.config.rateLimit.ip,
      cost,
    );
    const asnResult = services.limiter.consume(
      `asn:${context.asn}`,
      services.config.rateLimit.asn,
      cost,
    );
    const tokenResult = tokenKey
      ? services.limiter.consume(tokenKey, services.config.rateLimit.token, cost)
      : { allowed: true, remaining: 0, retryAfterSeconds: 0 };

    const failed = !ipResult.allowed
      ? { level: 'ip' as const, ...ipResult }
      : !asnResult.allowed
        ? { level: 'asn' as const, ...asnResult }
        : !tokenResult.allowed
          ? { level: 'token' as const, ...tokenResult }
          : undefined;

    if (failed) {
      res.setHeader('retry-after', String(failed.retryAfterSeconds));
      res.status(429).json({
        error: 'BLOQUEO_COLMENA',
        code: 'RATE_LIMIT',
        message: `Cuota ${failed.level} excedida (POL-COL-04).`,
        level: failed.level,
        retryAfterSeconds: failed.retryAfterSeconds,
        requestId: context.requestId,
      });
      return;
    }

    // --- V3: detección de enjambre y fricción ------------------------------
    if (path.startsWith('/api/')) {
      assessment = services.detector.register({
        ip: context.ip,
        subnet: context.subnet,
        asn: context.asn,
        endpoint: `${method} ${path}`,
        uaHash: context.userAgentHash,
        method,
      });

      if (assessment.action === 'ISOLATE') {
        services.quarantine.add(context.subnet, {
          reason: assessment.reasons[0] ?? 'patrón de enjambre',
          source: 'swarm-detector',
          ttlSeconds: services.config.swarm.isolationSeconds,
        });
        services.quarantine.add(context.ip, {
          reason: assessment.reasons[0] ?? 'patrón de enjambre',
          source: 'swarm-detector',
          ttlSeconds: services.config.swarm.isolationSeconds,
        });
        services.audit.append('swarm.isolate', {
          ip: context.ip,
          subnet: context.subnet,
          asn: context.asn,
          riskScore: assessment.riskScore,
          reasons: assessment.reasons,
          metrics: assessment.metrics,
        });
        res.status(403).json({
          error: 'BLOQUEO_COLMENA',
          code: 'ENJAMBRE_DETECTADO',
          message: assessment.reasons[0] ?? 'Patrón de enjambre coordinado.',
          action: assessment.action,
          riskScore: assessment.riskScore,
          requestId: context.requestId,
        });
        return;
      }

      if (assessment.action === 'FRICTION') {
        const powId = req.get('x-colmena-pow-id');
        const powNonce = req.get('x-colmena-pow-nonce');
        const solved =
          powId !== undefined &&
          powNonce !== undefined &&
          services.pow.verify(powId, Number.parseInt(powNonce, 10));

        if (!solved) {
          const challenge = services.pow.issue(assessment.riskScore);
          services.audit.append('swarm.friction', {
            ip: context.ip,
            subnet: context.subnet,
            riskScore: assessment.riskScore,
            reasons: assessment.reasons,
            challengeId: challenge.id,
          });
          res.status(428).json({
            error: 'FRICCION_REQUERIDA',
            code: 'PROOF_OF_WORK',
            message:
              'Se requiere prueba de trabajo para continuar (POL-COL-04.2).',
            challenge: {
              id: challenge.id,
              challenge: challenge.challenge,
              difficulty: challenge.difficulty,
              expiresAt: challenge.expiresAt,
            },
            riskScore: assessment.riskScore,
            requestId: context.requestId,
          });
          return;
        }
        tarpitMs = await services.tarpit.apply(assessment.riskScore);
      } else if (assessment.action === 'MONITOR') {
        tarpitMs = await services.tarpit.apply(0.2);
      }
    }

    // --- V2: política Zero Trust -------------------------------------------
    const isProtectedApi =
      path.startsWith('/api/') && !path.startsWith('/api/v1/auth/');
    if (isProtectedApi) {
      const bearer = extractBearer(authHeader);
      let claims: TokenClaims | undefined;

      if (bearer) {
        const verification = services.tokens.verify(bearer);
        if (verification.valid) {
          claims = verification.claims;
        } else {
          services.audit.append('auth.failed', {
            reason: verification.reason,
            ip: context.ip,
            path,
          });
        }
      }

      const decision = services.policy.evaluate({
        method,
        path,
        zone: context.zone,
        mtlsVerified: context.mtlsVerified,
        token: claims,
        chainDepth: context.chainDepth,
      });

      if (!decision.allow) {
        const status = claims ? 403 : 401;
        res.status(status).json({
          error: 'BLOQUEO_COLMENA',
          code: claims ? 'POLITICA_DENEGADA' : 'NO_AUTENTICADO',
          message: 'Petición rechazada por el motor de políticas (POL-COL-02).',
          reasons: decision.reasons,
          policy: decision.policy?.id,
          requiredScopes: decision.requiredScopes,
          requestId: context.requestId,
        });
        return;
      }

      typed.colmena.claims = claims;
    }

    typed.colmena.assessment = assessment;
    typed.colmena.tarpitMs = tarpitMs;
    res.setHeader('x-colmena-action', assessment?.action ?? 'ALLOW');
    res.setHeader('x-colmena-risk', String(assessment?.riskScore ?? 0));
    next();
  };
}
