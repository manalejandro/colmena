import { Router } from 'express';
import { z } from 'zod';
import type { ColmenaServices } from '../services.js';

const demoTokenSchema = z.object({
  role: z.string().min(1).max(64).default('agente_lectura_estadisticas'),
});

export function authRouter(services: ColmenaServices): Router {
  const router = Router();

  /**
   * Emisión de tokens de demostración para la capa pública.
   * Solo existe en modo demo: en producción los tokens los emite el IdP
   * corporativo tras FIDO2/WebAuthn y nunca un endpoint público.
   */
  router.post('/token', (req, res) => {
    if (!services.config.demoMode) {
      res.status(404).json({
        error: 'NO_ENCONTRADO',
        code: 'NOT_FOUND',
        message: 'La emisión pública de tokens está deshabilitada.',
      });
      return;
    }

    const body = demoTokenSchema.parse(req.body ?? {});
    const issued = services.tokens.issue({
      subject: `demo:${body.role}`,
      role: body.role,
      scopes: ['public:stats:read'],
      ttlSeconds: 120,
      mfa: false,
      origin: 'demo-endpoint',
    });

    services.audit.append('token.issued', {
      subject: issued.claims.sub,
      role: issued.claims.role,
      scopes: issued.claims.scopes,
      keyId: issued.keyId,
      origin: 'demo-endpoint',
    });

    res.status(201).json({
      token: issued.token,
      tokenType: 'Bearer',
      expiresAt: issued.claims.exp,
      ttlSeconds: Math.round((issued.claims.exp - issued.claims.iat) / 1000),
      scopes: issued.claims.scopes,
    });
  });

  return router;
}
