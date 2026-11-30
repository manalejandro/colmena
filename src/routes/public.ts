import { Router } from 'express';
import type { ColmenaServices } from '../services.js';
import type { ColmenaRequest } from '../http/types.js';

export function publicRouter(services: ColmenaServices): Router {
  const router = Router();

  router.get('/stats', (_req, res) => {
    const entries = services.audit.read(1_000);
    const blocked = entries.filter((entry) => {
      const status = entry.data.status;
      return typeof status === 'number' && status >= 400;
    }).length;
    const last = services.detector.last;

    res.json({
      generatedAt: services.clock(),
      window: 'últimas 1000 entradas de auditoría',
      activeAgents: 1_284,
      requestsObserved: entries.length,
      blockedObserved: blocked,
      swarmRisk: last?.riskScore ?? 0,
      swarmAction: last?.action ?? 'ALLOW',
      killSwitchLevel: services.killSwitch.getState().level,
    });
  });

  router.get('/status', (req, res) => {
    const typed = req as ColmenaRequest;
    res.json({
      service: 'colmena',
      zone: typed.colmena.context.zone,
      mtlsVerified: typed.colmena.context.mtlsVerified,
      policy: 'deny-by-default',
      message: 'La capa pública no tiene acceso directo al núcleo transaccional.',
    });
  });

  return router;
}
