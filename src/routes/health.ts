import { Router } from 'express';
import type { ColmenaServices } from '../services.js';

export function healthRouter(services: ColmenaServices): Router {
  const router = Router();

  router.get('/healthz', (_req, res) => {
    const kill = services.killSwitch.getState();
    res.status(200).json({
      status: 'ok',
      service: 'colmena',
      version: '1.0.0',
      killSwitchLevel: kill.level,
      killSwitchName: kill.name,
      uptimeSeconds: Math.round(process.uptime()),
    });
  });

  return router;
}
