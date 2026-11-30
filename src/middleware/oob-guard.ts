import type { RequestHandler } from 'express';
import { safeEqual } from '../core/hash.js';
import type { ColmenaConfig } from '../config.js';

function extractKey(header: string | undefined, bearer: string | undefined): string | undefined {
  if (header && header.length > 0) return header;
  if (bearer) {
    const match = /^Bearer\s+(.+)$/i.exec(bearer.trim());
    return match?.[1];
  }
  return undefined;
}

/**
 * V6 - Plano fuera de banda. El Kill Switch y el panel de administración
 * exigen un secreto OOB que no se emite ni se valida con el mismo motor de
 * tokens que usan los agentes. Así, un agente comprometido no puede
 * desactivar su propia contención.
 */
export function requireOob(config: ColmenaConfig): RequestHandler {
  return (req, res, next) => {
    const provided = extractKey(
      req.get('x-colmena-oob-key'),
      req.get('authorization'),
    );
    if (!provided || !safeEqual(provided, config.oobSecret)) {
      res.status(401).json({
        error: 'BLOQUEO_COLMENA',
        code: 'OOB_REQUERIDO',
        message:
          'Se requiere la clave fuera de banda (x-colmena-oob-key) para el plano de control.',
      });
      return;
    }
    next();
  };
}
