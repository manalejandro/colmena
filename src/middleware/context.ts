import type { RequestHandler } from 'express';
import type { ColmenaServices } from '../services.js';
import { ensureColmenaState, resolveContext } from '../http/context.js';

export function contextMiddleware(services: ColmenaServices): RequestHandler {
  return (req, res, next) => {
    const context = resolveContext(req, services.config);
    ensureColmenaState(req, context);
    res.setHeader('x-colmena-request-id', context.requestId);
    res.setHeader('x-colmena-zone', context.zone);
    next();
  };
}
