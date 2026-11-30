import express, { type Express } from 'express';
import { contextMiddleware } from './middleware/context.js';
import { colmenaGuard } from './middleware/colmena-guard.js';
import { errorHandler, notFoundHandler } from './middleware/error-handler.js';
import { securityHeaders } from './middleware/security-headers.js';
import { adminRouter } from './routes/admin.js';
import { authRouter } from './routes/auth.js';
import { coreRouter } from './routes/core.js';
import { healthRouter } from './routes/health.js';
import { publicRouter } from './routes/public.js';
import type { ColmenaServices } from './services.js';

export function createApp(services: ColmenaServices): Express {
  const app = express();
  app.disable('x-powered-by');

  app.use(securityHeaders());
  app.use(express.json({ limit: '128kb' }));

  app.use(contextMiddleware(services));
  app.use(colmenaGuard(services));

  app.use(healthRouter(services));
  app.use('/api/v1/public', publicRouter(services));
  app.use('/api/v1/core', coreRouter(services));
  app.use('/api/v1/auth', authRouter(services));
  app.use('/admin', adminRouter(services));

  app.use(notFoundHandler);
  app.use(errorHandler(services.logger));

  return app;
}
