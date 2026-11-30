import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createLogger } from './core/logger.js';
import { buildServices } from './services.js';

function main(): void {
  const config = loadConfig();
  const logger = createLogger(config.logLevel, {
    service: 'colmena',
    env: config.env,
  });

  if (config.env === 'production' && config.demoMode) {
    logger.warn('COLMENA_DEMO_MODE está activo en producción: riesgo crítico.');
  }
  if (config.gatewaySecret.length === 0) {
    logger.warn(
      'COLMENA_GATEWAY_SECRET vacío: las cabeceras x-colmena-* no se confiarán fuera de modo demo.',
    );
  }

  const services = buildServices(config, { logger });
  const app = createApp(services);

  const server = app.listen(config.port, () => {
    logger.info('Colmena v2.0 escuchando', {
      port: config.port,
      env: config.env,
      demoMode: config.demoMode,
      maxTokenTtl: config.token.maxTtlSeconds,
    });
    process.stdout.write(
      [
        '',
        '  ⬡ COLMENA v2.0 — defensa hexagonal',
        `  API:        http://localhost:${config.port}`,
        `  Health:     http://localhost:${config.port}/healthz`,
        `  Admin OOB:  http://localhost:${config.port}/admin/status`,
        `  Entorno:    ${config.env}${config.demoMode ? ' (demo)' : ''}`,
        '',
      ].join('\n'),
    );
  });

  const triggerTimer = setInterval(() => {
    try {
      const state = services.killSwitch.pollTriggerFile(
        config.paths.killSwitchTrigger,
      );
      if (state) {
        logger.warn('Kill Switch activado por trigger fuera de banda', {
          level: state.level,
          reason: state.reason,
        });
      }
    } catch (error) {
      logger.error('Error procesando trigger fuera de banda', {
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }, config.triggerPollMs);
  triggerTimer.unref();

  const shutdown = (signal: string): void => {
    logger.info('Cerrando Colmena', { signal });
    clearInterval(triggerTimer);
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5_000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main();
