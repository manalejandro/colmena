import { cpSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Express } from 'express';
import { createApp } from '../src/app.js';
import { loadConfig, type ColmenaConfig } from '../src/config.js';
import { FakeClock } from '../src/core/clock.js';
import { silentLogger } from '../src/core/logger.js';
import { buildServices, type ColmenaServices } from '../src/services.js';

export interface TestEnv {
  dir: string;
  clock: FakeClock;
  config: ColmenaConfig;
  services: ColmenaServices;
  app: Express;
}

export function createTestEnv(
  overrides: Partial<ColmenaConfig> & Record<string, unknown> = {},
): TestEnv {
  const dir = mkdtempSync(join(tmpdir(), 'colmena-test-'));
  const dataDir = join(dir, 'data');
  cpSync(join(process.cwd(), 'data'), dataDir, { recursive: true });

  const clock = new FakeClock();
  const config = loadConfig({
    env: 'test',
    demoMode: true,
    oobSecret: 'oob-test-secret-0123456789',
    gatewaySecret: 'gateway-test-secret',
    token: {
      secret: 'token-test-secret-0123456789',
      ttlSeconds: 300,
      maxTtlSeconds: 900,
    },
    paths: {
      dataDir,
      backupDir: join(dir, 'backups'),
      auditLog: join(dir, 'var', 'audit.log'),
      killSwitchState: join(dir, 'var', 'killswitch.json'),
      killSwitchTrigger: join(dir, 'var', 'killswitch.trigger'),
    },
    friction: {
      enabled: false,
      delayMs: 0,
      powDifficulty: 2,
      powMaxDifficulty: 2,
    },
    swarm: {
      windowSeconds: 10,
      longWindowSeconds: 120,
      maxBurst: 50,
      entropyThreshold: 1.2,
      subnetThreshold: 15,
      asnThreshold: 6,
      isolationSeconds: 300,
    },
    rateLimit: {
      ip: { capacity: 10_000, refillPerSecond: 10_000 },
      asn: { capacity: 10_000, refillPerSecond: 10_000 },
      token: { capacity: 10_000, refillPerSecond: 10_000 },
      errorQuota: { maxErrors: 1_000, windowSeconds: 60 },
    },
    ...overrides,
  });

  const services = buildServices(config, { clock, logger: silentLogger });
  const app = createApp(services);
  return { dir, clock, config, services, app };
}

export const OOB_HEADER = 'x-colmena-oob-key';
export const OOB_SECRET = 'oob-test-secret-0123456789';
