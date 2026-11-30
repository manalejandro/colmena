import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';

export type Environment = 'development' | 'test' | 'production';

export interface BucketConfig {
  capacity: number;
  refillPerSecond: number;
}

export interface ColmenaConfig {
  env: Environment;
  port: number;
  demoMode: boolean;
  gatewaySecret: string;
  oobSecret: string;
  token: {
    ttlSeconds: number;
    maxTtlSeconds: number;
    secret: string;
  };
  paths: {
    dataDir: string;
    backupDir: string;
    auditLog: string;
    killSwitchState: string;
    killSwitchTrigger: string;
  };
  triggerPollMs: number;
  swarm: {
    windowSeconds: number;
    longWindowSeconds: number;
    maxBurst: number;
    entropyThreshold: number;
    subnetThreshold: number;
    asnThreshold: number;
    isolationSeconds: number;
  };
  friction: {
    enabled: boolean;
    delayMs: number;
    powDifficulty: number;
    powMaxDifficulty: number;
  };
  rateLimit: {
    ip: BucketConfig;
    asn: BucketConfig;
    token: BucketConfig;
    errorQuota: {
      maxErrors: number;
      windowSeconds: number;
    };
  };
  backup: {
    retentionDays: number;
  };
  logLevel: 'debug' | 'info' | 'warn' | 'error';
}

export type ConfigOverrides = {
  [K in keyof ColmenaConfig]?: ColmenaConfig[K] extends object
    ? Partial<ColmenaConfig[K]>
    : ColmenaConfig[K];
};

const TOKEN_MAX_TTL_HARD_LIMIT = 900;

function envString(name: string, fallback?: string): string | undefined {
  const value = process.env[name];
  if (value === undefined || value === '') return fallback;
  return value;
}

function envInt(name: string, fallback: number): number {
  const raw = envString(name);
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Variable de entorno ${name} inválida: ${raw}`);
  }
  return parsed;
}

function envBool(name: string, fallback: boolean): boolean {
  const raw = envString(name);
  if (raw === undefined) return fallback;
  return ['1', 'true', 'yes', 'on'].includes(raw.toLowerCase());
}

function resolveSecret(name: string, env: Environment): string {
  const configured = envString(name);
  if (configured && configured.length >= 16) return configured;
  if (env === 'production') {
    throw new Error(
      `La variable ${name} es obligatoria en producción (mínimo 16 caracteres).`,
    );
  }
  return randomBytes(32).toString('hex');
}

function merge<T extends object>(base: T, override?: Partial<T>): T {
  if (!override) return base;
  const out: Record<string, unknown> = {
    ...(base as unknown as Record<string, unknown>),
  };
  for (const [key, value] of Object.entries(override)) {
    if (value === undefined) continue;
    const current = (base as Record<string, unknown>)[key];
    if (
      value !== null &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      current !== null &&
      typeof current === 'object' &&
      !Array.isArray(current)
    ) {
      out[key] = { ...(current as object), ...(value as object) };
    } else {
      out[key] = value;
    }
  }
  return out as T;
}

export function defaultConfig(): ColmenaConfig {
  const env = (envString('COLMENA_ENV', 'development') as Environment) ?? 'development';
  const ttl = envInt('COLMENA_TOKEN_TTL_SECONDS', 300);
  const maxTtl = envInt('COLMENA_TOKEN_MAX_TTL_SECONDS', TOKEN_MAX_TTL_HARD_LIMIT);

  return {
    env,
    port: envInt('COLMENA_PORT', 8443),
    demoMode: envBool('COLMENA_DEMO_MODE', env !== 'production'),
    gatewaySecret: envString('COLMENA_GATEWAY_SECRET', '') ?? '',
    oobSecret: resolveSecret('COLMENA_OOB_SECRET', env),
    token: {
      ttlSeconds: Math.min(ttl, TOKEN_MAX_TTL_HARD_LIMIT),
      maxTtlSeconds: Math.min(maxTtl, TOKEN_MAX_TTL_HARD_LIMIT),
      secret: resolveSecret('COLMENA_TOKEN_SECRET', env),
    },
    paths: {
      dataDir: resolve(envString('COLMENA_DATA_DIR', './data')!),
      backupDir: resolve(envString('COLMENA_BACKUP_DIR', './backups')!),
      auditLog: resolve(envString('COLMENA_AUDIT_LOG', './var/audit.log')!),
      killSwitchState: resolve(
        envString('COLMENA_KILLSWITCH_STATE', './var/killswitch.json')!,
      ),
      killSwitchTrigger: resolve(
        envString('COLMENA_KILLSWITCH_TRIGGER', './var/killswitch.trigger')!,
      ),
    },
    triggerPollMs: envInt('COLMENA_TRIGGER_POLL_MS', 1000),
    swarm: {
      windowSeconds: envInt('COLMENA_SWARM_WINDOW_SECONDS', 10),
      longWindowSeconds: envInt('COLMENA_SWARM_LONG_WINDOW_SECONDS', 120),
      maxBurst: envInt('COLMENA_SWARM_MAX_BURST', 50),
      entropyThreshold: Number(envString('COLMENA_SWARM_ENTROPY_THRESHOLD', '1.2')),
      subnetThreshold: envInt('COLMENA_SWARM_SUBNET_THRESHOLD', 15),
      asnThreshold: envInt('COLMENA_SWARM_ASN_THRESHOLD', 6),
      isolationSeconds: envInt('COLMENA_SWARM_ISOLATION_SECONDS', 300),
    },
    friction: {
      enabled: envBool('COLMENA_FRICTION_ENABLED', true),
      delayMs: envInt('COLMENA_FRICTION_DELAY_MS', 120),
      powDifficulty: envInt('COLMENA_POW_DIFFICULTY', 3),
      powMaxDifficulty: envInt('COLMENA_POW_MAX_DIFFICULTY', 5),
    },
    rateLimit: {
      ip: { capacity: 20, refillPerSecond: 5 },
      asn: { capacity: 200, refillPerSecond: 50 },
      token: { capacity: 40, refillPerSecond: 20 },
      errorQuota: { maxErrors: 20, windowSeconds: 60 },
    },
    backup: {
      retentionDays: envInt('COLMENA_BACKUP_RETENTION_DAYS', 30),
    },
    logLevel: (envString('COLMENA_LOG_LEVEL', 'info') as ColmenaConfig['logLevel']) ?? 'info',
  };
}

export function loadConfig(overrides: ConfigOverrides = {}): ColmenaConfig {
  const base = defaultConfig();
  const merged = merge(base, overrides as Partial<ColmenaConfig>);

  if (merged.token.maxTtlSeconds > TOKEN_MAX_TTL_HARD_LIMIT) {
    throw new Error(
      `POL-COL-02: el TTL máximo no puede superar ${TOKEN_MAX_TTL_HARD_LIMIT} segundos.`,
    );
  }
  if (merged.token.ttlSeconds > merged.token.maxTtlSeconds) {
    throw new Error('El TTL por defecto no puede superar el TTL máximo permitido.');
  }
  return merged;
}
