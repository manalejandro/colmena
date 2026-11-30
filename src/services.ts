import type { ColmenaConfig } from './config.js';
import { AuditLog } from './core/audit-log.js';
import { systemClock, type Clock } from './core/clock.js';
import { createLogger, type Logger } from './core/logger.js';
import { IsolationManager } from './vertices/v1-isolation/isolation-manager.js';
import { QuarantineRegistry } from './vertices/v1-isolation/quarantine-registry.js';
import { ZeroTrustPolicyEngine } from './vertices/v2-zero-trust/policy-engine.js';
import { TokenService } from './vertices/v2-zero-trust/token-service.js';
import { SwarmDetector } from './vertices/v3-defensive-ai/swarm-detector.js';
import { ProofOfWork } from './vertices/v4-friction/proof-of-work.js';
import { ErrorQuota, MultiLevelRateLimiter } from './vertices/v4-friction/rate-limiter.js';
import { Tarpit } from './vertices/v4-friction/tarpit.js';
import { BackupManager } from './vertices/v5-resilience/backup-manager.js';
import { KillSwitch } from './vertices/v6-kill-switch/kill-switch.js';

export interface ColmenaServices {
  config: ColmenaConfig;
  clock: Clock;
  logger: Logger;
  audit: AuditLog;
  quarantine: QuarantineRegistry;
  isolation: IsolationManager;
  tokens: TokenService;
  policy: ZeroTrustPolicyEngine;
  detector: SwarmDetector;
  limiter: MultiLevelRateLimiter;
  errorQuota: ErrorQuota;
  pow: ProofOfWork;
  tarpit: Tarpit;
  killSwitch: KillSwitch;
  backups: BackupManager;
}

export interface BuildServicesOptions {
  clock?: Clock;
  logger?: Logger;
}

export function buildServices(
  config: ColmenaConfig,
  options: BuildServicesOptions = {},
): ColmenaServices {
  const clock = options.clock ?? systemClock;
  const logger =
    options.logger ??
    createLogger(config.logLevel, { service: 'colmena', env: config.env });

  const audit = new AuditLog(config.paths.auditLog, clock);
  audit.init();

  const quarantine = new QuarantineRegistry(clock);
  const isolation = new IsolationManager(quarantine, clock);

  const tokens = new TokenService({
    secret: config.token.secret,
    maxTtlSeconds: config.token.maxTtlSeconds,
    defaultTtlSeconds: config.token.ttlSeconds,
    clock,
  });

  const policy = new ZeroTrustPolicyEngine({
    maxTtlSeconds: config.token.maxTtlSeconds,
    maxChainDepth: 3,
    clock,
  });

  const detector = new SwarmDetector({ ...config.swarm, clock });
  const limiter = new MultiLevelRateLimiter(clock);
  const errorQuota = new ErrorQuota(config.rateLimit.errorQuota, clock);
  const pow = new ProofOfWork({
    minDifficulty: config.friction.powDifficulty,
    maxDifficulty: config.friction.powMaxDifficulty,
    clock,
  });
  const tarpit = new Tarpit({
    enabled: config.friction.enabled,
    baseDelayMs: config.friction.delayMs,
    maxDelayMs: 2_000,
  });

  const killSwitch = new KillSwitch({
    stateFile: config.paths.killSwitchState,
    quarantine,
    clock,
    onChange: (state) => {
      audit.append('killswitch.state', {
        level: state.level,
        reason: state.reason,
        actor: state.actor,
        targets: state.targets,
        staticMode: state.staticMode,
        airgap: state.airgap,
      });
    },
    onLevel2: () => {
      const keyId = tokens.rotateKeys();
      audit.append('token.rotated', {
        reason: 'kill-switch-level-2',
        activeKeyId: keyId,
      });
    },
  });
  killSwitch.init();

  const backups = new BackupManager({
    sourceDir: config.paths.dataDir,
    backupRoot: config.paths.backupDir,
    retentionDays: config.backup.retentionDays,
    clock,
  });

  return {
    config,
    clock,
    logger,
    audit,
    quarantine,
    isolation,
    tokens,
    policy,
    detector,
    limiter,
    errorQuota,
    pow,
    tarpit,
    killSwitch,
    backups,
  };
}
