#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { loadConfig } from './config.js';
import { buildHexagonStatus } from './core/hexagon.js';
import { safeEqual } from './core/hash.js';
import { buildServices } from './services.js';
import type { Zone } from './vertices/v1-isolation/isolation-manager.js';
import type { KillLevel } from './vertices/v6-kill-switch/kill-switch.js';

const HELP = `
⬡ Colmena v2.0 — CLI de operación

Uso:
  npm run cli -- <comando> [opciones]

Comandos:
  status                         Estado consolidado del hexágono.
  token                          Emite un token efímero (plano OOB).
    --subject <id>               Sujeto (obligatorio).
    --role <rol>                 Rol (por defecto "operador").
    --scope <alcance>            Repetible. Por defecto "public:stats:read".
    --ttl <segundos>             TTL (máx. 900).
    --mfa                        Marca el token como MFA.
  audit                          Verifica la cadena de auditoría.
  backup                         Ejecuta una copia 3-2-1-1-0 y la verifica.
  kill                           Activa el Kill Switch.
    --level <0-3>                Nivel (0 desactiva).
    --reason <texto>             Motivo (obligatorio).
    --target <objetivo>          Repetible: IP, subred, ASN o zone:<zona>.
    --oob <secreto>              Clave fuera de banda (obligatoria).
    --file                       Escribe el trigger en disco en vez de aplicarlo.
  simulate                       Simula un enjambre contra el detector V3.
    --requests <n>               Peticiones a inyectar (por defecto 60).
    --subnets <n>                Subredes de origen (por defecto 20).
    --endpoint <ruta>            Endpoint objetivo.
  flow                           Comprueba un flujo entre zonas (V1).
    --from <zona> --to <zona> [--via <proxy>] [--port <puerto>]
  help                           Muestra esta ayuda.
`;

function numberArg(raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) throw new Error(`Valor numérico inválido: ${raw}`);
  return parsed;
}

function printJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function main(): void {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      subject: { type: 'string' },
      role: { type: 'string' },
      scope: { type: 'string', multiple: true },
      ttl: { type: 'string' },
      mfa: { type: 'boolean' },
      level: { type: 'string' },
      reason: { type: 'string' },
      target: { type: 'string', multiple: true },
      oob: { type: 'string' },
      file: { type: 'boolean' },
      requests: { type: 'string' },
      subnets: { type: 'string' },
      endpoint: { type: 'string' },
      from: { type: 'string' },
      to: { type: 'string' },
      via: { type: 'string' },
      port: { type: 'string' },
    },
  });

  const command = positionals[0] ?? 'help';
  if (command === 'help') {
    process.stdout.write(HELP);
    return;
  }

  const config = loadConfig();
  const services = buildServices(config);

  switch (command) {
    case 'status': {
      const status = buildHexagonStatus(services);
      printJson(status);
      break;
    }

    case 'token': {
      if (!values.subject) throw new Error('Falta --subject.');
      const issued = services.tokens.issue({
        subject: values.subject,
        role: values.role ?? 'operador',
        scopes: values.scope ?? ['public:stats:read'],
        ttlSeconds: values.ttl === undefined ? undefined : numberArg(values.ttl, 300),
        mfa: values.mfa ?? false,
        origin: 'cli-oob',
      });
      services.audit.append('token.issued', {
        subject: issued.claims.sub,
        role: issued.claims.role,
        scopes: issued.claims.scopes,
        keyId: issued.keyId,
        origin: 'cli-oob',
      });
      printJson({
        token: issued.token,
        keyId: issued.keyId,
        expiresAt: issued.claims.exp,
        ttlSeconds: Math.round((issued.claims.exp - issued.claims.iat) / 1000),
        claims: issued.claims,
      });
      break;
    }

    case 'audit': {
      printJson(services.audit.verify());
      break;
    }

    case 'backup': {
      const manifest = services.backups.run();
      const verification = services.backups.verify(manifest.id);
      services.audit.append('backup.created', {
        id: manifest.id,
        copies: manifest.copies.length,
        lockedUntil: manifest.lockedUntil,
        compliance: manifest.compliance,
      });
      printJson({
        id: manifest.id,
        createdAt: new Date(manifest.createdAt).toISOString(),
        lockedUntil: new Date(manifest.lockedUntil).toISOString(),
        retentionDays: manifest.retentionDays,
        compliance: manifest.compliance,
        verification,
      });
      break;
    }

    case 'kill': {
      if (!values.oob || !safeEqual(values.oob, config.oobSecret)) {
        throw new Error('Clave fuera de banda inválida o ausente (--oob).');
      }
      const level = numberArg(values.level, 0);
      if (!Number.isInteger(level) || level < 0 || level > 3) {
        throw new Error('El nivel debe ser 0, 1, 2 o 3.');
      }
      if (level > 0 && !values.reason) {
        throw new Error('Falta --reason para activar el Kill Switch.');
      }

      if (values.file) {
        const payload = {
          level,
          reason: values.reason ?? 'desactivado por CLI',
          actor: 'cli-oob',
          targets: values.target ?? [],
        };
        writeFileSync(config.paths.killSwitchTrigger, JSON.stringify(payload, null, 2), {
          mode: 0o600,
        });
        printJson({
          triggerWritten: config.paths.killSwitchTrigger,
          payload,
          note: 'El proceso en ejecución lo aplicará en el próximo sondeo.',
        });
        break;
      }

      const state =
        level === 0
          ? services.killSwitch.deactivate('cli-oob')
          : services.killSwitch.activate(level as KillLevel, {
              reason: values.reason ?? 'activado por CLI',
              actor: 'cli-oob',
              targets: values.target,
            });
      printJson(services.killSwitch.getState());
      printJson(state);
      break;
    }

    case 'simulate': {
      const requests = numberArg(values.requests, 60);
      const subnets = numberArg(values.subnets, 20);
      const endpoint = values.endpoint ?? '/api/v1/public/stats';
      const now = services.clock();
      let assessment = services.detector.assess(now);
      for (let index = 0; index < requests; index += 1) {
        const subnet = index % subnets;
        assessment = services.detector.register({
          ts: now + index * 5,
          ip: `10.20.${subnet}.${(index % 250) + 1}`,
          subnet: `10.20.${subnet}.0/24`,
          asn: `AS-${1000 + subnet}`,
          endpoint: `GET ${endpoint}`,
          uaHash: `sim-${index % 3}`,
          method: 'GET',
        });
      }
      services.audit.append('swarm.simulated', {
        requests,
        subnets,
        endpoint,
        action: assessment.action,
        riskScore: assessment.riskScore,
      });
      printJson(assessment);
      break;
    }

    case 'flow': {
      if (!values.from || !values.to) throw new Error('Faltan --from y --to.');
      printJson(
        services.isolation.canCommunicate({
          from: values.from as Zone,
          to: values.to as Zone,
          via: values.via,
          port: values.port === undefined ? undefined : numberArg(values.port, 0),
        }),
      );
      break;
    }

    default: {
      process.stderr.write(`Comando desconocido: ${command}\n`);
      process.stdout.write(HELP);
      process.exitCode = 1;
    }
  }
}

try {
  main();
} catch (error) {
  process.stderr.write(
    `Error: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exitCode = 1;
}
