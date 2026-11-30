import type { Request } from 'express';
import type { ColmenaConfig } from '../config.js';
import { sha256Hex } from '../core/hash.js';
import { newRequestId } from '../core/ids.js';
import type { Zone } from '../vertices/v1-isolation/isolation-manager.js';
import type { ColmenaRequest, RequestContext } from './types.js';

const ZONES: Zone[] = ['public', 'dmz', 'core', 'admin'];

export function toSubnet(ip: string): string {
  const normalized = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  if (normalized.includes('.')) {
    const parts = normalized.split('.');
    if (parts.length === 4) return `${parts.slice(0, 3).join('.')}.0/24`;
    return normalized;
  }
  const parts = normalized.split(':').filter(Boolean);
  return `${parts.slice(0, 4).join(':')}::/64`;
}

function parseZone(value: string | undefined): Zone {
  if (value && (ZONES as string[]).includes(value)) return value as Zone;
  return 'public';
}

function header(req: Request, name: string): string | undefined {
  const value = req.get(name);
  return value === undefined ? undefined : value.trim();
}

/**
 * Resuelve la identidad de red. Las cabeceras x-colmena-* solo se confían si
 * llegan de la pasarela mTLS/WAF (secreto compartido) o en modo demo local.
 * En producción jamás deben aceptarse directamente del cliente.
 */
export function resolveContext(req: Request, config: ColmenaConfig): RequestContext {
  const gatewayTrusted =
    config.demoMode ||
    (config.gatewaySecret.length > 0 &&
      header(req, 'x-colmena-gateway') === config.gatewaySecret);

  const ip = req.ip ?? req.socket.remoteAddress ?? '0.0.0.0';
  const subnetOverride = gatewayTrusted ? header(req, 'x-colmena-subnet') : undefined;
  const asnOverride = gatewayTrusted ? header(req, 'x-colmena-asn') : undefined;
  const zone = gatewayTrusted ? parseZone(header(req, 'x-colmena-zone')) : 'public';
  const mtlsVerified =
    gatewayTrusted && header(req, 'x-colmena-mtls') === 'true';
  const chainDepthRaw = gatewayTrusted ? header(req, 'x-colmena-chain-depth') : undefined;
  const chainDepth = chainDepthRaw ? Number.parseInt(chainDepthRaw, 10) || 0 : 0;

  const userAgent = header(req, 'user-agent') ?? '';

  return {
    requestId: newRequestId(),
    ip,
    subnet: subnetOverride ?? toSubnet(ip),
    asn: asnOverride ?? 'AS-UNKNOWN',
    zone,
    mtlsVerified,
    userAgentHash: sha256Hex(userAgent).slice(0, 16),
    chainDepth,
    method: req.method.toUpperCase(),
    path: req.path,
    startedAt: Date.now(),
  };
}

export function ensureColmenaState(
  req: Request,
  context: RequestContext,
): ColmenaRequest {
  const typed = req as ColmenaRequest;
  typed.colmena = { context };
  return typed;
}
