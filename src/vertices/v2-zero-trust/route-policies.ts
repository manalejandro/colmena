import type { Zone } from '../v1-isolation/isolation-manager.js';

export type Sensitivity = 'low' | 'medium' | 'high' | 'critical';

export interface RoutePolicy {
  id: string;
  method: string;
  pathPrefix: string;
  scopes: string[];
  requireMfa: boolean;
  allowedZones: Zone[];
  sensitivity: Sensitivity;
}

/**
 * Catálogo de rutas protegidas. Cualquier ruta que no figure aquí se deniega
 * por defecto (Deny-by-default).
 */
export const ROUTE_POLICIES: RoutePolicy[] = [
  {
    id: 'public-stats',
    method: 'GET',
    pathPrefix: '/api/v1/public/stats',
    scopes: ['public:stats:read'],
    requireMfa: false,
    allowedZones: ['public', 'dmz'],
    sensitivity: 'low',
  },
  {
    id: 'public-status',
    method: 'GET',
    pathPrefix: '/api/v1/public/status',
    scopes: ['public:stats:read'],
    requireMfa: false,
    allowedZones: ['public', 'dmz'],
    sensitivity: 'low',
  },
  {
    id: 'core-transactions-read',
    method: 'GET',
    pathPrefix: '/api/v1/core/transactions',
    scopes: ['core:transactions:read'],
    requireMfa: true,
    allowedZones: ['dmz'],
    sensitivity: 'high',
  },
  {
    id: 'core-transactions-write',
    method: 'POST',
    pathPrefix: '/api/v1/core/transactions',
    scopes: ['core:transactions:write'],
    requireMfa: true,
    allowedZones: ['dmz'],
    sensitivity: 'critical',
  },
];

export function resolveRoutePolicy(
  method: string,
  path: string,
): RoutePolicy | undefined {
  return ROUTE_POLICIES.find(
    (policy) =>
      policy.method === method.toUpperCase() &&
      (path === policy.pathPrefix || path.startsWith(`${policy.pathPrefix}/`)),
  );
}
