import { systemClock, type Clock } from '../../core/clock.js';
import type { Zone } from '../v1-isolation/isolation-manager.js';
import { resolveRoutePolicy, type RoutePolicy } from './route-policies.js';
import type { TokenClaims } from './token-service.js';

export interface PolicyInput {
  method: string;
  path: string;
  zone: Zone;
  mtlsVerified: boolean;
  token?: TokenClaims;
  chainDepth: number;
}

export interface PolicyDecision {
  allow: boolean;
  reasons: string[];
  policy?: RoutePolicy;
  requiredScopes: string[];
}

/**
 * V2 - CONFIANZA CERO (POL-COL-02)
 *
 * Motor de políticas local (equivalente conceptual a OPA/Cedar). Evalúa
 * mTLS, TTL del token, MFA, alcance, zona y profundidad de delegación.
 * Deny-by-default: sin política aplicable no hay acceso.
 */
export class ZeroTrustPolicyEngine {
  constructor(
    private readonly options: {
      maxTtlSeconds: number;
      maxChainDepth?: number;
      clock?: Clock;
    },
  ) {}

  private get clock(): Clock {
    return this.options.clock ?? systemClock;
  }

  evaluate(input: PolicyInput): PolicyDecision {
    const reasons: string[] = [];
    const policy = resolveRoutePolicy(input.method, input.path);

    if (!policy) {
      return {
        allow: false,
        reasons: ['sin_politica_aplicable'],
        requiredScopes: [],
      };
    }

    if (!input.mtlsVerified) {
      reasons.push('mtls_no_verificado');
    }

    if (!input.token) {
      reasons.push('token_ausente');
    } else {
      const now = this.clock();
      if (input.token.exp <= now) reasons.push('token_expirado');
      if (input.token.exp - input.token.iat > this.options.maxTtlSeconds * 1000) {
        reasons.push('ttl_excesivo');
      }
      if (policy.requireMfa && !input.token.mfa) {
        reasons.push('mfa_requerido');
      }
      const hasScope = policy.scopes.some((scope) => input.token!.scopes.includes(scope));
      if (!hasScope) reasons.push('alcance_insuficiente');
    }

    if (!policy.allowedZones.includes(input.zone)) {
      reasons.push('zona_no_autorizada');
    }

    const maxDepth = this.options.maxChainDepth ?? 3;
    if (input.chainDepth > maxDepth) {
      reasons.push('profundidad_delegacion_excesiva');
    }

    return {
      allow: reasons.length === 0,
      reasons,
      policy,
      requiredScopes: policy.scopes,
    };
  }
}
