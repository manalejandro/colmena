import { describe, expect, it } from 'vitest';
import { FakeClock } from '../src/core/clock.js';
import { ZeroTrustPolicyEngine } from '../src/vertices/v2-zero-trust/policy-engine.js';
import type { TokenClaims } from '../src/vertices/v2-zero-trust/token-service.js';

const clock = new FakeClock();
const now = clock.now();

function claims(overrides: Partial<TokenClaims> = {}): TokenClaims {
  return {
    sub: 'svc-core',
    role: 'agente_lectura',
    scopes: ['core:transactions:read'],
    iat: now,
    exp: now + 300_000,
    jti: 'jti-1',
    mfa: true,
    chainDepth: 0,
    origin: 'test',
    ...overrides,
  };
}

const engine = new ZeroTrustPolicyEngine({ maxTtlSeconds: 900, clock });

const base = {
  method: 'GET',
  path: '/api/v1/core/transactions',
  zone: 'dmz' as const,
  mtlsVerified: true,
  chainDepth: 0,
};

describe('V2 ZeroTrustPolicyEngine', () => {
  it('permite una petición que cumple todos los requisitos', () => {
    const decision = engine.evaluate({ ...base, token: claims() });
    expect(decision.allow).toBe(true);
    expect(decision.reasons).toEqual([]);
    expect(decision.policy?.id).toBe('core-transactions-read');
  });

  it('deniega sin mTLS', () => {
    const decision = engine.evaluate({
      ...base,
      mtlsVerified: false,
      token: claims(),
    });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('mtls_no_verificado');
  });

  it('deniega desde la zona pública', () => {
    const decision = engine.evaluate({
      ...base,
      zone: 'public',
      token: claims(),
    });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('zona_no_autorizada');
  });

  it('exige MFA en rutas sensibles', () => {
    const decision = engine.evaluate({
      ...base,
      token: claims({ mfa: false }),
    });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('mfa_requerido');
  });

  it('exige el alcance correcto', () => {
    const decision = engine.evaluate({
      ...base,
      token: claims({ scopes: ['public:stats:read'] }),
    });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('alcance_insuficiente');
  });

  it('bloquea cadenas de delegación excesivas', () => {
    const decision = engine.evaluate({
      ...base,
      chainDepth: 4,
      token: claims(),
    });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('profundidad_delegacion_excesiva');
  });

  it('deniega rutas sin política (deny-by-default)', () => {
    const decision = engine.evaluate({
      ...base,
      path: '/api/v1/desconocida',
      token: claims(),
    });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('sin_politica_aplicable');
  });

  it('deniega sin token', () => {
    const decision = engine.evaluate({ ...base });
    expect(decision.allow).toBe(false);
    expect(decision.reasons).toContain('token_ausente');
  });
});
