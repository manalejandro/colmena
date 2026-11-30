import { describe, expect, it } from 'vitest';
import { FakeClock } from '../src/core/clock.js';
import { TokenService } from '../src/vertices/v2-zero-trust/token-service.js';

function build() {
  const clock = new FakeClock();
  const tokens = new TokenService({
    secret: 'secreto-de-prueba-suficientemente-largo',
    maxTtlSeconds: 900,
    defaultTtlSeconds: 300,
    clock,
  });
  return { clock, tokens };
}

describe('V2 TokenService', () => {
  it('emite y verifica un token efímero con alcance explícito', () => {
    const { tokens } = build();
    const issued = tokens.issue({
      subject: 'svc-core',
      role: 'agente_lectura',
      scopes: ['core:transactions:read'],
      mfa: true,
    });

    const verification = tokens.verify(issued.token);
    expect(verification.valid).toBe(true);
    if (verification.valid) {
      expect(verification.claims.sub).toBe('svc-core');
      expect(verification.claims.scopes).toEqual(['core:transactions:read']);
      expect(verification.claims.mfa).toBe(true);
      expect(verification.claims.exp - verification.claims.iat).toBe(300_000);
    }
  });

  it('recorta el TTL al máximo permitido', () => {
    const { tokens } = build();
    const issued = tokens.issue({
      subject: 'svc',
      role: 'r',
      scopes: ['x'],
      ttlSeconds: 99_999,
    });
    expect(issued.claims.exp - issued.claims.iat).toBe(900_000);
    expect(tokens.verify(issued.token).valid).toBe(true);
  });

  it('rechaza un token expirado', () => {
    const { clock, tokens } = build();
    const issued = tokens.issue({
      subject: 'svc',
      role: 'r',
      scopes: ['x'],
      ttlSeconds: 10,
    });
    clock.advance(11_000);
    const verification = tokens.verify(issued.token);
    expect(verification.valid).toBe(false);
    if (!verification.valid) expect(verification.reason).toBe('token_expirado');
  });

  it('la rotación de claves revoca todas las sesiones activas', () => {
    const { tokens } = build();
    const issued = tokens.issue({ subject: 'svc', role: 'r', scopes: ['x'] });
    expect(tokens.verify(issued.token).valid).toBe(true);

    tokens.rotateKeys();
    const verification = tokens.verify(issued.token);
    expect(verification.valid).toBe(false);
    if (!verification.valid) expect(verification.reason).toBe('clave_revocada');
  });

  it('revoca por sujeto', () => {
    const { tokens } = build();
    const issued = tokens.issue({ subject: 'agente-comprometido', role: 'r', scopes: ['x'] });
    tokens.revokeSubject('agente-comprometido');
    const verification = tokens.verify(issued.token);
    expect(verification.valid).toBe(false);
    if (!verification.valid) expect(verification.reason).toBe('token_revocado');
  });

  it('rechaza firmas manipuladas', () => {
    const { tokens } = build();
    const issued = tokens.issue({ subject: 'svc', role: 'r', scopes: ['x'] });
    const tampered = `${issued.token.slice(0, -2)}aa`;
    expect(tokens.verify(tampered).valid).toBe(false);
  });
});
