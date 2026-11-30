import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { systemClock, type Clock } from '../../core/clock.js';

export interface TokenClaims {
  sub: string;
  role: string;
  scopes: string[];
  iat: number;
  exp: number;
  jti: string;
  mfa: boolean;
  chainDepth: number;
  origin: string;
}

export interface IssueTokenInput {
  subject: string;
  role: string;
  scopes: string[];
  mfa?: boolean;
  chainDepth?: number;
  origin?: string;
  ttlSeconds?: number;
}

export interface IssuedToken {
  token: string;
  claims: TokenClaims;
  keyId: string;
}

export type TokenVerification =
  | { valid: true; claims: TokenClaims; keyId: string }
  | { valid: false; reason: string };

interface KeyMaterial {
  id: string;
  secret: string;
}

/**
 * V2 - CONFIANZA CERO (POL-COL-02)
 *
 * Tokens HMAC efímeros (TTL <= 900 s), con alcance explícito, MFA y
 * profundidad de delegación. La rotación de la clave activa revoca al
 * instante todas las sesiones emitidas (usado por el Kill Switch L2).
 */
export class TokenService {
  private active: KeyMaterial;
  private rotationCounter = 1;
  private readonly revokedSubjects = new Set<string>();
  private readonly revokedTokens = new Set<string>();

  constructor(
    private readonly options: {
      secret: string;
      maxTtlSeconds: number;
      defaultTtlSeconds?: number;
      clock?: Clock;
    },
  ) {
    if (options.secret.length < 16) {
      throw new Error('El secreto de firma debe tener al menos 16 caracteres.');
    }
    if (options.maxTtlSeconds > 900) {
      throw new Error('POL-COL-02: el TTL máximo permitido es 900 segundos.');
    }
    this.active = this.deriveKey(1);
  }

  private get clock(): Clock {
    return this.options.clock ?? systemClock;
  }

  private deriveKey(counter: number): KeyMaterial {
    const id = `k${counter}`;
    const secret = createHmac('sha256', this.options.secret)
      .update(`colmena-token-key:${id}`)
      .digest('hex');
    return { id, secret };
  }

  get activeKeyId(): string {
    return this.active.id;
  }

  issue(input: IssueTokenInput): IssuedToken {
    const now = this.clock();
    const requestedTtl = input.ttlSeconds ?? this.options.defaultTtlSeconds ?? 300;
    const ttl = Math.min(Math.max(1, requestedTtl), this.options.maxTtlSeconds);
    const claims: TokenClaims = {
      sub: input.subject,
      role: input.role,
      scopes: [...new Set(input.scopes)].sort(),
      iat: now,
      exp: now + ttl * 1000,
      jti: randomUUID(),
      mfa: input.mfa ?? false,
      chainDepth: input.chainDepth ?? 0,
      origin: input.origin ?? 'unknown',
    };
    const payload = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
    const signature = this.sign(this.active, payload);
    return {
      token: `c1.${this.active.id}.${payload}.${signature}`,
      claims,
      keyId: this.active.id,
    };
  }

  private sign(key: KeyMaterial, payload: string): string {
    return createHmac('sha256', key.secret)
      .update(`${key.id}.${payload}`)
      .digest('base64url');
  }

  verify(token: string): TokenVerification {
    const parts = token.split('.');
    if (parts.length !== 4 || parts[0] !== 'c1') {
      return { valid: false, reason: 'formato_invalido' };
    }
    const [, keyId, payload, signature] = parts as [string, string, string, string];

    if (keyId !== this.active.id) {
      return { valid: false, reason: 'clave_revocada' };
    }

    const expected = this.sign(this.active, payload);
    const provided = Buffer.from(signature, 'base64url');
    const expectedBuf = Buffer.from(expected, 'base64url');
    if (
      provided.length !== expectedBuf.length ||
      !timingSafeEqual(provided, expectedBuf)
    ) {
      return { valid: false, reason: 'firma_invalida' };
    }

    let claims: TokenClaims;
    try {
      claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as TokenClaims;
    } catch {
      return { valid: false, reason: 'payload_invalido' };
    }

    if (
      typeof claims.sub !== 'string' ||
      typeof claims.exp !== 'number' ||
      typeof claims.iat !== 'number' ||
      !Array.isArray(claims.scopes)
    ) {
      return { valid: false, reason: 'claims_invalidos' };
    }

    const now = this.clock();
    if (claims.exp <= now) {
      return { valid: false, reason: 'token_expirado' };
    }
    if (claims.exp - claims.iat > this.options.maxTtlSeconds * 1000) {
      return { valid: false, reason: 'ttl_excesivo' };
    }
    if (this.revokedSubjects.has(claims.sub) || this.revokedTokens.has(claims.jti)) {
      return { valid: false, reason: 'token_revocado' };
    }
    if (claims.chainDepth > 3) {
      return { valid: false, reason: 'profundidad_delegacion_excesiva' };
    }

    return { valid: true, claims, keyId };
  }

  /** Rota la clave de firma: invalida todas las sesiones activas al instante. */
  rotateKeys(): string {
    this.rotationCounter += 1;
    this.active = this.deriveKey(this.rotationCounter);
    return this.active.id;
  }

  revokeSubject(subject: string): void {
    this.revokedSubjects.add(subject);
  }

  revokeToken(jti: string): void {
    this.revokedTokens.add(jti);
  }

  get stats(): { activeKeyId: string; rotations: number; revokedSubjects: number } {
    return {
      activeKeyId: this.active.id,
      rotations: this.rotationCounter - 1,
      revokedSubjects: this.revokedSubjects.size,
    };
  }
}
