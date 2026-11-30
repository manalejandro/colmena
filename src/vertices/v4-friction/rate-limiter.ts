import { systemClock, type Clock } from '../../core/clock.js';

export interface BucketConfig {
  capacity: number;
  refillPerSecond: number;
}

export interface ConsumeResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
  level: 'ip' | 'asn' | 'token' | 'none';
}

interface Bucket {
  tokens: number;
  updatedAt: number;
}

/**
 * V4 - FRICCIÓN Y LÍMITES (POL-COL-04)
 *
 * Token bucket multinivel: IP, ASN/subred y token/identidad. El coste puede
 * variar según la ruta (las consultas críticas cuestan más).
 */
export class MultiLevelRateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(private readonly clock: Clock = systemClock) {}

  consume(
    key: string,
    config: BucketConfig,
    cost = 1,
    now = this.clock(),
  ): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
    if (this.buckets.size > 20_000) this.cleanup(now);

    const bucket = this.buckets.get(key) ?? {
      tokens: config.capacity,
      updatedAt: now,
    };
    const elapsedSeconds = Math.max(0, (now - bucket.updatedAt) / 1000);
    bucket.tokens = Math.min(
      config.capacity,
      bucket.tokens + elapsedSeconds * config.refillPerSecond,
    );
    bucket.updatedAt = now;

    if (bucket.tokens >= cost) {
      bucket.tokens -= cost;
      this.buckets.set(key, bucket);
      return {
        allowed: true,
        remaining: Math.floor(bucket.tokens),
        retryAfterSeconds: 0,
      };
    }

    this.buckets.set(key, bucket);
    const deficit = cost - bucket.tokens;
    return {
      allowed: false,
      remaining: Math.floor(bucket.tokens),
      retryAfterSeconds: Math.max(1, Math.ceil(deficit / config.refillPerSecond)),
    };
  }

  private cleanup(now: number): void {
    const cutoff = now - 10 * 60 * 1000;
    for (const [key, bucket] of this.buckets) {
      if (bucket.updatedAt < cutoff) this.buckets.delete(key);
    }
  }

  reset(): void {
    this.buckets.clear();
  }

  get size(): number {
    return this.buckets.size;
  }
}

/**
 * Cuota estricta de errores 4xx para bloquear el enumerado sistemático de
 * rutas, parámetros y documentos (POL-COL-04.3).
 */
export class ErrorQuota {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly options: { maxErrors: number; windowSeconds: number },
    private readonly clock: Clock = systemClock,
  ) {}

  private prune(key: string, now: number): number[] {
    const cutoff = now - this.options.windowSeconds * 1000;
    const list = (this.hits.get(key) ?? []).filter((ts) => ts >= cutoff);
    this.hits.set(key, list);
    return list;
  }

  record(key: string, now = this.clock()): void {
    const list = this.prune(key, now);
    list.push(now);
    this.hits.set(key, list);
  }

  check(key: string, now = this.clock()): { blocked: boolean; retryAfterSeconds: number } {
    const list = this.prune(key, now);
    if (list.length < this.options.maxErrors) {
      return { blocked: false, retryAfterSeconds: 0 };
    }
    const oldest = list[0]!;
    const retryAfter = Math.max(
      1,
      Math.ceil((oldest + this.options.windowSeconds * 1000 - now) / 1000),
    );
    return { blocked: true, retryAfterSeconds: retryAfter };
  }

  reset(): void {
    this.hits.clear();
  }
}
