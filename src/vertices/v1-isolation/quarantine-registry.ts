import { systemClock, type Clock } from '../../core/clock.js';

export type QuarantineSource = 'killswitch' | 'swarm-detector' | 'admin' | 'manual';

export interface QuarantineEntry {
  target: string;
  reason: string;
  source: QuarantineSource;
  createdAt: number;
  expiresAt?: number;
}

/**
 * Registro compartido de objetivos aislados (subredes, IPs o servicios).
 * Lo alimentan el detector de enjambres (aislamiento automático) y el
 * Kill Switch de nivel 1. El aislamiento es siempre Deny-by-default.
 */
export class QuarantineRegistry {
  private readonly entries = new Map<string, QuarantineEntry>();

  constructor(private readonly clock: Clock = systemClock) {}

  add(
    target: string,
    options: {
      reason: string;
      source: QuarantineSource;
      ttlSeconds?: number;
    },
  ): QuarantineEntry {
    const now = this.clock();
    const entry: QuarantineEntry = {
      target,
      reason: options.reason,
      source: options.source,
      createdAt: now,
      ...(options.ttlSeconds !== undefined
        ? { expiresAt: now + options.ttlSeconds * 1000 }
        : {}),
    };
    this.entries.set(target, entry);
    return entry;
  }

  remove(target: string): boolean {
    return this.entries.delete(target);
  }

  has(target: string): boolean {
    const entry = this.entries.get(target);
    if (!entry) return false;
    if (entry.expiresAt !== undefined && entry.expiresAt <= this.clock()) {
      this.entries.delete(target);
      return false;
    }
    return true;
  }

  get(target: string): QuarantineEntry | undefined {
    if (!this.has(target)) return undefined;
    return this.entries.get(target);
  }

  list(): QuarantineEntry[] {
    const now = this.clock();
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt !== undefined && entry.expiresAt <= now) {
        this.entries.delete(key);
      }
    }
    return [...this.entries.values()];
  }

  clearBySource(source: QuarantineSource): number {
    let removed = 0;
    for (const [key, entry] of this.entries) {
      if (entry.source === source) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }
}
