import { createHash, randomUUID } from 'node:crypto';
import { systemClock, type Clock } from '../../core/clock.js';

export interface Challenge {
  id: string;
  challenge: string;
  difficulty: number;
  expiresAt: number;
}

export interface Solution {
  nonce: number;
  hash: string;
  attempts: number;
}

function hashSolution(challenge: string, nonce: number): string {
  return createHash('sha256').update(`${challenge}:${nonce}`).digest('hex');
}

/**
 * Proof-of-Work de cliente: fricción criptográfica progresiva.
 * El cliente debe encontrar un nonce cuyo SHA-256 empiece por N ceros hex.
 */
export class ProofOfWork {
  private readonly pending = new Map<string, Challenge>();

  constructor(
    private readonly options: {
      minDifficulty: number;
      maxDifficulty: number;
      ttlSeconds?: number;
      clock?: Clock;
    },
  ) {}

  private get clock(): Clock {
    return this.options.clock ?? systemClock;
  }

  issue(riskScore = 0.5): Challenge {
    const span = Math.max(0, this.options.maxDifficulty - this.options.minDifficulty);
    const difficulty = Math.min(
      this.options.maxDifficulty,
      this.options.minDifficulty + Math.round(riskScore * span),
    );
    const now = this.clock();
    const challenge: Challenge = {
      id: randomUUID(),
      challenge: randomUUID().replaceAll('-', ''),
      difficulty,
      expiresAt: now + (this.options.ttlSeconds ?? 45) * 1000,
    };
    this.pending.set(challenge.id, challenge);
    this.prune(now);
    return challenge;
  }

  verify(id: string, nonce: number): boolean {
    const challenge = this.pending.get(id);
    if (!challenge) return false;
    if (challenge.expiresAt <= this.clock()) {
      this.pending.delete(id);
      return false;
    }
    const digest = hashSolution(challenge.challenge, nonce);
    const ok = digest.startsWith('0'.repeat(challenge.difficulty));
    if (ok) this.pending.delete(id);
    return ok;
  }

  private prune(now: number): void {
    for (const [id, challenge] of this.pending) {
      if (challenge.expiresAt <= now) this.pending.delete(id);
    }
  }

  get pendingCount(): number {
    return this.pending.size;
  }
}

/** Resuelve un desafío (usado por el cliente CLI y las pruebas). */
export function solveChallenge(
  challenge: string,
  difficulty: number,
  maxAttempts = 50_000_000,
): Solution | undefined {
  const prefix = '0'.repeat(difficulty);
  for (let nonce = 0; nonce < maxAttempts; nonce += 1) {
    const digest = hashSolution(challenge, nonce);
    if (digest.startsWith(prefix)) {
      return { nonce, hash: digest, attempts: nonce + 1 };
    }
  }
  return undefined;
}
