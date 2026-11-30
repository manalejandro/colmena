import { describe, expect, it } from 'vitest';
import { FakeClock } from '../src/core/clock.js';
import { ErrorQuota, MultiLevelRateLimiter } from '../src/vertices/v4-friction/rate-limiter.js';
import { ProofOfWork, solveChallenge } from '../src/vertices/v4-friction/proof-of-work.js';

describe('V4 MultiLevelRateLimiter', () => {
  it('agota la capacidad y repone con el tiempo', () => {
    const clock = new FakeClock();
    const limiter = new MultiLevelRateLimiter(clock);
    const config = { capacity: 2, refillPerSecond: 1 };

    expect(limiter.consume('ip:1', config).allowed).toBe(true);
    expect(limiter.consume('ip:1', config).allowed).toBe(true);
    const blocked = limiter.consume('ip:1', config);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBe(1);

    clock.advance(1_000);
    expect(limiter.consume('ip:1', config).allowed).toBe(true);
  });

  it('aplica coste variable por ruta', () => {
    const clock = new FakeClock();
    const limiter = new MultiLevelRateLimiter(clock);
    const config = { capacity: 10, refillPerSecond: 1 };
    expect(limiter.consume('tok', config, 10).allowed).toBe(true);
    expect(limiter.consume('tok', config, 1).allowed).toBe(false);
  });
});

describe('V4 ErrorQuota', () => {
  it('bloquea tras superar el umbral de errores 4xx y se libera al vencer la ventana', () => {
    const clock = new FakeClock();
    const quota = new ErrorQuota({ maxErrors: 3, windowSeconds: 60 }, clock);
    quota.record('ip');
    quota.record('ip');
    expect(quota.check('ip').blocked).toBe(false);
    quota.record('ip');
    const blocked = quota.check('ip');
    expect(blocked.blocked).toBe(true);
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0);

    clock.advance(61_000);
    expect(quota.check('ip').blocked).toBe(false);
  });
});

describe('V4 ProofOfWork', () => {
  it('valida una solución correcta una sola vez', () => {
    const pow = new ProofOfWork({ minDifficulty: 2, maxDifficulty: 2 });
    const challenge = pow.issue(0.5);
    const solution = solveChallenge(challenge.challenge, challenge.difficulty);
    expect(solution).toBeDefined();
    expect(pow.verify(challenge.id, solution!.nonce)).toBe(true);
    expect(pow.verify(challenge.id, solution!.nonce)).toBe(false);
  });

  it('rechaza nonces incorrectos', () => {
    const pow = new ProofOfWork({ minDifficulty: 2, maxDifficulty: 2 });
    const challenge = pow.issue(0.5);
    expect(pow.verify(challenge.id, -1)).toBe(false);
  });

  it('aumenta la dificultad con el riesgo', () => {
    const pow = new ProofOfWork({ minDifficulty: 2, maxDifficulty: 5 });
    expect(pow.issue(0).difficulty).toBe(2);
    expect(pow.issue(1).difficulty).toBe(5);
  });
});
