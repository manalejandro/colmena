/**
 * V4 - FRICCIÓN Y LÍMITES (POL-COL-04)
 *
 * Tarpitting: retraso controlado y progresivo en lugar de un error inmediato,
 * para romper el ritmo del enjambre y encarecer su bucle de aprendizaje.
 */
export class Tarpit {
  constructor(
    private readonly options: {
      enabled: boolean;
      baseDelayMs: number;
      maxDelayMs?: number;
    },
  ) {}

  delayFor(riskScore: number): number {
    if (!this.options.enabled) return 0;
    const max = this.options.maxDelayMs ?? 2_000;
    const factor = 1 + Math.max(0, Math.min(1, riskScore)) * 4;
    return Math.min(max, Math.round(this.options.baseDelayMs * factor));
  }

  async apply(riskScore: number): Promise<number> {
    const delay = this.delayFor(riskScore);
    if (delay > 0) {
      await new Promise<void>((resolve) => {
        setTimeout(resolve, delay);
      });
    }
    return delay;
  }
}
