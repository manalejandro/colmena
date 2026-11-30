export type Clock = () => number;

export const systemClock: Clock = () => Date.now();

export interface FakeClock extends Clock {
  now(): number;
  advance(ms: number): void;
  set(value: number): void;
}

function createFakeClock(start = 1_700_000_000_000): FakeClock {
  let current = start;
  const clock = (() => current) as FakeClock;
  clock.now = () => current;
  clock.advance = (ms: number) => {
    current += ms;
  };
  clock.set = (value: number) => {
    current = value;
  };
  return clock;
}

/**
 * Reloj manual para pruebas deterministas.
 *
 * Es invocable (`clock()`) para satisfacer el contrato `Clock`, y además
 * expone `now()`, `advance()` y `set()` para manipularlo.
 */
export const FakeClock: new (start?: number) => FakeClock =
  createFakeClock as unknown as new (start?: number) => FakeClock;
