import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function hashFile(filePath: string): string {
  return sha256Hex(readFileSync(filePath));
}

/** Comparación en tiempo constante para secretos de igual longitud. */
export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}
