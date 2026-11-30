import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { canonicalize } from './canonical.js';
import { systemClock, type Clock } from './clock.js';
import { sha256Hex } from './hash.js';

const GENESIS_HASH = '0'.repeat(64);

export interface AuditEntry {
  seq: number;
  ts: number;
  type: string;
  actor: string;
  data: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

export interface AuditVerification {
  valid: boolean;
  entries: number;
  brokenAt?: number;
  reason?: string;
}

/**
 * Registro de auditoría append-only con cadena de hashes.
 * Cada entrada incluye el hash de la anterior: alterar una línea invalida
 * todas las siguientes y la verificación lo detecta.
 */
export class AuditLog {
  private lastHash = GENESIS_HASH;
  private seq = 0;

  constructor(
    private readonly file: string,
    private readonly clock: Clock = systemClock,
  ) {}

  init(): void {
    mkdirSync(dirname(this.file), { recursive: true });
    if (!existsSync(this.file)) {
      writeFileSync(this.file, '', { mode: 0o600 });
      return;
    }
    const content = readFileSync(this.file, 'utf8');
    const lines = content.split('\n').filter((line) => line.trim().length > 0);
    if (lines.length === 0) return;
    const last = JSON.parse(lines[lines.length - 1]!) as AuditEntry;
    this.lastHash = last.hash;
    this.seq = last.seq;
  }

  append(type: string, data: Record<string, unknown>, actor = 'system'): AuditEntry {
    const seq = this.seq + 1;
    const ts = this.clock();
    const body = {
      seq,
      ts,
      type,
      actor,
      data,
      prevHash: this.lastHash,
    };
    const hash = sha256Hex(canonicalize(body));
    const entry: AuditEntry = { ...body, hash };
    appendFileSync(this.file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    this.seq = seq;
    this.lastHash = hash;
    return entry;
  }

  verify(): AuditVerification {
    if (!existsSync(this.file)) {
      return { valid: true, entries: 0 };
    }
    const lines = readFileSync(this.file, 'utf8')
      .split('\n')
      .filter((line) => line.trim().length > 0);

    let prevHash = GENESIS_HASH;
    let expectedSeq = 1;
    for (let index = 0; index < lines.length; index += 1) {
      let entry: AuditEntry;
      try {
        entry = JSON.parse(lines[index]!) as AuditEntry;
      } catch {
        return {
          valid: false,
          entries: index,
          brokenAt: index + 1,
          reason: 'JSON inválido',
        };
      }
      const body = {
        seq: entry.seq,
        ts: entry.ts,
        type: entry.type,
        actor: entry.actor,
        data: entry.data,
        prevHash: entry.prevHash,
      };
      const expectedHash = sha256Hex(canonicalize(body));
      if (entry.hash !== expectedHash) {
        return {
          valid: false,
          entries: index,
          brokenAt: index + 1,
          reason: 'Hash de entrada no coincide (manipulación detectada)',
        };
      }
      if (entry.prevHash !== prevHash) {
        return {
          valid: false,
          entries: index,
          brokenAt: index + 1,
          reason: 'Cadena rota: prevHash no coincide',
        };
      }
      if (entry.seq !== expectedSeq) {
        return {
          valid: false,
          entries: index,
          brokenAt: index + 1,
          reason: 'Secuencia no consecutiva (entrada eliminada o insertada)',
        };
      }
      prevHash = entry.hash;
      expectedSeq += 1;
    }
    return { valid: true, entries: lines.length };
  }

  read(limit = 100): AuditEntry[] {
    if (!existsSync(this.file)) return [];
    const lines = readFileSync(this.file, 'utf8')
      .split('\n')
      .filter((line) => line.trim().length > 0);
    return lines
      .slice(-limit)
      .map((line) => JSON.parse(line) as AuditEntry);
  }
}
