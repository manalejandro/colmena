import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AuditLog } from '../src/core/audit-log.js';
import { FakeClock } from '../src/core/clock.js';

function build() {
  const dir = mkdtempSync(join(tmpdir(), 'colmena-audit-'));
  const file = join(dir, 'audit.log');
  const clock = new FakeClock();
  const audit = new AuditLog(file, clock);
  audit.init();
  return { file, clock, audit };
}

describe('Auditoría append-only', () => {
  it('encadena hashes y verifica la integridad', () => {
    const { audit } = build();
    audit.append('test.one', { value: 1 });
    audit.append('test.two', { value: 2 });
    audit.append('test.three', { value: 3 });

    const verification = audit.verify();
    expect(verification.valid).toBe(true);
    expect(verification.entries).toBe(3);
  });

  it('detecta la manipulación de una entrada', () => {
    const { audit, file } = build();
    audit.append('test.one', { value: 1 });
    audit.append('test.two', { value: 2 });

    const lines = readFileSync(file, 'utf8').trim().split('\n');
    const entry = JSON.parse(lines[0]!) as { data: { value: number } };
    entry.data.value = 999;
    lines[0] = JSON.stringify(entry);
    writeFileSync(file, `${lines.join('\n')}\n`);

    const verification = audit.verify();
    expect(verification.valid).toBe(false);
    expect(verification.brokenAt).toBe(1);
    expect(verification.reason).toContain('Hash de entrada no coincide');
  });

  it('detecta la eliminación de una entrada intermedia', () => {
    const { audit, file } = build();
    audit.append('test.one', { value: 1 });
    audit.append('test.two', { value: 2 });
    audit.append('test.three', { value: 3 });

    const lines = readFileSync(file, 'utf8').trim().split('\n');
    writeFileSync(file, `${[lines[0]!, lines[2]!].join('\n')}\n`);

    const verification = audit.verify();
    expect(verification.valid).toBe(false);
    expect(verification.reason).toMatch(/Secuencia no consecutiva|Cadena rota/);
  });

  it('continúa la cadena tras reiniciar el proceso', () => {
    const { audit, file, clock } = build();
    audit.append('test.one', { value: 1 });

    const revived = new AuditLog(file, clock);
    revived.init();
    revived.append('test.two', { value: 2 });

    const verification = revived.verify();
    expect(verification.valid).toBe(true);
    expect(verification.entries).toBe(2);
  });
});
