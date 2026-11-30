import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FakeClock } from '../src/core/clock.js';
import { BackupManager } from '../src/vertices/v5-resilience/backup-manager.js';

function build() {
  const dir = mkdtempSync(join(tmpdir(), 'colmena-backup-'));
  const sourceDir = join(dir, 'data');
  mkdirSync(join(sourceDir, 'nested'), { recursive: true });
  writeFileSync(join(sourceDir, 'transacciones.csv'), 'id,importe\ntx_1,100\n');
  writeFileSync(join(sourceDir, 'nested', 'ledger.json'), JSON.stringify({ ok: true }));

  const clock = new FakeClock();
  const manager = new BackupManager({
    sourceDir,
    backupRoot: join(dir, 'backups'),
    retentionDays: 30,
    clock,
  });
  return { dir, sourceDir, clock, manager };
}

describe('V5 BackupManager', () => {
  it('crea copias que cumplen la regla 3-2-1-1-0', () => {
    const { manager } = build();
    const manifest = manager.run();

    expect(manifest.copies).toHaveLength(4);
    expect(manifest.compliance).toMatchObject({
      copies: 4,
      media: 4,
      offsite: 2,
      immutable: 1,
      errors: 0,
      rule: '3-2-1-1-0',
      compliant: true,
    });
    expect(manifest.copies.some((copy) => copy.immutable)).toBe(true);
    expect(manifest.copies.every((copy) => copy.files.length === 2)).toBe(true);
  });

  it('verifica los hashes de todas las copias', () => {
    const { manager } = build();
    const manifest = manager.run();
    const verification = manager.verify(manifest.id);
    expect(verification.ok).toBe(true);
    expect(verification.errors).toBe(0);
    expect(verification.checkedFiles).toBe(8);
  });

  it('detecta manipulación en una copia', () => {
    const { manager } = build();
    const manifest = manager.run();
    writeFileSync(join(manifest.copies[0]!.root, 'transacciones.csv'), 'id,importe\ntx_1,999999\n');

    const verification = manager.verify(manifest.id);
    expect(verification.ok).toBe(false);
    expect(verification.errors).toBeGreaterThan(0);
    expect(verification.details.join(' ')).toMatch(/Hash alterado/);
  });

  it('impide borrar una copia mientras el bloqueo WORM está activo', () => {
    const { manager, clock } = build();
    const manifest = manager.run();

    const blocked = manager.delete(manifest.id);
    expect(blocked.deleted).toBe(false);
    expect(blocked.reason).toContain('Bloqueo WORM activo');

    clock.advance(31 * 24 * 60 * 60 * 1000);
    const allowed = manager.delete(manifest.id);
    expect(allowed.deleted).toBe(true);
    expect(manager.latest()).toBeUndefined();
  });

  it('prune respeta la retención y elimina solo lo expirado', () => {
    const { manager, clock } = build();
    const first = manager.run();
    clock.advance(31 * 24 * 60 * 60 * 1000);
    const second = manager.run();

    const result = manager.prune();
    expect(result.removed).toContain(first.id);
    expect(result.kept).toContain(second.id);
  });
});
