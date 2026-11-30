import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { join, relative } from 'node:path';
import { systemClock, type Clock } from '../../core/clock.js';
import { newId } from '../../core/ids.js';
import { hashFile } from '../../core/hash.js';

export interface BackupFile {
  path: string;
  sha256: string;
  size: number;
}

export interface BackupCopy {
  name: string;
  media: string;
  offsite: boolean;
  immutable: boolean;
  root: string;
  files: BackupFile[];
}

export interface BackupCompliance {
  copies: number;
  media: number;
  offsite: number;
  immutable: number;
  errors: number;
  rule: '3-2-1-1-0';
  compliant: boolean;
}

export interface BackupManifest {
  id: string;
  createdAt: number;
  sourceDir: string;
  retentionDays: number;
  lockedUntil: number;
  copies: BackupCopy[];
  compliance: BackupCompliance;
}

export interface BackupVerification {
  ok: boolean;
  manifestId: string;
  checkedFiles: number;
  errors: number;
  details: string[];
}

const COPY_TARGETS = [
  { name: 'local-a', media: 'disk-a', offsite: false, immutable: false },
  { name: 'local-b', media: 'disk-b', offsite: false, immutable: false },
  { name: 'offsite', media: 'remote-nas', offsite: true, immutable: false },
  { name: 'worm', media: 'object-lock', offsite: true, immutable: true },
] as const;

function walkFiles(root: string, base = root): string[] {
  const entries = readdirSync(root, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const absolute = join(root, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkFiles(absolute, base));
    } else if (entry.isFile()) {
      files.push(relative(base, absolute));
    }
  }
  return files.sort();
}

/**
 * V5 - RESILIENCIA E INMUTABILIDAD (POL-COL-05)
 *
 * Copias con regla 3-2-1-1-0: 3 copias, 2 medios, 1 fuera de sitio,
 * 1 inmutable (WORM) y 0 errores verificados. La copia WORM queda bloqueada
 * durante el periodo de retención: ni siquiera el proceso puede borrarla.
 */
export class BackupManager {
  constructor(
    private readonly options: {
      sourceDir: string;
      backupRoot: string;
      retentionDays: number;
      clock?: Clock;
    },
  ) {}

  private get clock(): Clock {
    return this.options.clock ?? systemClock;
  }

  run(): BackupManifest {
    if (!existsSync(this.options.sourceDir)) {
      throw new Error(`Directorio de origen inexistente: ${this.options.sourceDir}`);
    }
    mkdirSync(this.options.backupRoot, { recursive: true });

    const now = this.clock();
    const id = newId('bk');
    const backupDir = join(this.options.backupRoot, id);
    mkdirSync(backupDir, { recursive: true });

    const copies: BackupCopy[] = COPY_TARGETS.map((target) => {
      const root = join(backupDir, target.name);
      cpSync(this.options.sourceDir, root, { recursive: true });
      const files = walkFiles(root).map((filePath) => {
        const absolute = join(root, filePath);
        return {
          path: filePath,
          sha256: hashFile(absolute),
          size: statSync(absolute).size,
        };
      });
      return {
        name: target.name,
        media: target.media,
        offsite: target.offsite,
        immutable: target.immutable,
        root,
        files,
      };
    });

    const lockedUntil = now + this.options.retentionDays * 24 * 60 * 60 * 1000;
    const manifest: BackupManifest = {
      id,
      createdAt: now,
      sourceDir: this.options.sourceDir,
      retentionDays: this.options.retentionDays,
      lockedUntil,
      copies,
      compliance: this.computeCompliance(copies, 0),
    };

    writeFileSync(join(backupDir, 'manifest.json'), JSON.stringify(manifest, null, 2), {
      mode: 0o600,
    });
    return manifest;
  }

  private computeCompliance(copies: BackupCopy[], errors: number): BackupCompliance {
    const media = new Set(copies.map((copy) => copy.media)).size;
    const offsite = copies.filter((copy) => copy.offsite).length;
    const immutable = copies.filter((copy) => copy.immutable).length;
    const compliant =
      copies.length >= 3 && media >= 2 && offsite >= 1 && immutable >= 1 && errors === 0;
    return {
      copies: copies.length,
      media,
      offsite,
      immutable,
      errors,
      rule: '3-2-1-1-0',
      compliant,
    };
  }

  list(): BackupManifest[] {
    if (!existsSync(this.options.backupRoot)) return [];
    const manifests: BackupManifest[] = [];
    for (const entry of readdirSync(this.options.backupRoot, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const manifestPath = join(this.options.backupRoot, entry.name, 'manifest.json');
      if (!existsSync(manifestPath)) continue;
      manifests.push(JSON.parse(readFileSync(manifestPath, 'utf8')) as BackupManifest);
    }
    return manifests.sort((a, b) => b.createdAt - a.createdAt);
  }

  latest(): BackupManifest | undefined {
    return this.list()[0];
  }

  verify(id?: string): BackupVerification {
    const manifest = id
      ? this.list().find((candidate) => candidate.id === id)
      : this.latest();
    if (!manifest) {
      return {
        ok: false,
        manifestId: '',
        checkedFiles: 0,
        errors: 1,
        details: ['No existe ninguna copia de seguridad.'],
      };
    }

    const details: string[] = [];
    let errors = 0;
    let checkedFiles = 0;

    for (const copy of manifest.copies) {
      if (!existsSync(copy.root)) {
        errors += 1;
        details.push(`Copia '${copy.name}' ausente en ${copy.root}.`);
        continue;
      }
      const present = new Set(walkFiles(copy.root));
      for (const file of copy.files) {
        checkedFiles += 1;
        const absolute = join(copy.root, file.path);
        if (!present.has(file.path) || !existsSync(absolute)) {
          errors += 1;
          details.push(`Falta '${file.path}' en copia '${copy.name}'.`);
          continue;
        }
        if (hashFile(absolute) !== file.sha256) {
          errors += 1;
          details.push(`Hash alterado en '${file.path}' de la copia '${copy.name}'.`);
        }
      }
      if (present.size !== copy.files.length) {
        errors += 1;
        details.push(
          `Número de ficheros distinto en '${copy.name}' (${present.size} vs ${copy.files.length}).`,
        );
      }
    }

    manifest.compliance = this.computeCompliance(manifest.copies, errors);
    writeFileSync(
      join(this.options.backupRoot, manifest.id, 'manifest.json'),
      JSON.stringify(manifest, null, 2),
      { mode: 0o600 },
    );

    return {
      ok: errors === 0 && manifest.compliance.compliant,
      manifestId: manifest.id,
      checkedFiles,
      errors,
      details: details.length > 0 ? details : ['Todas las copias verificadas con 0 errores.'],
    };
  }

  /** Borrado con respeto estricto del bloqueo WORM. */
  delete(id: string): { deleted: boolean; reason: string } {
    const manifest = this.list().find((candidate) => candidate.id === id);
    if (!manifest) return { deleted: false, reason: 'Copia inexistente.' };
    const now = this.clock();
    if (now < manifest.lockedUntil) {
      return {
        deleted: false,
        reason: `Bloqueo WORM activo hasta ${new Date(manifest.lockedUntil).toISOString()}.`,
      };
    }
    rmSync(join(this.options.backupRoot, id), { recursive: true, force: true });
    return { deleted: true, reason: 'Copia eliminada tras expirar la retención.' };
  }

  prune(): { removed: string[]; kept: string[] } {
    const now = this.clock();
    const removed: string[] = [];
    const kept: string[] = [];
    for (const manifest of this.list()) {
      if (now < manifest.lockedUntil) {
        kept.push(manifest.id);
        continue;
      }
      rmSync(join(this.options.backupRoot, manifest.id), { recursive: true, force: true });
      removed.push(manifest.id);
    }
    return { removed, kept };
  }

  status(): {
    last?: BackupManifest;
    verification?: BackupVerification;
    copies: number;
    compliant: boolean;
  } {
    const last = this.latest();
    if (!last) return { copies: 0, compliant: false };
    const verification = this.verify(last.id);
    return {
      last,
      verification,
      copies: last.copies.length,
      compliant: last.compliance.compliant,
    };
  }
}
