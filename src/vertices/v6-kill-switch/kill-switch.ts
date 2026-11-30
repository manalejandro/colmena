import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { systemClock, type Clock } from '../../core/clock.js';
import type { QuarantineRegistry } from '../v1-isolation/quarantine-registry.js';

export type KillLevel = 0 | 1 | 2 | 3;

export interface KillState {
  level: KillLevel;
  reason: string;
  actor: string;
  activatedAt: number;
  updatedAt: number;
  targets: string[];
  staticMode: boolean;
  airgap: boolean;
}

export interface KillSwitchOptions {
  stateFile: string;
  quarantine: QuarantineRegistry;
  clock?: Clock;
  onChange?: (state: KillState) => void;
  onLevel2?: (state: KillState) => void;
}

const DEFAULT_STATE: KillState = {
  level: 0,
  reason: 'operativo',
  actor: 'system',
  activatedAt: 0,
  updatedAt: 0,
  targets: [],
  staticMode: false,
  airgap: false,
};

const LEVEL_NAMES: Record<KillLevel, string> = {
  0: 'OPERATIVO',
  1: 'CUARENTENA_QUIRURGICA',
  2: 'MODO_ESTATICO_SOLO_LECTURA',
  3: 'AIRGAP_LOGICO',
};

/**
 * V6 - INTERRUPTOR DE CORTE (POL-COL-06)
 *
 * Tres niveles graduados. El estado se persiste en disco y la activación
 * exige un secreto fuera de banda (Out-of-Band), independiente de los
 * tokens de los agentes. También acepta un fichero-trigger local que no
 * pasa por la red ni por el plano de control de la IA.
 */
export class KillSwitch {
  private state: KillState = { ...DEFAULT_STATE };

  constructor(private readonly options: KillSwitchOptions) {}

  private get clock(): Clock {
    return this.options.clock ?? systemClock;
  }

  init(): void {
    mkdirSync(dirname(this.options.stateFile), { recursive: true });
    if (!existsSync(this.options.stateFile)) {
      this.persist();
      return;
    }
    try {
      const parsed = JSON.parse(readFileSync(this.options.stateFile, 'utf8')) as KillState;
      this.state = { ...DEFAULT_STATE, ...parsed };
    } catch {
      this.state = { ...DEFAULT_STATE };
      this.persist();
    }
    this.applySideEffects();
  }

  private persist(): void {
    const tmp = `${this.options.stateFile}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    renameSync(tmp, this.options.stateFile);
  }

  private applySideEffects(): void {
    this.options.quarantine.clearBySource('killswitch');
    if (this.state.level === 0) {
      return;
    }
    for (const target of this.state.targets) {
      this.options.quarantine.add(target, {
        reason: `Kill Switch L${this.state.level}: ${this.state.reason}`,
        source: 'killswitch',
      });
    }
    if (this.state.level >= 2) {
      this.options.onLevel2?.(this.state);
    }
  }

  activate(
    level: KillLevel,
    input: { reason: string; actor: string; targets?: string[] },
  ): KillState {
    if (level < 1 || level > 3) {
      throw new Error('Nivel de Kill Switch inválido (1-3).');
    }
    const now = this.clock();
    this.state = {
      level,
      reason: input.reason,
      actor: input.actor,
      activatedAt: now,
      updatedAt: now,
      targets: input.targets ?? this.state.targets,
      staticMode: level >= 2,
      airgap: level >= 3,
    };
    this.persist();
    this.applySideEffects();
    this.options.onChange?.(this.state);
    return this.state;
  }

  deactivate(actor: string): KillState {
    const now = this.clock();
    this.state = {
      ...DEFAULT_STATE,
      actor,
      reason: 'desactivado manualmente',
      updatedAt: now,
    };
    this.persist();
    this.applySideEffects();
    this.options.onChange?.(this.state);
    return this.state;
  }

  getState(): KillState & { name: string } {
    return { ...this.state, name: LEVEL_NAMES[this.state.level] };
  }

  /**
   * Comprueba si una petición puede continuar con el nivel actual.
   * L3 bloquea el tráfico externo; L2 solo permite lectura.
   */
  checkRequest(input: {
    method: string;
    path: string;
    zone: string;
  }): { allowed: boolean; status: number; reason: string } {
    const { method, path, zone } = input;
    const internal =
      zone === 'core' || zone === 'admin' || path === '/healthz' || path.startsWith('/admin');

    if (this.state.airgap && !internal) {
      return {
        allowed: false,
        status: 503,
        reason: 'AIRGAP_LOGICO: solo operatividad interna esencial (POL-COL-06 L3).',
      };
    }

    const writeMethod = !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());
    if (this.state.staticMode && writeMethod && !path.startsWith('/admin')) {
      return {
        allowed: false,
        status: 503,
        reason: 'MODO_ESTATICO: escritura deshabilitada, solo lectura (POL-COL-06 L2).',
      };
    }

    return { allowed: true, status: 200, reason: 'operativo' };
  }

  /**
   * Trigger fuera de banda por fichero local. Un operador con acceso al host
   * (no al plano de la IA) escribe el nivel y el motivo; el proceso lo aplica.
   */
  pollTriggerFile(triggerFile: string): KillState | undefined {
    if (!existsSync(triggerFile)) return undefined;
    try {
      const raw = readFileSync(triggerFile, 'utf8');
      const parsed = JSON.parse(raw) as {
        level?: number;
        reason?: string;
        actor?: string;
        targets?: string[];
      };
      rmSync(triggerFile, { force: true });
      const level = Number(parsed.level);
      if (!Number.isInteger(level) || level < 0 || level > 3) return undefined;
      if (level === 0) {
        return this.deactivate(parsed.actor ?? 'oob-file-trigger');
      }
      return this.activate(level as KillLevel, {
        reason: parsed.reason ?? 'activado por trigger fuera de banda',
        actor: parsed.actor ?? 'oob-file-trigger',
        targets: parsed.targets,
      });
    } catch {
      rmSync(triggerFile, { force: true });
      return undefined;
    }
  }
}
