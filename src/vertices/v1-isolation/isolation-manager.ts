import { systemClock, type Clock } from '../../core/clock.js';
import { newId } from '../../core/ids.js';
import type { QuarantineRegistry } from './quarantine-registry.js';

export type Zone = 'public' | 'dmz' | 'core' | 'admin' | 'sandbox';

export interface FlowRequest {
  from: Zone;
  to: Zone;
  /** Identidad del proxy/componente que media la comunicación. */
  via?: string;
  port?: number;
  target?: string;
}

export interface FlowDecision {
  allowed: boolean;
  reason: string;
  rule?: string;
}

export interface Sandbox {
  id: string;
  name: string;
  createdAt: number;
  expiresAt: number;
  egressAllowlist: string[];
  networkEnabled: boolean;
}

interface FlowRule {
  from: Zone;
  to: Zone;
  via?: string;
  port?: number;
  description: string;
}

/**
 * V1 - AISLAMIENTO (POL-COL-01)
 *
 * Microsegmentación estricta: la capa pública no puede alcanzar el núcleo
 * transaccional de forma directa. Todo tráfico este-oeste debe pasar por un
 * proxy de inspección autenticado. Los sandboxes nacen con egress denegado.
 */
export class IsolationManager {
  private readonly rules: FlowRule[] = [
    {
      from: 'public',
      to: 'dmz',
      via: 'api-gateway',
      description: 'La DMZ solo se alcanza a través de la pasarela pública.',
    },
    {
      from: 'dmz',
      to: 'core',
      via: 'proxy-inspeccion',
      port: 8443,
      description: 'DMZ -> núcleo únicamente vía proxy de inspección en 8443.',
    },
    {
      from: 'core',
      to: 'core',
      via: 'mtls',
      description: 'Tráfico este-oeste del núcleo con mTLS e identidad criptográfica.',
    },
    {
      from: 'admin',
      to: 'core',
      via: 'admin-oob',
      description: 'El plano de administración fuera de banda puede operar el núcleo.',
    },
    {
      from: 'sandbox',
      to: 'sandbox',
      description: 'Los sandboxes solo hablan entre sí dentro de su microVM.',
    },
  ];

  private readonly sandboxes = new Map<string, Sandbox>();

  constructor(
    private readonly quarantine: QuarantineRegistry,
    private readonly clock: Clock = systemClock,
  ) {}

  canCommunicate(request: FlowRequest): FlowDecision {
    const { from, to, via, port, target } = request;

    if (target && this.quarantine.has(target)) {
      return {
        allowed: false,
        reason: `Objetivo '${target}' en cuarentena (POL-COL-01).`,
        rule: 'quarantine',
      };
    }
    if (this.quarantine.has(`zone:${from}`)) {
      return {
        allowed: false,
        reason: `Zona '${from}' aislada por el Kill Switch.`,
        rule: 'quarantine-zone',
      };
    }

    const rule = this.rules.find((candidate) => {
      if (candidate.from !== from || candidate.to !== to) return false;
      if (candidate.via !== undefined && candidate.via !== via) return false;
      if (candidate.port !== undefined && candidate.port !== port) return false;
      return true;
    });

    if (!rule) {
      return {
        allowed: false,
        reason: `Flujo ${from} -> ${to} denegado por defecto (POL-COL-01).`,
        rule: 'default-deny',
      };
    }
    return { allowed: true, reason: rule.description, rule: `${from}->${to}` };
  }

  registerSandbox(input: {
    name: string;
    ttlSeconds?: number;
    egressAllowlist?: string[];
    networkEnabled?: boolean;
  }): Sandbox {
    const now = this.clock();
    const ttl = input.ttlSeconds ?? 300;
    const sandbox: Sandbox = {
      id: newId('sbx'),
      name: input.name,
      createdAt: now,
      expiresAt: now + ttl * 1000,
      egressAllowlist: input.egressAllowlist ?? [],
      networkEnabled: input.networkEnabled ?? false,
    };
    this.sandboxes.set(sandbox.id, sandbox);
    return sandbox;
  }

  getSandbox(id: string): Sandbox | undefined {
    const sandbox = this.sandboxes.get(id);
    if (!sandbox) return undefined;
    if (sandbox.expiresAt <= this.clock()) {
      this.sandboxes.delete(id);
      return undefined;
    }
    return sandbox;
  }

  checkEgress(sandboxId: string, host: string): FlowDecision {
    const sandbox = this.getSandbox(sandboxId);
    if (!sandbox) {
      return { allowed: false, reason: 'Sandbox inexistente o expirado.' };
    }
    if (!sandbox.networkEnabled) {
      return {
        allowed: false,
        reason: 'Default Deny Egress: el sandbox no tiene red habilitada (POL-COL-01).',
        rule: 'egress-deny',
      };
    }
    if (!sandbox.egressAllowlist.includes(host)) {
      return {
        allowed: false,
        reason: `Host '${host}' fuera de la allowlist de egress.`,
        rule: 'egress-allowlist',
      };
    }
    return { allowed: true, reason: 'Host autorizado explícitamente.' };
  }

  listSandboxes(): Sandbox[] {
    const now = this.clock();
    for (const [id, sandbox] of this.sandboxes) {
      if (sandbox.expiresAt <= now) this.sandboxes.delete(id);
    }
    return [...this.sandboxes.values()];
  }

  snapshot(): {
    rules: number;
    quarantined: number;
    sandboxes: number;
    defaultEgressDeny: boolean;
  } {
    return {
      rules: this.rules.length,
      quarantined: this.quarantine.list().length,
      sandboxes: this.listSandboxes().length,
      defaultEgressDeny: true,
    };
  }
}
