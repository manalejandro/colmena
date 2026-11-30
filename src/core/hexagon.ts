import type { ColmenaServices } from '../services.js';

export type VertexId = 'V1' | 'V2' | 'V3' | 'V4' | 'V5' | 'V6';

export interface VertexStatus {
  id: VertexId;
  name: string;
  healthy: boolean;
  detail: string;
  warnings: string[];
}

export interface HexagonStatus {
  generatedAt: number;
  killSwitchLevel: number;
  killSwitchName: string;
  balanced: boolean;
  vertices: VertexStatus[];
  warnings: string[];
}

/**
 * Vista consolidada del hexágono. Si un vértice no está cubierto, se advierte
 * del riesgo de desequilibrio estructural (FASE 2 del protocolo Colmena).
 */
export function buildHexagonStatus(services: ColmenaServices): HexagonStatus {
  const warnings: string[] = [];

  const isolation = services.isolation.snapshot();
  const v1: VertexStatus = {
    id: 'V1',
    name: 'Aislamiento',
    healthy: isolation.defaultEgressDeny && isolation.rules > 0,
    detail: `${isolation.rules} reglas de flujo, egress denegado por defecto.`,
    warnings:
      isolation.quarantined > 0
        ? [`${isolation.quarantined} objetivo(s) en cuarentena.`]
        : [],
  };

  const tokenStats = services.tokens.stats;
  const v2: VertexStatus = {
    id: 'V2',
    name: 'Confianza Cero',
    healthy: services.config.token.maxTtlSeconds <= 900,
    detail: `TTL máximo ${services.config.token.maxTtlSeconds}s, clave activa ${tokenStats.activeKeyId}.`,
    warnings:
      services.config.token.maxTtlSeconds > 900
        ? ['POL-COL-02 incumplida: TTL superior a 900s.']
        : [],
  };

  const swarm = services.detector.snapshot();
  const v3: VertexStatus = {
    id: 'V3',
    name: 'IA Defensiva',
    healthy: true,
    detail: `${swarm.events} eventos en ventana rápida, ${swarm.longEvents} en ventana larga.`,
    warnings: swarm.last && swarm.last.action !== 'ALLOW'
      ? [`Última evaluación: ${swarm.last.action} (riesgo ${swarm.last.riskScore}).`]
      : [],
  };

  const v4: VertexStatus = {
    id: 'V4',
    name: 'Fricción y Límites',
    healthy: services.config.friction.enabled,
    detail: `Rate limiting multinivel activo (${services.limiter.size} buckets), PoW ${services.config.friction.powDifficulty}-${services.config.friction.powMaxDifficulty}.`,
    warnings: services.config.friction.enabled ? [] : ['Fricción deshabilitada.'],
  };

  const backup = services.backups.status();
  const v5: VertexStatus = {
    id: 'V5',
    name: 'Resiliencia e Inmutabilidad',
    healthy: Boolean(backup.last && backup.compliant && backup.verification?.ok),
    detail: backup.last
      ? `Última copia ${backup.last.id}: ${backup.copies} copias, ${backup.verification?.errors ?? '?'} errores.`
      : 'Sin copias de seguridad registradas.',
    warnings: backup.last ? [] : ['No existe ninguna copia verificada (3-2-1-1-0).'],
  };

  const killState = services.killSwitch.getState();
  const v6: VertexStatus = {
    id: 'V6',
    name: 'Kill Switch',
    healthy: true,
    detail: `Nivel ${killState.level} (${killState.name}), activación fuera de banda disponible.`,
    warnings:
      killState.level > 0
        ? [`Sistema en nivel de corte ${killState.level}: ${killState.reason}.`]
        : [],
  };

  const vertices = [v1, v2, v3, v4, v5, v6];
  for (const vertex of vertices) {
    if (!vertex.healthy) {
      warnings.push(`${vertex.id} ${vertex.name}: cobertura insuficiente.`);
    }
  }

  return {
    generatedAt: services.clock(),
    killSwitchLevel: killState.level,
    killSwitchName: killState.name,
    balanced: vertices.every((vertex) => vertex.healthy),
    vertices,
    warnings,
  };
}
