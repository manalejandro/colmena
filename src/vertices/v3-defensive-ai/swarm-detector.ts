import { systemClock, type Clock } from '../../core/clock.js';

export type SwarmAction = 'ALLOW' | 'MONITOR' | 'FRICTION' | 'ISOLATE';

export interface SwarmEvent {
  ts: number;
  ip: string;
  subnet: string;
  asn: string;
  endpoint: string;
  uaHash: string;
  method?: string;
}

export interface SwarmMetrics {
  total: number;
  subnets: number;
  asns: number;
  userAgents: number;
  endpointEntropy: number;
  topEndpointShare: number;
  interArrivalCv: number;
  longSubnets: number;
  longAsns: number;
}

export interface SwarmAssessment {
  action: SwarmAction;
  riskScore: number;
  reasons: string[];
  metrics: SwarmMetrics;
}

export interface SwarmDetectorOptions {
  windowSeconds: number;
  longWindowSeconds: number;
  maxBurst: number;
  entropyThreshold: number;
  subnetThreshold: number;
  asnThreshold: number;
  clock?: Clock;
}

function entropy(counts: number[], total: number): number {
  if (total <= 0) return 0;
  let value = 0;
  for (const count of counts) {
    if (count <= 0) continue;
    const p = count / total;
    value -= p * Math.log2(p);
  }
  return value;
}

function coefficientOfVariation(timestamps: number[]): number {
  if (timestamps.length < 3) return Number.POSITIVE_INFINITY;
  const sorted = [...timestamps].sort((a, b) => a - b);
  const diffs: number[] = [];
  for (let i = 1; i < sorted.length; i += 1) {
    diffs.push(sorted[i]! - sorted[i - 1]!);
  }
  const mean = diffs.reduce((sum, value) => sum + value, 0) / diffs.length;
  if (mean <= 0) return 0;
  const variance =
    diffs.reduce((sum, value) => sum + (value - mean) ** 2, 0) / diffs.length;
  return Math.sqrt(variance) / mean;
}

/**
 * V3 - IA DEFENSIVA (POL-COL-03)
 *
 * Detector de enjambres: ventana deslizante con entropía de endpoints,
 * diversidad de subredes/ASN, sincronización de inter-arrival times y
 * correlación global en ventana larga para ataques "low-and-slow".
 */
export class SwarmDetector {
  private events: SwarmEvent[] = [];
  private longEvents: SwarmEvent[] = [];
  private lastAssessment: SwarmAssessment | undefined;

  constructor(private readonly options: SwarmDetectorOptions) {}

  private get clock(): Clock {
    return this.options.clock ?? systemClock;
  }

  private prune(now: number): void {
    const fastCutoff = now - this.options.windowSeconds * 1000;
    const longCutoff = now - this.options.longWindowSeconds * 1000;
    this.events = this.events.filter((event) => event.ts >= fastCutoff);
    this.longEvents = this.longEvents.filter((event) => event.ts >= longCutoff);
  }

  register(event: Omit<SwarmEvent, 'ts'> & { ts?: number }): SwarmAssessment {
    const now = event.ts ?? this.clock();
    const normalized: SwarmEvent = { ...event, ts: now };
    this.events.push(normalized);
    this.longEvents.push(normalized);
    this.prune(now);
    const assessment = this.assess(now);
    this.lastAssessment = assessment;
    return assessment;
  }

  assess(now = this.clock()): SwarmAssessment {
    this.prune(now);
    const metrics = this.computeMetrics();
    return this.decide(metrics);
  }

  private computeMetrics(): SwarmMetrics {
    const total = this.events.length;
    const endpointCounts = new Map<string, number>();
    const subnets = new Set<string>();
    const asns = new Set<string>();
    const userAgents = new Set<string>();

    for (const event of this.events) {
      endpointCounts.set(event.endpoint, (endpointCounts.get(event.endpoint) ?? 0) + 1);
      subnets.add(event.subnet);
      asns.add(event.asn);
      userAgents.add(event.uaHash);
    }

    const counts = [...endpointCounts.values()];
    const maxEndpoint = counts.length > 0 ? Math.max(...counts) : 0;

    const longSubnets = new Set(this.longEvents.map((event) => event.subnet));
    const longAsns = new Set(this.longEvents.map((event) => event.asn));

    return {
      total,
      subnets: subnets.size,
      asns: asns.size,
      userAgents: userAgents.size,
      endpointEntropy: entropy(counts, total),
      topEndpointShare: total > 0 ? maxEndpoint / total : 0,
      interArrivalCv: coefficientOfVariation(this.events.map((event) => event.ts)),
      longSubnets: longSubnets.size,
      longAsns: longAsns.size,
    };
  }

  private decide(metrics: SwarmMetrics): SwarmAssessment {
    const {
      total,
      subnets,
      asns,
      endpointEntropy,
      topEndpointShare,
      interArrivalCv,
      longSubnets,
      longAsns,
    } = metrics;
    const {
      maxBurst,
      entropyThreshold,
      subnetThreshold,
      asnThreshold,
    } = this.options;

    if (total === 0) {
      return { action: 'ALLOW', riskScore: 0, reasons: [], metrics };
    }

    const concentrated = endpointEntropy < entropyThreshold && topEndpointShare >= 0.4;

    if (total >= maxBurst && subnets >= subnetThreshold && concentrated) {
      return {
        action: 'ISOLATE',
        riskScore: 0.97,
        reasons: [
          `Patrón de enjambre: ${subnets} subredes concentradas en un endpoint (entropía ${endpointEntropy.toFixed(2)}).`,
        ],
        metrics,
      };
    }

    if (total >= maxBurst * 0.5 && asns >= asnThreshold && concentrated) {
      return {
        action: 'ISOLATE',
        riskScore: 0.93,
        reasons: [
          `Coordinación multi-ASN: ${asns} ASN distintos contra el mismo recurso.`,
        ],
        metrics,
      };
    }

    if (longAsns >= asnThreshold && longSubnets >= subnetThreshold && concentrated) {
      return {
        action: 'FRICTION',
        riskScore: 0.86,
        reasons: [
          `Ataque distribuido low-and-slow: ${longSubnets} subredes / ${longAsns} ASN en ventana larga.`,
        ],
        metrics,
      };
    }

    if (total >= maxBurst * 0.5 && interArrivalCv < 0.12) {
      return {
        action: 'FRICTION',
        riskScore: 0.82,
        reasons: [
          `Sincronización de máquina: coeficiente de variación ${interArrivalCv.toFixed(3)} (< 0.12).`,
        ],
        metrics,
      };
    }

    if (total >= maxBurst && subnets >= 3) {
      return {
        action: 'FRICTION',
        riskScore: 0.74,
        reasons: [
          `Ráfaga distribuida: ${total} peticiones desde ${subnets} subredes.`,
        ],
        metrics,
      };
    }

    if (total >= maxBurst * 2) {
      return {
        action: 'FRICTION',
        riskScore: 0.66,
        reasons: [`Ráfaga de origen único: ${total} peticiones en ventana.`],
        metrics,
      };
    }

    if (longSubnets >= subnetThreshold && concentrated && total >= 10) {
      return {
        action: 'FRICTION',
        riskScore: 0.7,
        reasons: [
          `Enumeración distribuida: ${longSubnets} subredes sobre un recurso concreto.`,
        ],
        metrics,
      };
    }

    if (total >= maxBurst * 0.5) {
      return {
        action: 'MONITOR',
        riskScore: 0.4,
        reasons: [`Volumen elevado: ${total} peticiones (umbral ${maxBurst}).`],
        metrics,
      };
    }

    return {
      action: 'ALLOW',
      riskScore: 0.1,
      reasons: [],
      metrics,
    };
  }

  get last(): SwarmAssessment | undefined {
    return this.lastAssessment;
  }

  snapshot(): { events: number; longEvents: number; last?: SwarmAssessment } {
    return {
      events: this.events.length,
      longEvents: this.longEvents.length,
      ...(this.lastAssessment ? { last: this.lastAssessment } : {}),
    };
  }

  reset(): void {
    this.events = [];
    this.longEvents = [];
    this.lastAssessment = undefined;
  }
}
