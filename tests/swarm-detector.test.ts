import { describe, expect, it } from 'vitest';
import { SwarmDetector } from '../src/vertices/v3-defensive-ai/swarm-detector.js';

function build(overrides: Partial<ConstructorParameters<typeof SwarmDetector>[0]> = {}) {
  return new SwarmDetector({
    windowSeconds: 10,
    longWindowSeconds: 120,
    maxBurst: 50,
    entropyThreshold: 1.2,
    subnetThreshold: 15,
    asnThreshold: 6,
    ...overrides,
  });
}

const ENDPOINT = 'GET /api/v1/public/stats';

describe('V3 SwarmDetector', () => {
  it('permite tráfico normal de baja intensidad', () => {
    const detector = build();
    let assessment = detector.assess(0);
    for (let index = 0; index < 5; index += 1) {
      assessment = detector.register({
        ts: index * 1_000,
        ip: `10.0.0.${index + 1}`,
        subnet: '10.0.0.0/24',
        asn: 'AS-100',
        endpoint: ENDPOINT,
        uaHash: 'ua',
      });
    }
    expect(assessment.action).toBe('ALLOW');
    expect(assessment.riskScore).toBeLessThan(0.5);
  });

  it('detecta un enjambre coordinado multi-subred y ordena aislar', () => {
    const detector = build();
    let assessment = detector.assess(0);
    for (let index = 0; index < 60; index += 1) {
      const subnet = index % 20;
      assessment = detector.register({
        ts: index * 10,
        ip: `10.0.${subnet}.${(index % 200) + 1}`,
        subnet: `10.0.${subnet}.0/24`,
        asn: `AS-${1000 + subnet}`,
        endpoint: ENDPOINT,
        uaHash: `ua-${index % 3}`,
      });
    }
    expect(assessment.action).toBe('ISOLATE');
    expect(assessment.riskScore).toBeGreaterThan(0.9);
    expect(assessment.reasons[0]).toMatch(/enjambre|multi-ASN/i);
    expect(assessment.metrics.subnets).toBe(20);
  });

  it('detecta sincronización de máquina por inter-arrival times', () => {
    const detector = build();
    let assessment = detector.assess(0);
    for (let index = 0; index < 40; index += 1) {
      assessment = detector.register({
        ts: index,
        ip: '10.0.0.5',
        subnet: '10.0.0.0/24',
        asn: 'AS-100',
        endpoint: ENDPOINT,
        uaHash: 'ua',
      });
    }
    expect(assessment.action).toBe('FRICTION');
    expect(assessment.metrics.interArrivalCv).toBeLessThan(0.12);
  });

  it('detecta ataques low-and-slow en la ventana larga', () => {
    const detector = build();
    let assessment = detector.assess(0);
    for (let index = 0; index < 30; index += 1) {
      const subnet = index % 20;
      assessment = detector.register({
        ts: index * 2_000,
        ip: `10.9.${subnet}.1`,
        subnet: `10.9.${subnet}.0/24`,
        asn: `AS-${2000 + subnet}`,
        endpoint: ENDPOINT,
        uaHash: 'ua-slow',
      });
    }
    expect(['FRICTION', 'ISOLATE']).toContain(assessment.action);
    expect(assessment.metrics.longSubnets).toBeGreaterThanOrEqual(15);
    expect(assessment.metrics.longAsns).toBeGreaterThanOrEqual(6);
  });

  it('olvida eventos fuera de la ventana', () => {
    const detector = build({ windowSeconds: 5 });
    detector.register({
      ts: 0,
      ip: '10.0.0.1',
      subnet: '10.0.0.0/24',
      asn: 'AS-1',
      endpoint: ENDPOINT,
      uaHash: 'ua',
    });
    const assessment = detector.assess(10_000);
    expect(assessment.metrics.total).toBe(0);
    expect(assessment.action).toBe('ALLOW');
  });
});
