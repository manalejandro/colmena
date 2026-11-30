import { describe, expect, it } from 'vitest';
import { IsolationManager } from '../src/vertices/v1-isolation/isolation-manager.js';
import { QuarantineRegistry } from '../src/vertices/v1-isolation/quarantine-registry.js';

describe('V1 IsolationManager', () => {
  it('impide el salto directo de la zona pública al núcleo', () => {
    const manager = new IsolationManager(new QuarantineRegistry());
    const decision = manager.canCommunicate({ from: 'public', to: 'core' });
    expect(decision.allowed).toBe(false);
    expect(decision.rule).toBe('default-deny');
  });

  it('permite DMZ -> núcleo solo a través del proxy de inspección en 8443', () => {
    const manager = new IsolationManager(new QuarantineRegistry());
    expect(
      manager.canCommunicate({
        from: 'dmz',
        to: 'core',
        via: 'proxy-inspeccion',
        port: 8443,
      }).allowed,
    ).toBe(true);

    expect(
      manager.canCommunicate({ from: 'dmz', to: 'core', via: 'proxy-inspeccion' }).allowed,
    ).toBe(false);

    expect(manager.canCommunicate({ from: 'dmz', to: 'core' }).allowed).toBe(false);
  });

  it('deniega cualquier flujo hacia un objetivo en cuarentena', () => {
    const quarantine = new QuarantineRegistry();
    const manager = new IsolationManager(quarantine);
    quarantine.add('api-gateway', { reason: 'prueba', source: 'admin' });
    const decision = manager.canCommunicate({
      from: 'dmz',
      to: 'core',
      via: 'proxy-inspeccion',
      port: 8443,
      target: 'api-gateway',
    });
    expect(decision.allowed).toBe(false);
    expect(decision.rule).toBe('quarantine');
  });

  it('crea sandboxes con egress denegado por defecto', () => {
    const manager = new IsolationManager(new QuarantineRegistry());
    const sandbox = manager.registerSandbox({ name: 'código-no-confiable' });
    expect(sandbox.networkEnabled).toBe(false);
    expect(manager.checkEgress(sandbox.id, 'example.com').allowed).toBe(false);

    const open = manager.registerSandbox({
      name: 'con-allowlist',
      networkEnabled: true,
      egressAllowlist: ['api.interna'],
    });
    expect(manager.checkEgress(open.id, 'api.interna').allowed).toBe(true);
    expect(manager.checkEgress(open.id, 'example.com').allowed).toBe(false);
  });
});
