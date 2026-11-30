import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { FakeClock } from '../src/core/clock.js';
import { QuarantineRegistry } from '../src/vertices/v1-isolation/quarantine-registry.js';
import { KillSwitch } from '../src/vertices/v6-kill-switch/kill-switch.js';

function build() {
  const dir = mkdtempSync(join(tmpdir(), 'colmena-kill-'));
  const clock = new FakeClock();
  const quarantine = new QuarantineRegistry(clock);
  const stateFile = join(dir, 'killswitch.json');
  const triggerFile = join(dir, 'killswitch.trigger');
  const events: string[] = [];
  const killSwitch = new KillSwitch({
    stateFile,
    quarantine,
    clock,
    onChange: (state) => events.push(`change:${state.level}`),
    onLevel2: () => events.push('level2'),
  });
  killSwitch.init();
  return { dir, clock, quarantine, stateFile, triggerFile, events, killSwitch };
}

describe('V6 KillSwitch', () => {
  it('arranca operativo y permite tráfico normal', () => {
    const { killSwitch } = build();
    const state = killSwitch.getState();
    expect(state.level).toBe(0);
    expect(state.name).toBe('OPERATIVO');
    expect(
      killSwitch.checkRequest({ method: 'POST', path: '/api/v1/core/transactions', zone: 'dmz' })
        .allowed,
    ).toBe(true);
  });

  it('L1 pone en cuarentena los objetivos indicados', () => {
    const { killSwitch, quarantine } = build();
    killSwitch.activate(1, {
      reason: 'agente comprometido',
      actor: 'operador',
      targets: ['10.0.0.7', 'AS-666'],
    });
    expect(killSwitch.getState().level).toBe(1);
    expect(quarantine.has('10.0.0.7')).toBe(true);
    expect(quarantine.has('AS-666')).toBe(true);
    expect(quarantine.get('10.0.0.7')?.source).toBe('killswitch');

    killSwitch.deactivate('operador');
    expect(quarantine.has('10.0.0.7')).toBe(false);
    expect(killSwitch.getState().level).toBe(0);
  });

  it('L2 pasa a solo lectura y dispara la rotación de claves', () => {
    const { killSwitch, events } = build();
    killSwitch.activate(2, { reason: 'anomalía grave', actor: 'operador' });
    expect(events).toContain('level2');
    expect(killSwitch.getState().staticMode).toBe(true);

    const read = killSwitch.checkRequest({
      method: 'GET',
      path: '/api/v1/core/transactions',
      zone: 'dmz',
    });
    expect(read.allowed).toBe(true);

    const write = killSwitch.checkRequest({
      method: 'POST',
      path: '/api/v1/core/transactions',
      zone: 'dmz',
    });
    expect(write.allowed).toBe(false);
    expect(write.status).toBe(503);
    expect(write.reason).toContain('MODO_ESTATICO');
  });

  it('L3 activa airgap lógico y solo deja operatividad interna', () => {
    const { killSwitch } = build();
    killSwitch.activate(3, { reason: 'ataque en curso', actor: 'operador' });
    expect(killSwitch.getState().airgap).toBe(true);

    expect(
      killSwitch.checkRequest({ method: 'GET', path: '/api/v1/public/stats', zone: 'public' })
        .allowed,
    ).toBe(false);
    expect(killSwitch.checkRequest({ method: 'GET', path: '/healthz', zone: 'public' }).allowed).toBe(
      true,
    );
    expect(
      killSwitch.checkRequest({ method: 'GET', path: '/admin/status', zone: 'admin' }).allowed,
    ).toBe(true);
  });

  it('persiste el estado y lo recupera tras reiniciar', () => {
    const { killSwitch, stateFile, clock, quarantine } = build();
    killSwitch.activate(2, { reason: 'persistencia', actor: 'operador' });

    const stored = JSON.parse(readFileSync(stateFile, 'utf8')) as { level: number };
    expect(stored.level).toBe(2);

    const revived = new KillSwitch({ stateFile, quarantine, clock });
    revived.init();
    expect(revived.getState().level).toBe(2);
    expect(revived.getState().reason).toBe('persistencia');
  });

  it('aplica un trigger fuera de banda desde fichero y lo consume', () => {
    const { killSwitch, triggerFile } = build();
    writeFileSync(
      triggerFile,
      JSON.stringify({ level: 3, reason: 'orden del CISO', actor: 'host-operator' }),
    );

    const state = killSwitch.pollTriggerFile(triggerFile);
    expect(state?.level).toBe(3);
    expect(state?.actor).toBe('host-operator');
    expect(killSwitch.pollTriggerFile(triggerFile)).toBeUndefined();
  });

  it('rechaza niveles inválidos', () => {
    const { killSwitch } = build();
    expect(() =>
      killSwitch.activate(4 as unknown as 1, { reason: 'x', actor: 'x' }),
    ).toThrow(/Nivel de Kill Switch inválido/);
  });
});
