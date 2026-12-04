import { beforeAll, describe, expect, it } from 'vitest';

import { type Created, installTenantsMocks, ofType, settle, TYPES } from './tenants.fixtures';

/**
 * The tenants program with `gwt1Enabled` on: gw-t1, the storage gateway's host, as a
 * private-only server on the tenants network with its spool volume. A separate file from
 * `tenants.test.ts` because the program reads its config once, at import.
 * `tenants.gwt1.spool.test.ts` covers the spool size parameter.
 */

let created: Created[] = [];
let plan: typeof import('@branchleft/hetzner-host');

beforeAll(async () => {
  created = installTenantsMocks({
    config: { 'branchleft-hetzner-tenants:gwt1Enabled': 'true' },
  });
  await import('./tenants.js');
  plan = await import('@branchleft/hetzner-host');
  await settle();
});

const gw = () => ofType(created, TYPES.server).find((server) => server.inputs.name === 'gw-t1');
const gwFirewall = () =>
  ofType(created, TYPES.firewall).find((resource) => resource.inputs.name === 'gw-t1');

type PublicNets = { ipv4Enabled: boolean; ipv6Enabled: boolean };
type FirewallRule = { direction: string; protocol: string; port?: string; sourceIps: string[] };

describe('tenants program with gw-t1 enabled', () => {
  it('creates gw-t1 as the ruled type, in the estate location, on the estate image', () => {
    expect(gw(), 'a server named gw-t1').toBeDefined();
    expect(gw()?.inputs.serverType).toBe('cx23');
    expect(gw()?.inputs.location).toBe('nbg1');
    expect(gw()?.inputs.image).toBe('debian-13');
  });

  it('labels it a gateway host', () => {
    expect(gw()?.inputs.labels).toMatchObject({ role: 'gateway', env: 'production' });
  });

  it('gives gw-t1 no public address of its own', () => {
    expect(ofType(created, TYPES.primaryIp).map((ip) => ip.inputs.name)).not.toContain(
      'gw-t1-ipv4'
    );
    expect(ofType(created, TYPES.primaryIp).map((ip) => ip.inputs.name)).not.toContain(
      'gw-t1-ipv6'
    );
    const publicNets = gw()?.inputs.publicNets as PublicNets[] | undefined;
    expect(publicNets?.[0]?.ipv4Enabled).toBe(false);
    expect(publicNets?.[0]?.ipv6Enabled).toBe(false);
  });

  it('gives gw-t1 a firewall with only the SSH and ICMP inbound rules', () => {
    const rules = gwFirewall()?.inputs.rules as FirewallRule[] | undefined;
    expect(rules?.map((rule) => rule.protocol)).toEqual(['tcp', 'icmp']);
    expect(rules?.[0]?.port).toBe('22');
  });

  // The firewall sabotage test. The same function that passes the declared host is given
  // a widened copy of it, and has to name each way a public listener or address could
  // arrive; the declared values are checked again after, so red then green is in one run.
  describe('firewall sabotage: a public listener or address', () => {
    const declared = () => ({
      rules: (gwFirewall()?.inputs.rules ?? []) as FirewallRule[],
      publicNets: gw()?.inputs.publicNets as PublicNets[] | undefined,
      primaryIps: ofType(created, TYPES.primaryIp)
        .map((ip) => String(ip.inputs.name))
        .filter((name) => name.startsWith('gw-t1')),
    });
    const check = (view: ReturnType<typeof declared>) =>
      plan.privateOnlyViolations(view.rules as never, view.publicNets, view.primaryIps);

    it('is green as declared', () => {
      expect(check(declared())).toEqual([]);
    });

    it('is red when the gateway port is allowed to the public, and green when it is restored', () => {
      const view = declared();
      const opened = {
        ...view,
        rules: [
          ...view.rules,
          { direction: 'in', protocol: 'tcp', port: '8443', sourceIps: ['0.0.0.0/0', '::/0'] },
        ],
      };
      expect(check(opened)).toEqual([
        'tcp/8443 is allowed inbound: a private-only host publishes nothing',
      ]);
      expect(check(view)).toEqual([]);
    });

    it('is red when the admin port is allowed, from one address as from all', () => {
      const view = declared();
      const opened = {
        ...view,
        rules: [
          ...view.rules,
          { direction: 'in', protocol: 'tcp', port: '8444', sourceIps: ['198.51.100.9/32'] },
        ],
      };
      expect(check(opened)).not.toEqual([]);
      expect(check(view)).toEqual([]);
    });

    it('is red when a public address is given to the server, and green when it is removed', () => {
      const view = declared();
      const addressed = { ...view, publicNets: [{ ipv4Enabled: true, ipv6Enabled: true }] };
      expect(check(addressed)).toEqual([
        'the server has a public IPv4 interface',
        'the server has a public IPv6 interface',
      ]);
      const withIp = { ...view, primaryIps: ['gw-t1-ipv4'] };
      expect(check(withIp)).toEqual(['a primary IP is declared for the host: gw-t1-ipv4']);
      expect(check(view)).toEqual([]);
    });
  });

  it('attaches gw-t1 inline to the tenants network at its reserved address', () => {
    const networks = gw()?.inputs.networks as { ip: string; aliasIps: unknown[] }[] | undefined;
    expect(networks).toHaveLength(1);
    expect(networks?.[0]?.ip).toBe(plan.TENANTS_RESERVED_HOST_IPS.gwT1);
    expect(networks?.[0]?.aliasIps).toEqual([]);
    expect(Object.values(plan.TENANTS_HOST_IPS)).not.toContain(plan.TENANTS_RESERVED_HOST_IPS.gwT1);
  });

  it('protects gw-t1 against deletion and rebuild, with Hetzner backups off', () => {
    expect(gw()?.inputs.deleteProtection).toBe(true);
    expect(gw()?.inputs.rebuildProtection).toBe(true);
    expect(gw()?.inputs.backups).toBe(false);
  });

  it('creates gw-t1 only after the default route exists, so its first boot has a path out', () => {
    const route = created.findIndex((resource) => resource.type === TYPES.route);
    const server = created.findIndex((resource) => resource === gw());
    expect(route).toBeGreaterThanOrEqual(0);
    expect(server).toBeGreaterThan(route);
  });

  it('declares one volume, the spool, of 50 GB by default, attached without an automount', () => {
    const volumes = ofType(created, TYPES.volume);
    expect(volumes.map((volume) => volume.inputs.name)).toEqual(['gw-t1-spool']);
    expect(volumes[0]?.inputs.size).toBe(50);
    expect(volumes[0]?.inputs.location).toBe('nbg1');
    expect(volumes[0]?.inputs.deleteProtection).toBe(true);
    const attachments = ofType(created, TYPES.volumeAttachment);
    expect(attachments).toHaveLength(1);
    expect(attachments[0]?.inputs.automount).toBe(false);
  });

  it('declares exactly gw-t1 and edge-t, and nothing for db-t1 or app-t1 while they are off', () => {
    const names = ofType(created, TYPES.server).map((server) => server.inputs.name);
    expect(names.sort()).toEqual(['edge-t', 'gw-t1']);
  });
});
