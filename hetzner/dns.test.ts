import * as fs from 'node:fs';
import * as path from 'node:path';

import * as pulumi from '@pulumi/pulumi';
import { beforeAll, describe, expect, it } from 'vitest';

import {
  DEMO_DNS_TOKEN_VARIABLE,
  rrsetImportId,
  rrsetResourceName,
  zoneImportId,
  ZONE_FILES,
} from './dnsZone';

/** See dns.test.comments.md, block 1. */

const zoneFiles = ZONE_FILES.map((zoneFile) => ({
  ...zoneFile,
  data: JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', zoneFile.file), 'utf8')) as {
    zone: string;
    rrsets: { name: string; type: string; ttl: number; values: string[]; new?: boolean }[];
  },
}));

const DEMO_ZONE = 'trypublicpress.co.uk';
const DEMO_TOKEN = 'test-demo-dns-token';

interface Registered {
  type: string;
  name: string;
  id?: string;
  provider?: string;
  inputs: Record<string, unknown>;
}

function resolvedProtect(resource: pulumi.Resource): boolean | undefined {
  return (resource as unknown as { readonly __protect?: boolean }).__protect;
}

function output<T>(value: pulumi.Output<T>): Promise<T> {
  return new Promise((resolve) => value.apply(resolve));
}

const byKey = (a: { name: unknown; type: unknown }, b: { name: unknown; type: unknown }) =>
  `${a.name}/${a.type}`.localeCompare(`${b.name}/${b.type}`);

describe('dns.ts, as Pulumi resolves it', () => {
  const registered: Registered[] = [];
  let program: typeof import('./dns.js');

  const rrsetsOf = (zone: string) =>
    registered
      .filter((r) => r.type === 'hcloud:index/zoneRrset:ZoneRrset' && r.inputs.zone === zone)
      .map((r) => ({
        name: r.inputs.name,
        type: r.inputs.type,
        ttl: r.inputs.ttl,
        values: (r.inputs.records as { value: string }[]).map((record) => record.value),
      }));

  beforeAll(async () => {
    process.env[DEMO_DNS_TOKEN_VARIABLE] = DEMO_TOKEN;
    pulumi.runtime.setMocks(
      {
        newResource(args: pulumi.runtime.MockResourceArgs) {
          registered.push({
            type: args.type,
            name: args.name,
            id: args.id,
            provider: args.provider,
            inputs: args.inputs,
          });
          return { id: args.id ?? `${args.name}-id`, state: args.inputs };
        },
        call(args: pulumi.runtime.MockCallArgs) {
          if (args.token === 'hcloud:index/getServers:getServers') return { servers: [] };
          if (args.token === 'hcloud:index/getFirewalls:getFirewalls') {
            // Each project's token sees its own marker and nobody else's.
            const own = args.provider?.includes('demo-dns')
              ? 'project-marker-demo-dns'
              : 'project-marker-dns';
            return { firewalls: [{ name: own }] };
          }
          return {};
        },
      },
      'branchleft-hetzner-dns',
      'test',
      false
    );
    program = await import('./dns.js');
    await output(program.dnsOnlyProjectVerified);
    await Promise.all(
      program.zones.flatMap((z) => [z.zone, ...z.rrsets].map((r) => output(r.urn)))
    );
  });

  it('builds one zone per zone file, in order', () => {
    expect(program.zones.map((z) => z.name)).toEqual([
      'branchleft.co.uk',
      'publicpress.co.uk',
      DEMO_ZONE,
    ]);
  });

  it('creates each zone as a primary zone, protected in Pulumi and, once adopted, at Hetzner', () => {
    const zones = registered.filter((r) => r.type === 'hcloud:index/zone:Zone');
    expect(zones.map((z) => z.name).sort()).toEqual(
      ['branchleft-co-uk', 'publicpress-co-uk', 'trypublicpress-co-uk'].sort()
    );
    for (const zone of zones) expect(zone.inputs).toMatchObject({ mode: 'primary' });
    for (const zone of zones.filter((z) => z.name !== 'trypublicpress-co-uk')) {
      expect(zone.inputs).toMatchObject({ deleteProtection: true });
    }
    // The zone was made by hand with Hetzner's protection off, and an import
    // that declared otherwise would stop on the difference.
    expect(zones.find((z) => z.name === 'trypublicpress-co-uk')?.inputs).toMatchObject({
      deleteProtection: false,
    });
    for (const built of program.zones) expect(resolvedProtect(built.zone)).toBe(true);
  });

  it('creates exactly one rrset per zone-file entry, values intact, in each zone', () => {
    for (const { data } of zoneFiles) {
      const expected = data.rrsets.map((r) => ({
        name: r.name,
        type: r.type,
        ttl: r.ttl,
        values: r.values,
      }));
      expect(rrsetsOf(data.zone).sort(byKey)).toEqual(expected.sort(byKey));
    }
  });

  it('points every rrset at its own zone and at no other', () => {
    const rrsets = registered.filter((r) => r.type === 'hcloud:index/zoneRrset:ZoneRrset');
    const total = zoneFiles.reduce((sum, { data }) => sum + data.rrsets.length, 0);
    expect(rrsets).toHaveLength(total);
    expect(new Set(rrsets.map((r) => r.inputs.zone))).toEqual(
      new Set(['branchleft.co.uk', 'publicpress.co.uk', DEMO_ZONE])
    );
  });

  it("keeps branchleft.co.uk's resource names byte for byte, and prefixes every later zone's", () => {
    // Registration order is not file order (the mock resolves asynchronously).
    const names = (zone: string) =>
      registered
        .filter((r) => r.type === 'hcloud:index/zoneRrset:ZoneRrset' && r.inputs.zone === zone)
        .map((r) => r.name)
        .sort();
    const [first, second, third] = zoneFiles;
    expect(names('branchleft.co.uk')).toEqual(
      first.data.rrsets.map((r) => rrsetResourceName(r, undefined)).sort()
    );
    expect(names('branchleft.co.uk')).toContain('apex-mx');
    expect(names('publicpress.co.uk')).toEqual(
      second.data.rrsets.map((r) => rrsetResourceName(r, 'publicpress-co-uk')).sort()
    );
    for (const name of names('publicpress.co.uk')) expect(name).toMatch(/^publicpress-co-uk-/);
    expect(names(DEMO_ZONE)).toEqual(
      third.data.rrsets.map((r) => rrsetResourceName(r, 'trypublicpress-co-uk')).sort()
    );
    for (const name of names(DEMO_ZONE)) expect(name).toMatch(/^trypublicpress-co-uk-/);
  });

  it('declares the publicpress wildcard and the sites records as new record sets, and imports none of them', () => {
    const publicpress = rrsetsOf('publicpress.co.uk');
    const wildcard = publicpress.filter((r) => r.name === '*.sites');
    expect(wildcard).toEqual([
      { name: '*.sites', type: 'A', ttl: 3600, values: ['94.130.108.53'] },
      {
        name: '*.sites',
        type: 'TXT',
        ttl: 3600,
        values: ['"v=DMARC1; p=none; adkim=r; aspf=s"'],
      },
    ]);
    const created = registered.filter(
      (r) => r.type === 'hcloud:index/zoneRrset:ZoneRrset' && r.inputs.zone === 'publicpress.co.uk'
    );
    expect(created.length).toBe(publicpress.length);
    expect(created.filter((r) => r.name === 'publicpress-co-uk-*.sites-a').length).toBe(1);
    for (const r of created) {
      expect(r.id).not.toBe(
        rrsetImportId('publicpress.co.uk', {
          name: String(r.inputs.name),
          type: String(r.inputs.type),
        })
      );
    }
  });

  it('leaves rrsets unprotected, so removing one from a zone file can delete it', () => {
    expect(program.zones.length).toBeGreaterThan(0);
    // Every rrset except exactly these, which are created as new and protected on purpose.
    const deliberatelyProtected = [`${DEMO_ZONE}/*/A`];
    const found: string[] = [];
    zoneFiles.forEach((file, z) => {
      const built = program.zones[z];
      expect(built.rrsets.length).toBeGreaterThan(0);
      file.data.rrsets.forEach((rrset, index) => {
        const id = rrsetImportId(file.data.zone, rrset);
        if (deliberatelyProtected.includes(id)) {
          found.push(id);
          expect(resolvedProtect(built.rrsets[index])).toBe(true);
        } else {
          expect(resolvedProtect(built.rrsets[index])).not.toBe(true);
        }
      });
    });
    expect(found).toEqual(deliberatelyProtected);
  });

  describe('a record listed as new in an adopted zone', () => {
    const created = () => {
      const demo = zoneFiles.find((z) => z.data.zone === DEMO_ZONE);
      return (demo?.data.rrsets ?? []).filter((r) => r.new);
    };

    it('is created, not imported: its resource has no import ID', () => {
      expect(created().length).toBeGreaterThan(0);
      for (const rrset of created()) {
        const resource = registered.find(
          (r) =>
            r.type === 'hcloud:index/zoneRrset:ZoneRrset' &&
            r.inputs.zone === DEMO_ZONE &&
            r.inputs.name === rrset.name &&
            r.inputs.type === rrset.type
        );
        expect(resource).toBeDefined();
        expect(resource?.id).not.toBe(rrsetImportId(DEMO_ZONE, rrset));
      }
    });

    it('is protected in Pulumi, so the program can never replace or delete it', () => {
      const demoIndex = zoneFiles.findIndex((z) => z.data.zone === DEMO_ZONE);
      const demo = zoneFiles[demoIndex];
      const built = program.zones.find((z) => z.name === DEMO_ZONE);
      expect(built).toBeDefined();
      expect(demo.data.rrsets.some((r) => r.new)).toBe(true);
      demo.data.rrsets.forEach((rrset, index) => {
        if (rrset.new) expect(resolvedProtect(built!.rrsets[index])).toBe(true);
      });
    });
  });

  describe('the demo zone, adopted from the Hetzner Console', () => {
    it('imports the zone by its name and creates nothing new', () => {
      const [zone] = registered.filter(
        (r) => r.type === 'hcloud:index/zone:Zone' && r.name === 'trypublicpress-co-uk'
      );
      expect(zone.id).toBe(zoneImportId(DEMO_ZONE));
      expect(zone.id).toBe(DEMO_ZONE);
    });

    it('imports every rrset not listed as new by <zone>/<owner>/<type>, none of them without an ID', () => {
      const rrsets = registered.filter(
        (r) => r.type === 'hcloud:index/zoneRrset:ZoneRrset' && r.inputs.zone === DEMO_ZONE
      );
      const demo = zoneFiles.find((z) => z.data.zone === DEMO_ZONE);
      const imported = (demo?.data.rrsets ?? []).filter((r) => !r.new);
      expect(rrsets.length).toBe(demo?.data.rrsets.length);
      expect(
        rrsets
          .filter((r) => r.id !== undefined && r.id.includes('/'))
          .map((r) => r.id)
          .sort()
      ).toEqual(imported.map((r) => rrsetImportId(DEMO_ZONE, r)).sort());
      for (const r of rrsets.filter((rr) =>
        imported.some((i) => i.name === rr.inputs.name && i.type === rr.inputs.type)
      )) {
        expect(r.id).toBe(
          rrsetImportId(DEMO_ZONE, { name: String(r.inputs.name), type: String(r.inputs.type) })
        );
      }
    });

    it('imports nothing outside the demo zone: the company zones are still created from their files', () => {
      const imported = registered.filter(
        (r) => Boolean(r.id) && r.type.startsWith('hcloud:index/zone')
      );
      expect(imported.length).toBeGreaterThan(0);
      for (const r of imported) expect(String(r.inputs.zone ?? r.inputs.name)).toBe(DEMO_ZONE);
    });

    it('reaches the zone through its own provider, holding the demo token, and no other zone does', () => {
      const [provider] = registered.filter((r) => r.type === 'pulumi:providers:hcloud');
      expect(provider.name).toBe('demo-dns');
      // A secret reaches the engine wrapped, so the token is never in plain state.
      expect(provider.inputs.token).toMatchObject({ value: DEMO_TOKEN });
      for (const r of registered.filter((x) => x.type.startsWith('hcloud:index/zone'))) {
        const demo = String(r.inputs.zone ?? r.inputs.name) === DEMO_ZONE;
        expect(Boolean(r.provider?.includes('::demo-dns::'))).toBe(demo);
      }
    });
  });
});
