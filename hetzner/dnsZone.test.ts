import * as fs from 'node:fs';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  assertDnsOnlyProject,
  checkDnsOnlyProject,
  checkDnsProject,
  demoDnsToken,
  rrsetImportId,
  rrsetResourceName,
  type RrsetSpec,
  validateZone,
  zoneImportId,
  ZONE_FILES,
} from './dnsZone';

const zoneFile = JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', 'zone.json'), 'utf8'));

function zoneWith(...rrsets: RrsetSpec[]) {
  return { zone: 'example.test', rrsets };
}

const rr = (name: string, type: string, values: string[], ttl = 3600): RrsetSpec => ({
  name,
  type,
  ttl,
  values,
});

describe('the checked-in zone', () => {
  const spec = validateZone(zoneFile);
  const find = (name: string, type: string) =>
    spec.rrsets.find((r) => r.name === name && r.type === type)?.values ?? [];

  it('validates', () => {
    expect(spec.zone).toBe('branchleft.co.uk');
    expect(spec.rrsets.length).toBeGreaterThan(0);
  });

  it('carries the mail records, so the move cannot silently drop mail', () => {
    expect(find('@', 'MX')).toEqual(['10 mx1.branchleft.co.uk.']);
    expect(find('@', 'TXT').some((v) => v.startsWith('"v=spf1 '))).toBe(true);
    expect(find('_dmarc', 'TXT').some((v) => v.startsWith('"v=DMARC1;'))).toBe(true);
    expect(find('mx1', 'A')).toEqual(['167.233.252.240']);
    expect(find('mx1', 'AAAA')).toEqual(['2a01:4f8:1c18:866::1']);
    for (const selector of ['v1-ed25519-20260811._domainkey', 'v1-rsa-20260811._domainkey']) {
      expect(find(selector, 'TXT')[0]).toMatch(/^"v=DKIM1; /);
    }
  });

  it('lets mx1 receive and send for the blog subdomain, and nothing else send as it', () => {
    expect(find('blog', 'MX')).toEqual(['10 mx1.branchleft.co.uk.']);
    const [mx1v4] = find('mx1', 'A');
    const [mx1v6] = find('mx1', 'AAAA');
    expect(find('blog', 'TXT')).toEqual([`"v=spf1 ip4:${mx1v4} ip6:${mx1v6} -all"`]);
  });

  it('gives every rrset a distinct resource name', () => {
    const names = spec.rrsets.map((r) => rrsetResourceName(r));
    expect(new Set(names).size).toBe(names.length);
  });
});

describe('validateZone', () => {
  it('accepts a well-formed zone and returns its rrsets', () => {
    const spec = validateZone(
      zoneWith(
        rr('@', 'A', ['192.0.2.1']),
        rr('@', 'MX', ['10 mx1.example.test.']),
        rr('@', 'TXT', ['"v=spf1 -all"', '"a" "b"']),
        rr('_sip._tcp', 'SRV', ['0 5 5060 sip.example.test.']),
        rr('*.sites', 'A', ['192.0.2.2']),
        rr('www', 'CNAME', ['example.test.'])
      )
    );
    expect(spec.rrsets).toHaveLength(6);
  });

  it('rejects a file with no zone or no rrsets', () => {
    expect(() => validateZone({ rrsets: [] })).toThrow('needs a `zone`');
    expect(() => validateZone({ zone: 'x' })).toThrow('needs a `zone`');
    expect(() => validateZone(null)).toThrow('needs a `zone`');
  });

  it.each([
    [
      'a duplicate rrset',
      [rr('@', 'A', ['192.0.2.1']), rr('@', 'A', ['192.0.2.2'])],
      'appears twice',
    ],
    ['the apex NS', [rr('@', 'NS', ['ns1.example.'])], 'owns the apex NS'],
    ['the apex SOA', [rr('@', 'SOA', ['x'])], 'type not supported'],
    ['an unsupported type', [rr('@', 'SPF', ['"v=spf1"'])], 'type not supported'],
    ['a short ttl', [rr('@', 'A', ['192.0.2.1'], 30)], 'ttl must be'],
    ['a fractional ttl', [rr('@', 'A', ['192.0.2.1'], 60.5)], 'ttl must be'],
    ['no values', [rr('@', 'A', [])], 'no values'],
    ['a repeated value', [rr('@', 'A', ['192.0.2.1', '192.0.2.1'])], 'a value appears twice'],
    ['an absolute owner', [rr('www.example.test.', 'A', ['192.0.2.1'])], 'not a relative owner'],
    ['an upper-case owner', [rr('WWW', 'A', ['192.0.2.1'])], 'not a relative owner'],
    ['unquoted TXT', [rr('@', 'TXT', ['v=spf1 -all'])], 'quoted strings'],
    ['an over-long TXT string', [rr('@', 'TXT', [`"${'x'.repeat(256)}"`])], 'longer than 255'],
    ['a relative MX target', [rr('@', 'MX', ['10 mx1'])], 'must be absolute'],
    ['an MX with no target', [rr('@', 'MX', ['10'])], '(missing) must be absolute'],
    ['a relative CNAME target', [rr('www', 'CNAME', ['example.test'])], 'must be absolute'],
    ['a relative SRV target', [rr('_x._tcp', 'SRV', ['0 5 1 host'])], 'must be absolute'],
    [
      'a CNAME beside other data',
      [rr('www', 'CNAME', ['a.test.']), rr('www', 'TXT', ['"x"'])],
      'cannot share its name with TXT',
    ],
    ['a CNAME at the apex', [rr('@', 'CNAME', ['a.test.'])], 'cannot sit at the zone apex'],
  ])('rejects %s', (_label, rrsets, message) => {
    expect(() => validateZone(zoneWith(...rrsets))).toThrow(message);
  });

  it('counts an escaped TXT character once', () => {
    const value = `"${'x'.repeat(250)}\\"\\"\\"\\"\\""`;
    expect(() => validateZone(zoneWith(rr('@', 'TXT', [value])))).not.toThrow();
    const decimal = `"${'x'.repeat(254)}\\059"`;
    expect(() => validateZone(zoneWith(rr('@', 'TXT', [decimal])))).not.toThrow();
  });

  it('reports every problem at once, naming the zone', () => {
    expect(() => validateZone(zoneWith(rr('@', 'A', [], 1), rr('@', 'MX', ['10 x'])))).toThrow(
      /invalid zone example\.test:\n {2}@ A: ttl.*\n {2}@ A: no values\n {2}@ MX: target x must be absolute/
    );
  });
});

describe('a wildcard address record', () => {
  const wildcard = rr('*.sites', 'A', ['192.0.2.70']);
  const sitesHost = rr('sites', 'A', ['192.0.2.60']);
  const dmarc = '"v=DMARC1; p=none"';

  it('is refused when a record sits below a customer name it covers, naming that record', () => {
    expect(() =>
      validateZone(zoneWith(wildcard, sitesHost, rr('_dmarc.example.sites', 'TXT', [dmarc])))
    ).toThrow(/_dmarc\.example\.sites TXT: .*hides the wildcard \*\.sites A/);
  });

  it('is refused for a record at the customer name itself when that name has no address record', () => {
    expect(() =>
      validateZone(zoneWith(wildcard, sitesHost, rr('example.sites', 'TXT', ['"x"'])))
    ).toThrow(/example\.sites TXT: .*hides the wildcard \*\.sites A/);
  });

  it('is refused for a name at any depth below the wildcard, not only one label down', () => {
    expect(() =>
      validateZone(
        zoneWith(
          wildcard,
          sitesHost,
          rr('y.sites', 'A', ['192.0.2.81']),
          rr('_dmarc.x.y.sites', 'TXT', [dmarc])
        )
      )
    ).toThrow(/_dmarc\.x\.y\.sites TXT: .*hides the wildcard \*\.sites A/);
  });

  it('passes once the customer name holds an address record of its own', () => {
    expect(() =>
      validateZone(
        zoneWith(
          wildcard,
          sitesHost,
          rr('example.sites', 'A', ['192.0.2.80']),
          rr('_dmarc.example.sites', 'TXT', [dmarc])
        )
      )
    ).not.toThrow();
  });

  it('passes once the customer name holds a CNAME', () => {
    expect(() =>
      validateZone(
        zoneWith(
          wildcard,
          sitesHost,
          rr('example.sites', 'CNAME', ['target.example.test.']),
          rr('_dmarc.example.sites', 'TXT', [dmarc])
        )
      )
    ).not.toThrow();
  });

  it('passes a record at an underscore name under sites, which the wildcard never covers', () => {
    expect(() =>
      validateZone(zoneWith(wildcard, sitesHost, rr('_dmarc.sites', 'TXT', [dmarc])))
    ).not.toThrow();
  });

  it('passes with no wildcard, since nothing is then hidden', () => {
    expect(() =>
      validateZone(zoneWith(sitesHost, rr('_dmarc.example.sites', 'TXT', [dmarc])))
    ).not.toThrow();
  });
});

describe('rrsetResourceName', () => {
  it('is stable in owner and type and independent of values', () => {
    expect(rrsetResourceName({ name: '@', type: 'MX' })).toBe('apex-mx');
    expect(rrsetResourceName({ name: 'google._domainkey', type: 'TXT' })).toBe(
      'google._domainkey-txt'
    );
  });

  it('prefixes only when asked, so the first zone keeps the names already applied', () => {
    expect(rrsetResourceName({ name: '@', type: 'A' }, 'publicpress-co-uk')).toBe(
      'publicpress-co-uk-apex-a'
    );
    expect(rrsetResourceName({ name: '@', type: 'A' }, undefined)).toBe('apex-a');
    expect(rrsetResourceName({ name: '@', type: 'A' }, '')).toBe('apex-a');
  });
});

/** See dnsZone.test.comments.md, block 1. */
const BRANCHLEFT_RESOURCE_NAMES = [
  'apex-a',
  'apex-mx',
  'apex-txt',
  '_dmarc-txt',
  '_smtp._tls-txt',
  'blog-a',
  'blog-mx',
  'blog-txt',
  'book-a',
  'cloud-a',
  'console-a',
  'google._domainkey-txt',
  'mx1-a',
  'mx1-aaaa',
  'ntfy-a',
  'state-a',
  'status-a',
  'v1-ed25519-20260811._domainkey-txt',
  'v1-rsa-20260811._domainkey-txt',
  'www-a',
];

describe('ZONE_FILES', () => {
  const read = (file: string) =>
    validateZone(JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', file), 'utf8')));

  it('lists branchleft.co.uk first, with the URN parts already applied', () => {
    expect(ZONE_FILES[0]).toEqual({ file: 'zone.json', zoneResource: 'branchleft-co-uk' });
    const spec = read(ZONE_FILES[0].file);
    expect(spec.zone).toBe('branchleft.co.uk');
    expect(spec.rrsets.map((r) => rrsetResourceName(r, ZONE_FILES[0].rrsetPrefix))).toEqual(
      BRANCHLEFT_RESOURCE_NAMES
    );
  });

  it('adds publicpress.co.uk second, every resource name prefixed', () => {
    expect(ZONE_FILES).toHaveLength(3);
    const [, second] = ZONE_FILES;
    expect(second.zoneResource).toBe('publicpress-co-uk');
    const spec = read(second.file);
    expect(spec.zone).toBe('publicpress.co.uk');
    expect(spec.rrsets.length).toBeGreaterThan(0);
    for (const rrset of spec.rrsets) {
      expect(rrsetResourceName(rrset, second.rrsetPrefix)).toMatch(/^publicpress-co-uk-/);
    }
  });

  it('gives every zone and every rrset, across every zone, a distinct resource name', () => {
    const names = ZONE_FILES.flatMap((zoneFile) => [
      zoneFile.zoneResource,
      ...read(zoneFile.file).rrsets.map((r) => rrsetResourceName(r, zoneFile.rrsetPrefix)),
    ]);
    expect(new Set(names).size).toBe(names.length);
  });

  it('names each zone resource after its zone', () => {
    for (const zoneFile of ZONE_FILES) {
      expect(zoneFile.zoneResource).toBe(read(zoneFile.file).zone.replaceAll('.', '-'));
    }
  });
});

describe('the checked-in publicpress.co.uk zone', () => {
  const spec = validateZone(
    JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', 'publicpress.co.uk.json'), 'utf8'))
  );
  const find = (name: string, type: string) =>
    spec.rrsets.find((r) => r.name === name && r.type === type)?.values ?? [];

  it('carries the mail-authentication records, so the move cannot silently drop them', () => {
    expect(find('@', 'MX').length).toBeGreaterThan(0);
    expect(find('@', 'TXT').some((v) => v.startsWith('"v=spf1 '))).toBe(true);
    expect(find('_dmarc', 'TXT').some((v) => v.startsWith('"v=DMARC1;'))).toBe(true);
    expect(find('s1-ionos._domainkey', 'CNAME')).toEqual(['s1.dkim.ionos.com.']);
    expect(find('s2-ionos._domainkey', 'CNAME')).toEqual(['s2.dkim.ionos.com.']);
  });
});

/** See dnsZone.test.comments.md, block 2. */
const PUBLICPRESS_CARRIED: RrsetSpec[] = [
  { name: '@', type: 'A', ttl: 3600, values: ['46.225.95.167'] },
  { name: '@', type: 'MX', ttl: 3600, values: ['10 mx00.ionos.co.uk.', '10 mx01.ionos.co.uk.'] },
  {
    name: '@',
    type: 'TXT',
    ttl: 3600,
    values: ['"v=spf1 ip4:167.233.252.240 ip6:2a01:4f8:1c18:866::1 -all"'],
  },
  { name: '_dmarc', type: 'TXT', ttl: 3600, values: ['"v=DMARC1; p=none; adkim=s; aspf=s"'] },
  {
    name: '_domainconnect',
    type: 'CNAME',
    ttl: 3600,
    values: ['_domainconnect.ionos.com.'],
  },
  { name: 'autodiscover', type: 'CNAME', ttl: 3600, values: ['adsredir.ionos.info.'] },
  {
    name: 'bl._domainkey',
    type: 'TXT',
    ttl: 3600,
    values: [
      '"v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxhILakyM7YDapZ0m2C/X8rwQzyXiZqAK2P7wAecrq3DIb018rk4Ts6RlFrMh5NHgGGAY6nKC+H7uRidtzU7Q3Qso1FnfdQWoV0SWPw8TbKh0OsdzsS67Qa9uzGFzWH9qzr7FvuPzfykWZR062/CAWDGcsrzQ0LbgVp5hNnymlSp3hsJjAdo6lSg" "KKOwaDw7Zl76C9POHlJjyabVcdOVAJF6uSaDwxiJ/6GX/pGPBRUErkWKnI35lNk3k2BpfraI88WeP3wPphdxUqqmUPoidKNk5Kc1++f4EtKpWmWcAgmLhXvlJIKx7vCiKOH15+th0K5O4/QnNz/Qk64mU17OksQIDAQAB"',
    ],
  },
  { name: 'id', type: 'A', ttl: 3600, values: ['46.225.95.167'] },
  { name: 'portal', type: 'A', ttl: 3600, values: ['46.225.95.167'] },
  { name: 's1-ionos._domainkey', type: 'CNAME', ttl: 3600, values: ['s1.dkim.ionos.com.'] },
  { name: 's2-ionos._domainkey', type: 'CNAME', ttl: 3600, values: ['s2.dkim.ionos.com.'] },
  { name: 'sites', type: 'A', ttl: 3600, values: ['46.225.95.167'] },
  // Declared for Hetzner only (`hetzner_only` in the zone file): IONOS never held them.
  { name: 'start', type: 'A', ttl: 3600, values: ['46.225.95.167'] },
  // Declared for Hetzner only too: the media name, on edge-t (the tenant edge, 94.130.108.53).
  { name: 'media', type: 'A', ttl: 3600, values: ['94.130.108.53'] },
  { name: '*.sites', type: 'A', ttl: 3600, values: ['94.130.108.53'] },
  { name: '*.sites', type: 'TXT', ttl: 3600, values: ['"v=DMARC1; p=none; adkim=r; aspf=s"'] },
  { name: 'sites', type: 'MX', ttl: 3600, values: ['10 mx1.branchleft.co.uk.'] },
  {
    name: 'sites',
    type: 'TXT',
    ttl: 3600,
    values: ['"v=spf1 ip4:167.233.252.240 ip6:2a01:4f8:1c18:866::1 -all"'],
  },
  { name: 'edge1', type: 'A', ttl: 3600, values: ['46.225.95.167'] },
  { name: 'www', type: 'CNAME', ttl: 3600, values: ['publicpress.co.uk.'] },
];

describe('the publicpress.co.uk zone holds exactly the records IONOS holds', () => {
  const spec = validateZone(
    JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', 'publicpress.co.uk.json'), 'utf8'))
  );
  const key = (r: Pick<RrsetSpec, 'name' | 'type'>) => `${r.name} ${r.type}`;

  it('carries every IONOS record with the same name, type, TTL and values', () => {
    for (const expected of PUBLICPRESS_CARRIED) {
      expect(spec.rrsets, key(expected)).toContainEqual(expected);
    }
  });

  it('holds no record the IONOS list lacks', () => {
    expect(spec.rrsets.map(key).sort()).toEqual(PUBLICPRESS_CARRIED.map(key).sort());
  });
});

describe('assertDnsOnlyProject', () => {
  it('passes the dns project on its own marker', () => {
    expect(() => assertDnsOnlyProject([], ['project-marker-dns'])).not.toThrow();
    expect(
      checkDnsOnlyProject({ servers: [] }, { firewalls: [{ name: 'project-marker-dns' }] })
    ).toBe(true);
  });

  it('refuses an empty project with no marker -- a servers-only check would have passed this', () => {
    expect(() => assertDnsOnlyProject([], [])).toThrow(
      /cannot see the firewall project-marker-dns/
    );
  });

  it('refuses another empty project on its own marker, not only a server -- this is the sabotage this guard exists to catch', () => {
    expect(() => assertDnsOnlyProject([], ['project-marker-demos'])).toThrow(
      /addresses the demos project, not the dns project/
    );
    expect(() => assertDnsOnlyProject([], ['project-marker-tenants'])).toThrow(
      /addresses the tenants project, not the dns project/
    );
  });

  it('still refuses a project holding a server', () => {
    expect(() => assertDnsOnlyProject(['edge1'], ['project-marker-dns'])).toThrow(
      /addresses the org project, not the dns project/
    );
    let message = '';
    try {
      assertDnsOnlyProject(['mx1', 'some-unrelated-host'], []);
    } catch (error) {
      message = String(error);
    }
    expect(message).toContain('mx1');
    expect(message).not.toContain('some-unrelated-host');
  });

  it('points at the runbook', () => {
    expect(() => assertDnsOnlyProject([], [])).toThrow(/RUNBOOK-dns-cutover\.md/);
  });
});

describe('checkDnsOnlyProject', () => {
  it('reads names out of both results the provider returns', () => {
    expect(
      checkDnsOnlyProject({ servers: [] }, { firewalls: [{ name: 'project-marker-dns' }] })
    ).toBe(true);
  });

  it('refuses when the marker is missing from the firewall result', () => {
    expect(() => checkDnsOnlyProject({ servers: [] }, { firewalls: [] })).toThrow(
      /project-marker-dns/
    );
  });
});

describe('checkDnsProject, for the demo-dns project', () => {
  const none = { servers: [] };

  it('passes on the demo-dns marker alone', () => {
    expect(
      checkDnsProject('demo-dns', none, { firewalls: [{ name: 'project-marker-demo-dns' }] })
    ).toBe(true);
  });

  it('refuses the dns project, whose token would otherwise pass for any empty project', () => {
    expect(() =>
      checkDnsProject('demo-dns', none, { firewalls: [{ name: 'project-marker-dns' }] })
    ).toThrow(/addresses the dns project, not the demo-dns project/);
  });

  it('refuses a project showing no marker at all, and names the demo token variable', () => {
    expect(() => checkDnsProject('demo-dns', none, { firewalls: [] })).toThrow(
      /cannot see the firewall project-marker-demo-dns.*HCLOUD_TOKEN_DEMO_DNS/s
    );
  });

  it('refuses a project holding a server', () => {
    expect(() =>
      checkDnsProject(
        'demo-dns',
        { servers: [{ name: 'demo1' }] },
        { firewalls: [{ name: 'project-marker-demo-dns' }] }
      )
    ).toThrow(/addresses the demos project, not the demo-dns project/);
  });

  it('keeps the dns project on its own runbook and its own marker', () => {
    expect(() =>
      checkDnsProject('dns', none, { firewalls: [{ name: 'project-marker-demo-dns' }] })
    ).toThrow(/addresses the demo-dns project, not the dns project/);
    expect(() => checkDnsProject('dns', none, { firewalls: [] })).toThrow(
      /RUNBOOK-dns-cutover\.md/
    );
  });
});

describe('demoDnsToken', () => {
  it('returns the demo token, trimmed', () => {
    expect(demoDnsToken({ HCLOUD_TOKEN_DEMO_DNS: ' abc\n' })).toBe('abc');
  });

  it('refuses an unset, empty or blank token, and never falls back to HCLOUD_TOKEN', () => {
    for (const env of [{}, { HCLOUD_TOKEN_DEMO_DNS: '' }, { HCLOUD_TOKEN_DEMO_DNS: '  ' }]) {
      expect(() => demoDnsToken({ ...env, HCLOUD_TOKEN: 'the-dns-token' })).toThrow(
        /HCLOUD_TOKEN_DEMO_DNS is empty or unset/
      );
    }
  });
});

describe('the import IDs', () => {
  it('name a zone by its name and an rrset by <zone>/<owner>/<type>, apex as @', () => {
    expect(zoneImportId('trypublicpress.co.uk')).toBe('trypublicpress.co.uk');
    expect(rrsetImportId('trypublicpress.co.uk', { name: '@', type: 'MX' })).toBe(
      'trypublicpress.co.uk/@/MX'
    );
    expect(rrsetImportId('trypublicpress.co.uk', { name: 'bl._domainkey', type: 'TXT' })).toBe(
      'trypublicpress.co.uk/bl._domainkey/TXT'
    );
  });
});

describe('the checked-in trypublicpress.co.uk zone', () => {
  const entry = ZONE_FILES.find((z) => z.file === 'trypublicpress.co.uk.json');
  const spec = validateZone(
    JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', 'trypublicpress.co.uk.json'), 'utf8'))
  );
  const find = (name: string, type: string) =>
    spec.rrsets.find((r) => r.name === name && r.type === type);

  it('is adopted from the demo-dns project, with Hetzner delete protection as the Console left it', () => {
    expect(entry).toMatchObject({
      project: 'demo-dns',
      adopt: true,
      deleteProtection: false,
      zoneResource: 'trypublicpress-co-uk',
    });
  });

  it('declares what the zone serves live, mail records included', () => {
    expect(spec.zone).toBe('trypublicpress.co.uk');
    expect(find('@', 'MX')?.values).toEqual(['10 mx1.branchleft.co.uk.']);
    expect(find('@', 'TXT')?.values).toEqual(['"v=spf1 mx -all"']);
    expect(find('_dmarc', 'TXT')?.values).toEqual(['"v=DMARC1; p=none; adkim=s; aspf=s"']);
    expect(find('bl._domainkey', 'TXT')?.values[0]).toMatch(/^"v=DKIM1; k=rsa; h=sha256; p=MIIB/);
    // Four records the zone serves live, and the demo edge's wildcard, listed as new: not live yet,
    // so the program creates it rather than importing it.
    expect(spec.rrsets.filter((r) => !r.new)).toHaveLength(4);
    expect(spec.rrsets.filter((r) => r.new)).toEqual([
      { name: '*', type: 'A', ttl: 60, values: ['2.28.114.186'], new: true },
    ]);
    for (const rrset of spec.rrsets) expect(rrset.ttl).toBe(60);
  });

  it('answers every trial slot host with the demo address, through the wildcard and no record of its own', () => {
    // The demo slots' names under the zone: demo-0 to demo-5, and a site label as the slot host issues.
    const slotHosts = [0, 1, 2, 3, 4, 5]
      .map((slot) => `demo-${slot}`)
      .concat('k7mvalebrightq2w3e4r5');
    const wildcard = find('*', 'A');
    expect(wildcard?.values).toEqual(['2.28.114.186']);
    for (const host of slotHosts) {
      // A record at the host's own name, or at a name below it, would stop the wildcard answering.
      expect(spec.rrsets.some((r) => r.name === host || r.name.endsWith(`.${host}`))).toBe(false);
    }
  });
});
