import * as hcloud from '@pulumi/hcloud';
import * as pulumi from '@pulumi/pulumi';

import { checkProjectResults } from './projectGuard';
import type { ProjectName } from './projects';

/** See dnsZone.comments.md, block 1. */

export interface RrsetSpec {
  name: string;
  type: string;
  ttl: number;
  values: string[];
  /**
   * Listed as new: the program creates this record and never imports it. A record that already
   * exists live then makes the apply fail; it is never replaced, and the program protects it.
   * Absent or false: the record is imported, and an import of a record that does not exist stops.
   */
  new?: boolean;
}

export interface ZoneSpec {
  zone: string;
  rrsets: RrsetSpec[];
}

/** The types the Hetzner Cloud DNS API accepts in a primary zone. */
const SUPPORTED_TYPES = new Set([
  'A',
  'AAAA',
  'CAA',
  'CNAME',
  'DS',
  'HINFO',
  'HTTPS',
  'MX',
  'NS',
  'PTR',
  'RP',
  'SRV',
  'SVCB',
  'TLSA',
  'TXT',
]);

/** A zone-file TXT value: one or more double-quoted strings, space separated. */
const TXT_VALUE = /^"(?:[^"\\]|\\.)*"(?: "(?:[^"\\]|\\.)*")*$/;
const TXT_STRING = /"((?:[^"\\]|\\.)*)"/g;

/** Rdata fields holding a target name, which must be absolute. */
const TARGET_FIELD: Record<string, number> = { CNAME: 0, NS: 0, PTR: 0, MX: 1, SRV: 3 };

const NAME =
  /^(@|\*|(\*\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*)$/;

/** See dnsZone.comments.md, block 2. */
export function validateZone(input: unknown): ZoneSpec {
  const data = input as { zone?: unknown; rrsets?: unknown };
  if (typeof data?.zone !== 'string' || !Array.isArray(data.rrsets)) {
    throw new Error('zone file needs a `zone` name and an `rrsets` list');
  }
  const errors: string[] = [];
  const seen = new Set<string>();
  const typesByName = new Map<string, Set<string>>();
  const rrsets: RrsetSpec[] = [];

  for (const raw of data.rrsets as RrsetSpec[]) {
    const where = `${raw.name} ${raw.type}`;
    const key = `${raw.name}/${raw.type}`;
    if (seen.has(key)) errors.push(`${where}: appears twice`);
    seen.add(key);
    if (!NAME.test(raw.name)) errors.push(`${where}: not a relative owner name`);
    if (!SUPPORTED_TYPES.has(raw.type)) errors.push(`${where}: type not supported by the provider`);
    if (raw.name === '@' && (raw.type === 'NS' || raw.type === 'SOA')) {
      errors.push(`${where}: the serving provider owns the apex ${raw.type}`);
    }
    if (!Number.isInteger(raw.ttl) || raw.ttl < 60)
      errors.push(`${where}: ttl must be an integer >= 60`);
    if (raw.new !== undefined && typeof raw.new !== 'boolean')
      errors.push(`${where}: new must be true or false`);
    if (!Array.isArray(raw.values) || raw.values.length === 0) {
      errors.push(`${where}: no values`);
      continue;
    }
    if (new Set(raw.values).size !== raw.values.length)
      errors.push(`${where}: a value appears twice`);
    for (const value of raw.values) errors.push(...valueProblems(where, raw.type, value));
    const types = typesByName.get(raw.name) ?? new Set<string>();
    types.add(raw.type);
    typesByName.set(raw.name, types);
    rrsets.push({
      name: raw.name,
      type: raw.type,
      ttl: raw.ttl,
      values: [...raw.values],
      ...(raw.new === true ? { new: true } : {}),
    });
  }

  for (const [name, types] of typesByName) {
    if (types.has('CNAME') && types.size > 1) {
      errors.push(
        `${name}: a CNAME cannot share its name with ${[...types].filter((t) => t !== 'CNAME').join(', ')}`
      );
    }
    if (types.has('CNAME') && name === '@') errors.push('@: a CNAME cannot sit at the zone apex');
  }

  errors.push(...wildcardProblems(rrsets));

  if (errors.length > 0) throw new Error(`invalid zone ${data.zone}:\n  ${errors.join('\n  ')}`);
  return { zone: data.zone, rrsets };
}

/** The wildcard address types: the ones a customer's browser asks for. */
const WILDCARD_ADDRESS_TYPES = new Set(['A', 'AAAA']);

/**
 * A name that exists stops the wildcard answering for it (RFC 4592), so a record at or below a
 * customer's name must come with an address there. The wildcard does answer an underscore name
 * that has no record of its own; such names are exempt from this refusal only, because they are
 * service names, not customer addresses. The same goes for a label that is `*`.
 */
function wildcardProblems(rrsets: RrsetSpec[]): string[] {
  const problems: string[] = [];
  const answersAt = (name: string, type: string) =>
    rrsets.some((r) => r.name === name && (r.type === type || r.type === 'CNAME'));
  for (const wildcard of rrsets) {
    if (!wildcard.name.startsWith('*.') || !WILDCARD_ADDRESS_TYPES.has(wildcard.type)) continue;
    const parent = wildcard.name.slice(2);
    for (const hidden of rrsets) {
      if (hidden === wildcard || !hidden.name.endsWith(`.${parent}`)) continue;
      const labels = hidden.name.slice(0, -(parent.length + 1)).split('.');
      labels.forEach((label, index) => {
        if (label.startsWith('_') || label === '*') return;
        const node = `${labels.slice(index).join('.')}.${parent}`;
        if (!answersAt(node, wildcard.type)) {
          problems.push(
            `${hidden.name} ${hidden.type}: hides the wildcard ${wildcard.name} ${wildcard.type}, ` +
              `because ${node} holds no ${wildcard.type} record or CNAME`
          );
        }
      });
    }
  }
  return problems;
}

function valueProblems(where: string, type: string, value: string): string[] {
  if (type === 'TXT') {
    if (!TXT_VALUE.test(value)) return [`${where}: TXT value must be one or more quoted strings`];
    const tooLong = [...value.matchAll(TXT_STRING)].filter((m) => unescapedLength(m[1]) > 255);
    return tooLong.length > 0 ? [`${where}: a TXT string is longer than 255 characters`] : [];
  }
  const field = TARGET_FIELD[type];
  if (field !== undefined) {
    const target = value.split(/\s+/)[field];
    if (!target?.endsWith('.'))
      return [`${where}: target ${target ?? '(missing)'} must be absolute`];
  }
  return [];
}

function unescapedLength(text: string): number {
  return text.replace(/\\(\d{3}|.)/g, 'x').length;
}

/** See dnsZone.comments.md, block 3. */
export function rrsetResourceName(
  rrset: Pick<RrsetSpec, 'name' | 'type'>,
  prefix?: string
): string {
  const owner = rrset.name === '@' ? 'apex' : rrset.name;
  const name = `${owner}-${rrset.type.toLowerCase()}`;
  return prefix ? `${prefix}-${name}` : name;
}

/** The Hetzner projects a zone file may live in; each has its own token and marker. */
export type DnsProjectName = Extract<ProjectName, 'dns' | 'demo-dns'>;

/** See dnsZone.comments.md, block 4. */
export interface ZoneFile {
  /** File name under `dns/`. */
  file: string;
  /** The `hcloud.Zone` resource name. */
  zoneResource: string;
  /** Prefix for this zone's rrset resource names; none for the first zone. */
  rrsetPrefix?: string;
  /** The project holding the zone; the default `dns` uses the stack's own token. */
  project?: DnsProjectName;
  /** Import the zone and every rrset it declares instead of creating them. */
  adopt?: boolean;
  /** Hetzner's own delete protection on the zone; `true` unless stated. */
  deleteProtection?: boolean;
}

export const ZONE_FILES: readonly ZoneFile[] = [
  { file: 'zone.json', zoneResource: 'branchleft-co-uk' },
  {
    file: 'publicpress.co.uk.json',
    zoneResource: 'publicpress-co-uk',
    rrsetPrefix: 'publicpress-co-uk',
  },
  // See dnsZone.comments.md, block 7: false until the import has landed.
  {
    file: 'trypublicpress.co.uk.json',
    zoneResource: 'trypublicpress-co-uk',
    rrsetPrefix: 'trypublicpress-co-uk',
    project: 'demo-dns',
    adopt: true,
    deleteProtection: false,
  },
];

/** The ID an import names the zone by: Hetzner takes the zone's name. */
export function zoneImportId(zone: string): string {
  return zone;
}

/** The ID an import names an rrset by: `<zone>/<owner>/<type>`, the apex owner being `@`. */
export function rrsetImportId(zone: string, rrset: Pick<RrsetSpec, 'name' | 'type'>): string {
  return `${zone}/${rrset.name}/${rrset.type}`;
}

/** See dnsZone.comments.md, block 5. */
const DNS_PROJECT_FIX =
  "Export the dns project's token as HCLOUD_TOKEN; see hetzner/dns/RUNBOOK-dns-cutover.md";

/** The demo project's token is a second variable, never the stack's default `HCLOUD_TOKEN`. */
export const DEMO_DNS_TOKEN_VARIABLE = 'HCLOUD_TOKEN_DEMO_DNS';

const DEMO_DNS_PROJECT_FIX =
  `Export the demo-dns project's token as ${DEMO_DNS_TOKEN_VARIABLE}; ` +
  'see hetzner/dns/RUNBOOK-dns-demo-zone-import.md';

/** See dnsZone.comments.md, block 6. */
export function assertDnsOnlyProject(
  serverNames: readonly string[],
  firewallNames: readonly string[]
): void {
  checkProjectResults(
    'dns',
    { servers: serverNames.map((name) => ({ name })) },
    { firewalls: firewallNames.map((name) => ({ name })) },
    DNS_PROJECT_FIX
  );
}

export function checkDnsOnlyProject(
  servers: { servers: { name: string }[] },
  firewalls: { firewalls: { name: string }[] }
): boolean {
  return checkProjectResults('dns', servers, firewalls, DNS_PROJECT_FIX);
}

/** The same own-marker check for either DNS project; the demo one names its own token variable. */
export function checkDnsProject(
  project: DnsProjectName,
  servers: { servers: { name: string }[] },
  firewalls: { firewalls: { name: string }[] }
): boolean {
  const fix = project === 'dns' ? DNS_PROJECT_FIX : DEMO_DNS_PROJECT_FIX;
  return checkProjectResults(project, servers, firewalls, fix);
}

/** Awaited by construction as a stack output, like `verifyEstateProject`. */
export function verifyDnsOnlyProject(): pulumi.Output<boolean> {
  return pulumi
    .all([pulumi.output(hcloud.getServers()), pulumi.output(hcloud.getFirewalls())])
    .apply(([servers, firewalls]) => checkDnsOnlyProject(servers, firewalls));
}

/** The demo-dns guard: what the demo provider's token can see, read through that provider. */
export function verifyDemoDnsProject(provider: hcloud.Provider): pulumi.Output<boolean> {
  return pulumi
    .all([
      pulumi.output(hcloud.getServers({}, { provider })),
      pulumi.output(hcloud.getFirewalls({}, { provider })),
    ])
    .apply(([servers, firewalls]) => checkDnsProject('demo-dns', servers, firewalls));
}

/** Refuses an unset or blank token rather than falling back to the stack's default one. */
export function demoDnsToken(env: Readonly<Record<string, string | undefined>>): string {
  const token = env[DEMO_DNS_TOKEN_VARIABLE]?.trim();
  if (!token) {
    throw new Error(
      `${DEMO_DNS_TOKEN_VARIABLE} is empty or unset, so the demo-dns zone cannot be read. ` +
        `${DEMO_DNS_PROJECT_FIX}.`
    );
  }
  return token;
}
