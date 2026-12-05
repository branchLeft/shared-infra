import { isIPv4 } from 'node:net';

import type * as hcloud from '@pulumi/hcloud';

/** See firewalls.comments.md, block 1. */

type Rule = hcloud.types.input.FirewallRule;

const ANY_SOURCE = ['0.0.0.0/0', '::/0'];

/** See firewalls.comments.md, block 2. */
const SSH: Rule = {
  direction: 'in',
  protocol: 'tcp',
  port: '22',
  sourceIps: ANY_SOURCE,
};

/** Kept open on every role: without it path-MTU discovery blackholes, which
 * presents as large responses hanging rather than as a firewall problem. */
const ICMP: Rule = {
  direction: 'in',
  protocol: 'icmp',
  sourceIps: ANY_SOURCE,
};

/** See firewalls.comments.md, block 3. */
export const EDGE_RULES: Rule[] = [
  SSH,
  ICMP,
  { direction: 'in', protocol: 'tcp', port: '80', sourceIps: ANY_SOURCE },
  { direction: 'in', protocol: 'tcp', port: '443', sourceIps: ANY_SOURCE },
];

/** See firewalls.comments.md, block 4. */
export const INTERNAL_RULES: Rule[] = [SSH, ICMP];

/** See firewalls.comments.md, block 5. */
const NEVER_A_SSH_SOURCE: readonly (readonly [string, number])[] = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function ipv4ToNumber(address: string): number {
  return address.split('.').reduce((accumulator, octet) => accumulator * 256 + Number(octet), 0);
}

function inRange(address: number, [base, bits]: readonly [string, number]): boolean {
  const size = 2 ** (32 - bits);
  const start = ipv4ToNumber(base);
  return address >= start && address < start + size;
}

/** See firewalls.comments.md, block 6. */
export function assertSshSourceAddress(address: string): string {
  if (!isIPv4(address)) {
    throw new Error(
      `ssh source "${address}" is not a dotted-quad IPv4 address; give one public address, not a CIDR, an IPv6 address or a hostname`
    );
  }
  const numeric = ipv4ToNumber(address);
  const refused = NEVER_A_SSH_SOURCE.find((range) => inRange(numeric, range));
  if (refused !== undefined) {
    throw new Error(
      `ssh source ${address} is inside ${refused[0]}/${refused[1]}, which is not a public address`
    );
  }
  return address;
}

const isSshRule = (rule: Rule): boolean =>
  rule.direction === 'in' && rule.protocol === 'tcp' && rule.port === '22';

/** See firewalls.comments.md, block 7. */
export function sshRestrictedRules(rules: readonly Rule[], address: string): Rule[] {
  const source = `${assertSshSourceAddress(address)}/32`;
  if (rules.filter(isSshRule).length !== 1) {
    throw new Error('expected exactly one inbound tcp/22 rule to narrow');
  }
  return rules.map((rule) => (isSshRule(rule) ? { ...rule, sourceIps: [source] } : rule));
}

/** `EDGE_RULES` with SSH from one address only: 80, 443 and ICMP stay open to all. */
export function edgeRulesSshFrom(address: string): Rule[] {
  return sshRestrictedRules(EDGE_RULES, address);
}

const PUBLIC_WEB_PORTS = new Set(['80', '443']);

interface PlainRule {
  direction: string;
  protocol: string;
  port?: string;
  sourceIps: string[];
}

/** The rules as plain values: the checking function reads resolved rules only. */
const plain = (rules: readonly Rule[]): PlainRule[] => rules as unknown as PlainRule[];

/** See firewalls.comments.md, block 8. */
export function sshFromOneAddressViolations(rules: readonly Rule[], address: string): string[] {
  const violations: string[] = [];
  const view = plain(rules);
  const ssh = view.filter(
    (rule) => rule.direction === 'in' && rule.protocol === 'tcp' && rule.port === '22'
  );
  if (ssh.length !== 1) {
    violations.push(`expected exactly one tcp/22 rule, found ${ssh.length}`);
  }
  for (const rule of ssh) {
    const sources = JSON.stringify(rule.sourceIps);
    if (sources !== JSON.stringify([`${address}/32`])) {
      violations.push(`tcp/22 sources are ${sources}, want exactly ["${address}/32"]`);
    }
  }
  for (const rule of view.filter((candidate) => candidate.direction !== 'in')) {
    violations.push(
      `${rule.direction} rule ${rule.protocol}/${rule.port ?? ''}: only inbound rules are declared`
    );
  }
  const labels = view.map((rule) =>
    rule.protocol === 'icmp' ? 'icmp' : `${rule.protocol}/${rule.port ?? ''}`
  );
  const wanted = ['icmp', 'tcp/22', 'tcp/443', 'tcp/80'];
  if (JSON.stringify([...labels].sort()) !== JSON.stringify(wanted)) {
    violations.push(`rules are ${JSON.stringify(labels)}, want exactly ${JSON.stringify(wanted)}`);
  }
  for (const rule of view) {
    const open = rule.protocol === 'icmp' || PUBLIC_WEB_PORTS.has(rule.port ?? '');
    if (!open && rule.sourceIps.some((source) => source === '0.0.0.0/0' || source === '::/0')) {
      violations.push(`${rule.protocol}/${rule.port ?? ''} is open to any source`);
    }
  }
  return violations;
}

/** What a host's two public-side inputs look like once resolved, for `privateOnlyViolations`. */
export interface PublicNets {
  ipv4Enabled?: boolean;
  ipv6Enabled?: boolean;
}

/** See firewalls.comments.md, block 9. */
export function privateOnlyViolations(
  rules: readonly Rule[],
  publicNets: readonly PublicNets[] | undefined,
  primaryIpNames: readonly string[]
): string[] {
  const violations: string[] = [];
  const net = publicNets?.[0];
  if (publicNets === undefined || publicNets.length !== 1) {
    violations.push('the server declares no single public-interface setting');
  } else {
    if (net?.ipv4Enabled !== false) {
      violations.push('the server has a public IPv4 interface');
    }
    if (net?.ipv6Enabled !== false) {
      violations.push('the server has a public IPv6 interface');
    }
  }
  for (const name of primaryIpNames) {
    violations.push(`a primary IP is declared for the host: ${name}`);
  }
  for (const rule of plain(rules)) {
    const label = rule.protocol === 'icmp' ? 'icmp' : `${rule.protocol}/${rule.port ?? ''}`;
    if (rule.direction !== 'in') {
      violations.push(`${rule.direction} rule ${label}: only inbound rules are declared`);
    } else if (label !== 'icmp' && label !== 'tcp/22') {
      violations.push(`${label} is allowed inbound: a private-only host publishes nothing`);
    }
  }
  return violations;
}
