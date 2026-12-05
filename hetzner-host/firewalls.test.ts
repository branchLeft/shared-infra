import { describe, expect, it } from 'vitest';

import {
  assertSshSourceAddress,
  EDGE_RULES,
  edgeRulesSshFrom,
  INTERNAL_RULES,
  privateOnlyViolations,
  sshFromOneAddressViolations,
  sshRestrictedRules,
} from './firewalls';

/**
 * The control: SSH to a host that serves the web is accepted from one address
 * only. `sshFromOneAddressViolations` is the checking function, and the
 * "teeth" cases feed it a widened rule set and require a violation, so the red
 * is visible in CI without anyone editing the mechanism by hand.
 */

const EDGE1_PUBLIC = '203.0.113.10';

type Rule = (typeof EDGE_RULES)[number];

const ANY = ['0.0.0.0/0', '::/0'];

describe('edgeRulesSshFrom', () => {
  it('narrows SSH to the one address and leaves ICMP, 80 and 443 open to all', () => {
    const rules = edgeRulesSshFrom(EDGE1_PUBLIC);
    expect(rules).toEqual([
      { direction: 'in', protocol: 'tcp', port: '22', sourceIps: [`${EDGE1_PUBLIC}/32`] },
      { direction: 'in', protocol: 'icmp', sourceIps: ANY },
      { direction: 'in', protocol: 'tcp', port: '80', sourceIps: ANY },
      { direction: 'in', protocol: 'tcp', port: '443', sourceIps: ANY },
    ]);
    expect(sshFromOneAddressViolations(rules, EDGE1_PUBLIC)).toEqual([]);
  });

  it('does not change EDGE_RULES, which stay open for edge1', () => {
    edgeRulesSshFrom(EDGE1_PUBLIC);
    const ssh = EDGE_RULES.find((rule) => rule.port === '22');
    expect(ssh?.sourceIps).toEqual(ANY);
  });
});

describe('sshRestrictedRules', () => {
  it('narrows only the SSH rule of the internal set and keeps ICMP', () => {
    const rules = sshRestrictedRules(INTERNAL_RULES, EDGE1_PUBLIC);
    expect(rules.map((rule) => rule.port ?? rule.protocol)).toEqual(['22', 'icmp']);
    expect(rules[0]?.sourceIps).toEqual([`${EDGE1_PUBLIC}/32`]);
    expect(rules[1]?.sourceIps).toEqual(ANY);
  });

  it('refuses a rule set with no SSH rule or with two', () => {
    const icmp = EDGE_RULES.filter((rule) => rule.protocol === 'icmp');
    const ssh = EDGE_RULES.filter((rule) => rule.port === '22');
    expect(() => sshRestrictedRules(icmp, EDGE1_PUBLIC)).toThrow(/exactly one inbound tcp\/22/);
    expect(() => sshRestrictedRules([...ssh, ...ssh], EDGE1_PUBLIC)).toThrow(
      /exactly one inbound tcp\/22/
    );
  });
});

describe('assertSshSourceAddress', () => {
  it('accepts a public dotted quad and returns it', () => {
    expect(assertSshSourceAddress('95.216.10.20')).toBe('95.216.10.20');
    expect(assertSshSourceAddress(EDGE1_PUBLIC)).toBe(EDGE1_PUBLIC);
  });

  it.each([
    ['the unspecified address', '0.0.0.0'],
    ['the IPv6 unspecified address', '::'],
    ['an IPv6 loopback', '::1'],
    ['an IPv6 documentation address', '2001:db8::1'],
    ['a CIDR', '203.0.113.10/32'],
    ['a wide CIDR', '0.0.0.0/0'],
    ['a hostname', 'edge1.example.com'],
    ['the empty string', ''],
    ['a short dotted quad', '1.2.3'],
    ['a leading-zero octet', '01.2.3.4'],
    ['surrounding whitespace', ' 95.216.10.20'],
    ['a 10/8 address', '10.20.1.10'],
    ['a 172.16/12 address', '172.16.0.1'],
    ['a 192.168/16 address', '192.168.1.1'],
    ['a loopback address', '127.0.0.1'],
    ['a link-local address', '169.254.169.254'],
    ['a shared (CGNAT) address', '100.64.0.1'],
    ['a multicast address', '224.0.0.1'],
    ['the broadcast address', '255.255.255.255'],
    ['a reserved address', '240.0.0.1'],
  ])('refuses %s', (_label, value) => {
    expect(() => assertSshSourceAddress(value)).toThrow();
    expect(() => edgeRulesSshFrom(value)).toThrow();
  });
});

describe('sshFromOneAddressViolations (teeth)', () => {
  const good = (): Rule[] => edgeRulesSshFrom(EDGE1_PUBLIC);

  it('reports SSH widened to any source', () => {
    const widened = good().map((rule) => (rule.port === '22' ? { ...rule, sourceIps: ANY } : rule));
    const violations = sshFromOneAddressViolations(widened, EDGE1_PUBLIC);
    expect(violations.some((message) => message.includes('tcp/22 sources'))).toBe(true);
    expect(violations.some((message) => message.includes('open to any source'))).toBe(true);
  });

  it('reports SSH from a different address', () => {
    const wrong = good().map((rule) =>
      rule.port === '22' ? { ...rule, sourceIps: ['198.51.100.9/32'] } : rule
    );
    expect(sshFromOneAddressViolations(wrong, EDGE1_PUBLIC)).not.toEqual([]);
  });

  it('reports SSH from two addresses', () => {
    const two = good().map((rule) =>
      rule.port === '22' ? { ...rule, sourceIps: [`${EDGE1_PUBLIC}/32`, '198.51.100.9/32'] } : rule
    );
    expect(sshFromOneAddressViolations(two, EDGE1_PUBLIC)).not.toEqual([]);
  });

  it('reports an extra port even when it is narrow', () => {
    const extra = [
      ...good(),
      { direction: 'in', protocol: 'tcp', port: '3306', sourceIps: ['198.51.100.9/32'] } as Rule,
    ];
    expect(sshFromOneAddressViolations(extra, EDGE1_PUBLIC)).not.toEqual([]);
  });

  it('reports an extra port open to all', () => {
    const extra = [
      ...good(),
      { direction: 'in', protocol: 'tcp', port: '3306', sourceIps: ANY } as Rule,
    ];
    const violations = sshFromOneAddressViolations(extra, EDGE1_PUBLIC);
    expect(violations.some((message) => message.includes('tcp/3306 is open to any source'))).toBe(
      true
    );
  });

  it('reports a missing 443 and a missing SSH rule', () => {
    const noWeb = good().filter((rule) => rule.port !== '443');
    expect(sshFromOneAddressViolations(noWeb, EDGE1_PUBLIC)).not.toEqual([]);
    const noSsh = good().filter((rule) => rule.port !== '22');
    expect(sshFromOneAddressViolations(noSsh, EDGE1_PUBLIC)).not.toEqual([]);
  });

  it('reports the unmodified edge set, whose SSH is open to all', () => {
    expect(sshFromOneAddressViolations(EDGE_RULES, EDGE1_PUBLIC)).not.toEqual([]);
  });
});

/**
 * The control for a host that must publish nothing: no public interface, no primary IP of
 * its own, and inbound SSH and ICMP only. `privateOnlyViolations` is the checking
 * function; each "teeth" case widens one input and requires a named violation, and each
 * is followed by the restored input passing, so red then green is in CI.
 */
describe('privateOnlyViolations', () => {
  const OFF = [{ ipv4Enabled: false, ipv6Enabled: false }];

  it('passes the internal rule set on a host with no public interface and no primary IP', () => {
    expect(privateOnlyViolations(INTERNAL_RULES, OFF, [])).toEqual([]);
  });

  it('is red for a service port allowed inbound, and green once it is removed', () => {
    const opened = [
      ...INTERNAL_RULES,
      { direction: 'in', protocol: 'tcp', port: '8443', sourceIps: ANY } as Rule,
    ];
    expect(privateOnlyViolations(opened, OFF, [])).toEqual([
      'tcp/8443 is allowed inbound: a private-only host publishes nothing',
    ]);
    expect(privateOnlyViolations(INTERNAL_RULES, OFF, [])).toEqual([]);
  });

  it('is red for a service port allowed from one address too: the host publishes nothing', () => {
    const narrow = [
      ...INTERNAL_RULES,
      { direction: 'in', protocol: 'tcp', port: '8443', sourceIps: ['198.51.100.9/32'] } as Rule,
    ];
    expect(privateOnlyViolations(narrow, OFF, [])).not.toEqual([]);
  });

  it('is red for the edge rule set, which opens 80 and 443', () => {
    expect(privateOnlyViolations(EDGE_RULES, OFF, [])).toHaveLength(2);
  });

  it('is red for an outbound rule, which would switch the host to default-deny egress', () => {
    const out = [...INTERNAL_RULES, { direction: 'out', protocol: 'tcp', port: '443' } as Rule];
    expect(privateOnlyViolations(out, OFF, [])).not.toEqual([]);
  });

  it('is red for a public IPv4 or IPv6 interface, each alone, and green when restored', () => {
    expect(
      privateOnlyViolations(INTERNAL_RULES, [{ ipv4Enabled: true, ipv6Enabled: false }], [])
    ).toEqual(['the server has a public IPv4 interface']);
    expect(
      privateOnlyViolations(INTERNAL_RULES, [{ ipv4Enabled: false, ipv6Enabled: true }], [])
    ).toEqual(['the server has a public IPv6 interface']);
    expect(privateOnlyViolations(INTERNAL_RULES, OFF, [])).toEqual([]);
  });

  it('is red when the public-interface setting is missing, not merely when it is on', () => {
    expect(privateOnlyViolations(INTERNAL_RULES, undefined, [])).not.toEqual([]);
    expect(privateOnlyViolations(INTERNAL_RULES, [{}], [])).toHaveLength(2);
  });

  it('is red for a primary IP declared for the host', () => {
    expect(privateOnlyViolations(INTERNAL_RULES, OFF, ['micros1-ipv4'])).toEqual([
      'a primary IP is declared for the host: micros1-ipv4',
    ]);
  });
});
