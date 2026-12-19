import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { SUBNET_CIDR, TENANTS_HOST_IPS } from '@branchleft/hetzner-host';
import { describe, expect, it } from 'vitest';

import { internetEgressRoute } from './egress';

/** See natSubnet.test.comments.md, block 1. */

const script = readFileSync(
  join(__dirname, '..', 'ansible', 'roles', 'egress_nat', 'files', 'branchleft_nat.py'),
  'utf8'
);

describe("edge-t's NAT subnet", () => {
  it("is the script's default subnet, which is the plan's SUBNET_CIDR", () => {
    const match = /^DEFAULT_SUBNET = "([^"]+)"$/m.exec(script);
    expect(match, 'the default subnet line of branchleft_nat.py').not.toBeNull();
    expect(match?.[1]).toBe(SUBNET_CIDR);
  });

  it('holds edge-t, at an address the route accepts and that is not reserved', () => {
    const prefix = SUBNET_CIDR.replace(/\.0\/24$/, '.');
    expect(TENANTS_HOST_IPS.edgeT.startsWith(prefix)).toBe(true);
    expect(() => internetEgressRoute(TENANTS_HOST_IPS.edgeT)).not.toThrow();
    const last = Number(TENANTS_HOST_IPS.edgeT.split('.')[3]);
    expect(last).toBeGreaterThan(1);
    expect(last).toBeLessThan(255);
  });
});
