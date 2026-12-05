/** Static private addressing for the Hetzner estate. See addressPlan.comments.md, block 1. */

/** The whole network. Deliberately outside 10.0.0.0/24 and 172.17.0.0/16 —
 * the first is the default a hand-created Hetzner network gets, and the
 * second is Docker's default bridge, which would blackhole private-network
 * peers from inside a container. */
export const NETWORK_CIDR = '10.20.0.0/16';

/** One subnet for the whole estate. Hetzner subnets are per network zone,
 * not per location, so a second one buys nothing until the estate spans
 * zones — at which point private networking stops working between them
 * anyway and the split is a different design, not a bigger subnet. */
export const SUBNET_CIDR = '10.20.1.0/24';

// Hetzner assigns the subnet's gateway itself; it is read from
// `subnet.gateway` rather than restated here, and the ranges below start
// clear of the bottom of the range.
export const HOST_IPS = {
  edge1: '10.20.1.10',
  db1: '10.20.1.20',
  mon1: '10.20.1.30',
  // .40 is deliberately skipped — see the note below. ops1 is a
  // shared-infra-owned host like the three above (role 'app', but created by
  // this repository's estate.ts, not by ghost-platform's own app-host stack),
  // so it belongs in this map rather than in APP_HOST_IPS.
  ops1: '10.20.1.50',
} as const;

/** `10.20.1.40` is not listed above and is not free either. See addressPlan.comments.md, block 2. */

/**
 * App hosts occupy .100 upwards, listed rather than computed: an address that
 * a scale-out step derives is an address nobody can grep for when a firewall
 * rule or a scrape target stops matching. Adding a host to the estate is an
 * entry here first, then a stack that claims it.
 */
export const APP_HOST_IPS = {
  app1: '10.20.1.100',
  app2: '10.20.1.101',
  app3: '10.20.1.102',
} as const;

/** The tenants project's hosts. See addressPlan.comments.md, block 3. */
export const TENANTS_HOST_IPS = {
  dbT1: '10.20.1.200',
  appT1: '10.20.1.201',
  edgeT: '10.20.1.210',
} as const;

/**
 * Tenants-project addresses held for a host that is declared but not yet enrolled: micros1
 * is switched on in the stack, so its server is created at this address, but it is not in
 * `TENANTS_HOST_IPS`. That is the list of hosts that are enrolled: the scrape tunnel, the
 * jump lock and the monitoring checks read it, and a host with no enrolment must not be a
 * scrape target or an SSH destination. The enrolment change moves the entry across, with
 * the scrape and the jump entries it then needs. The address is in the address register
 * either way, so no other host can be given it.
 */
export const TENANTS_RESERVED_HOST_IPS = {
  micros1: '10.20.1.202',
} as const;

export type AddressProject = 'org' | 'tenants';

export interface RegisteredAddress {
  project: AddressProject;
  name: string;
  ip: string;
}

const registered = (
  project: AddressProject,
  hosts: Readonly<Record<string, string>>
): RegisteredAddress[] => Object.entries(hosts).map(([name, ip]) => ({ project, name, ip }));

/**
 * Every private address the programme assigns, across both projects, built
 * from the constants above and never retyped. `addressRegister.test.ts`
 * refuses an address that appears twice anywhere in it, because two projects
 * on one range is exactly how two hosts end up claiming one address.
 */
export const ADDRESS_REGISTER: readonly RegisteredAddress[] = [
  ...registered('org', HOST_IPS),
  ...registered('org', APP_HOST_IPS),
  ...registered('tenants', TENANTS_HOST_IPS),
  ...registered('tenants', TENANTS_RESERVED_HOST_IPS),
];

/** The addresses held by more than one entry of a register, each with its holders. */
export function duplicateAddresses(register: readonly RegisteredAddress[]): string[] {
  const holders = new Map<string, string[]>();
  for (const { project, name, ip } of register) {
    holders.set(ip, [...(holders.get(ip) ?? []), `${project}/${name}`]);
  }
  return [...holders.entries()]
    .filter(([, names]) => names.length > 1)
    .map(([ip, names]) => `${ip} is used by ${names.join(' and ')}`);
}

/** The locations in Hetzner's `eu-central` network zone, which is the zone `SUBNET_CIDR` is scoped to. See addressPlan.comments.md, block 4. */
export type EuCentralLocation = 'fsn1' | 'nbg1' | 'hel1';

/**
 * Where the platform estate is placed, which is narrower than the zone.
 * `fsn1` is in `eu-central` and reaches the subnet, but no host in this estate
 * has been sanctioned there — the placement decision is `nbg1`, with `hel1`
 * named as the substitute. A lab host is free to use the wider type.
 */
export type EstateLocation = 'nbg1' | 'hel1';

/** See addressPlan.comments.md, block 5. */
export const ESTATE_LOCATION: EstateLocation = 'nbg1';
