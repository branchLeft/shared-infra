import { NETWORK_CIDR } from '@branchleft/hetzner-host';

/** See egress.comments.md, block 1. */

/** The default route. Anything more specific is a peering decision, and this
 * estate has no peer. */
export const INTERNET_DESTINATION = '0.0.0.0/0';

/** See egress.comments.md, block 2. */
const PUBLIC_INTERFACE_GATEWAY = '172.31.1.1';

export interface InternetEgressRoute {
  destination: string;
  gateway: string;
}

/** See egress.comments.md, block 3. */
function parseIpv4(address: string): number {
  const octets = address.split('.');
  if (octets.length !== 4) {
    throw new Error(`egress gateway "${address}" is not a dotted-quad IPv4 address`);
  }
  return octets.reduce((accumulator, octet) => {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(octet) || Number(octet) > 255) {
      throw new Error(`egress gateway "${address}" is not a dotted-quad IPv4 address`);
    }
    return accumulator * 256 + Number(octet);
  }, 0);
}

/** See egress.comments.md, block 4. */
function parseCidr(cidr: string): { base: number; mask: number } {
  const parts = cidr.split('/');
  if (parts.length !== 2) {
    throw new Error(`"${cidr}" is not an IPv4 CIDR`);
  }
  const [address, prefix] = parts as [string, string];
  const bits = Number(prefix);
  if (!/^(0|[1-9][0-9]?)$/.test(prefix) || bits > 32) {
    throw new Error(`"${cidr}" is not an IPv4 CIDR`);
  }
  // `<<` on 32 bits is signed in JavaScript, and `1 << 32` is `1` rather than
  // `0` — both are avoided by building the mask through division instead.
  const mask = bits === 0 ? 0 : (0xffffffff - (2 ** (32 - bits) - 1)) >>> 0;
  return { base: (parseIpv4(address) & mask) >>> 0, mask };
}

/** See egress.comments.md, block 5. */
export function internetEgressRoute(
  gateway: string,
  networkCidr: string = NETWORK_CIDR
): InternetEgressRoute {
  const address = parseIpv4(gateway);
  const { base, mask } = parseCidr(networkCidr);

  // Ahead of the range check rather than after it. The estate's range does
  // not contain this address today, so ordering it second would make this
  // branch unreachable — and it exists precisely for a future range that
  // does contain it.
  if (gateway === PUBLIC_INTERFACE_GATEWAY) {
    throw new Error(
      `egress gateway ${gateway} is Hetzner's public-interface gateway and cannot route a network`
    );
  }

  if ((address & mask) >>> 0 !== base) {
    throw new Error(`egress gateway ${gateway} is outside the network range ${networkCidr}`);
  }

  // Hetzner's wording is "the first ip of the network's ip_range", which is
  // ambiguous between the range's own address and the address Hetzner then
  // uses as the network gateway. Both are refused, because no host is ever
  // placed at either and refusing a legal value costs nothing here.
  if (address === base || address === base + 1) {
    throw new Error(
      `egress gateway ${gateway} is reserved: it is the first address of ${networkCidr}`
    );
  }

  return { destination: INTERNET_DESTINATION, gateway };
}
