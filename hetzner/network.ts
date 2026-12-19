import { HOST_IPS, NETWORK_CIDR, SUBNET_CIDR } from '@branchleft/hetzner-host';
import * as hcloud from '@pulumi/hcloud';

import { internetEgressRoute } from './egress';

/** See network.comments.md, block 1. */
export const network = new hcloud.Network(
  'platform',
  {
    name: 'platform',
    ipRange: NETWORK_CIDR,
    // Route announcement to a Robot vSwitch. Off because this programme has
    // no dedicated-server side and therefore no vSwitch to announce to.
    exposeRoutesToVswitch: false,
    // API-level, independent of Pulumi's own `protect`. The two guard
    // different actors: `protect` stops this program, `deleteProtection`
    // stops a console click and any other token holder in the project.
    deleteProtection: true,
    labels: {
      env: 'production',
      'managed-by': 'pulumi',
    },
  },
  { protect: true }
);

/** See network.comments.md, block 2. */
export const subnet = new hcloud.NetworkSubnet(
  'platform-eu-central',
  {
    networkId: network.id.apply((id) => Number(id)),
    type: 'cloud',
    networkZone: 'eu-central',
    ipRange: SUBNET_CIDR,
  },
  { protect: true, parent: network }
);

/**
 * The estate's default route, the reason it is additive, and why it is not
 * protected: the reasoning is in network.md beside this file.
 */
export const egressRoute = new hcloud.NetworkRoute(
  'platform-internet-egress',
  {
    networkId: network.id.apply((id) => Number(id)),
    ...internetEgressRoute(HOST_IPS.edge1),
  },
  {
    parent: network,
    protect: false,
    // Hetzner serialises actions against a network and rejects a second one
    // while the first holds it. Pulumi sees the subnet and this route as
    // independent children of the network and would otherwise issue both at
    // once on a first apply.
    dependsOn: [subnet],
  }
);
