import { ESTATE_LOCATION, Host, HOST_IPS } from '@branchleft/hetzner-host';
import * as hcloud from '@pulumi/hcloud';
import * as pulumi from '@pulumi/pulumi';

import { verifyEstateProject } from './projectGuard';

// Narrative moved to hetzner/estate.md, "Header".

/**
 * Refuses the whole program if `hcloud:token` addresses the mail project.
 * See `projectGuard.ts` for why the check is one-directional.
 */
export const estateProjectVerified = verifyEstateProject();

/** See estate.comments.md, block 1. */
const verified = <T>(value: pulumi.Input<T>): pulumi.Output<T> =>
  pulumi.all([estateProjectVerified, value]).apply(([, resolved]) => resolved as T);

/** See estate.comments.md, block 2. */
export const GATED_PROPERTY: Record<string, string> = {
  'hcloud:index/firewall:Firewall': 'name',
  'hcloud:index/server:Server': 'serverType',
  'hcloud:index/primaryIp:PrimaryIp': 'name',
};

export const gateRegistration: pulumi.ResourceTransformation = (args) => {
  const property = GATED_PROPERTY[args.type];
  if (property === undefined) {
    return undefined;
  }
  return {
    props: { ...args.props, [property]: verified(args.props[property]) },
    opts: args.opts,
  };
};

const config = new pulumi.Config();

/** See estate.comments.md, block 3. */
const networkStack = new pulumi.StackReference(
  'organization/branchleft-hetzner-network/production'
);
// Gated directly: the server's network attachment is built from this value
// outside the transformation's reach.
const networkId = verified(networkStack.requireOutput('networkId').apply(String));

const image = config.require('image');

/** Names of keys already registered in the hcloud project, not key material.
 * `hcloud ssh-key list` is the only place the current names can be read. */
const ownerSshKeyNames = config.requireObject<string[]>('ownerSshKeyNames');

/** See estate.comments.md, block 4. */
export const edge1 = new Host(
  {
    name: 'edge1',
    role: 'edge',
    location: ESTATE_LOCATION,
    image,
    ownerSshKeyNames,
    networkId,
    serverType: config.require('edge1ServerType'),
    privateIp: HOST_IPS.edge1,
    deployPublicKey: config.require('edge1DeployPublicKey'),
  },
  { transformations: [gateRegistration] }
);

export const edge1PublicIpv4 = edge1.publicIpv4;

/** The PTR name for edge1's public IPv4 address. Receivers check that it matches
 * the forward name; the same name the zone publishes for edge1. */
export const EDGE1_PTR_NAME = 'edge1.publicpress.co.uk';

const edge1Ipv4 = edge1.publicIpv4;
if (edge1Ipv4 === undefined) {
  throw new Error('edge1 has public networking, so it has a primary IPv4 address');
}

/** Reverse DNS for edge1's public IPv4 address, as hcloud's own resource keyed by
 * server and address (mx1 does the same in mail/server.ts). Gated: the address
 * and server are read through `verified`, because this resource is declared
 * outside the Host and the transformation cannot reach it. IPv6 is not set here:
 * the address Hetzner expects for an IPv6 PTR is not read from state. */
export const edge1Rdns = new hcloud.Rdns('edge1-ptr', {
  serverId: verified(edge1.server.id.apply((id) => Number(id))),
  ipAddress: verified(edge1Ipv4),
  dnsPtr: EDGE1_PTR_NAME,
});

/** Restated from the address plan as a stack output so a later stack reads it
 * from state rather than importing this program. */
export const edge1PrivateIp = HOST_IPS.edge1;

// Narrative moved to hetzner/estate.md, "ops1".
export const ops1 = new Host(
  {
    name: 'ops1',
    role: 'app',
    location: ESTATE_LOCATION,
    image,
    ownerSshKeyNames,
    networkId,
    serverType: config.require('ops1ServerType'),
    privateIp: HOST_IPS.ops1,
    deployPublicKey: config.require('ops1DeployPublicKey'),
    publicNetworking: false,
  },
  {
    // See estate.comments.md, block 5.
    aliases: [{ name: 'nextcloud1' }],
    transformations: [gateRegistration],
  }
);

/** Restated from the address plan as a stack output, matching `edge1PrivateIp`. */
export const ops1PrivateIp = HOST_IPS.ops1;

/** See estate.comments.md, block 6. */
export const estateLocation = edge1.server.location;
