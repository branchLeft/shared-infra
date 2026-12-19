import { ESTATE_LOCATION, Host, HOST_IPS } from '@branchleft/hetzner-host';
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
