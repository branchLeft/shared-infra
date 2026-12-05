import { network, subnet } from './network';
import { verifyEstateProject } from './projectGuard';

// See index.comments.md, block 2.

/** Refuses the whole program if `hcloud:token` addresses the mail project. See index.comments.md, block 1. */
export const estateProjectVerified = verifyEstateProject();

export const networkId = network.id;
export const networkName = network.name;
export const networkIpRange = network.ipRange;
export const subnetIpRange = subnet.ipRange;
export const subnetGateway = subnet.gateway;
