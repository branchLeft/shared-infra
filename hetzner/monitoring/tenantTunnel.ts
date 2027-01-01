import { HOST_IPS, TENANTS_HOST_IPS } from '@branchleft/hetzner-host';

import type { MonitoredHost } from './render';

/** See tenantTunnel.comments.md, block 1. */
export interface TunnelledHost extends MonitoredHost {
  localPort: number;
}

export const TENANT_TUNNEL_BIND_ADDRESS = HOST_IPS.edge1;

export const TENANT_TUNNEL_TARGETS: readonly TunnelledHost[] = [
  { name: 'db-t1', address: TENANTS_HOST_IPS.dbT1, expectedUp: true, localPort: 19100 },
  { name: 'app-t1', address: TENANTS_HOST_IPS.appT1, expectedUp: true, localPort: 19101 },
  { name: 'edge-t', address: TENANTS_HOST_IPS.edgeT, expectedUp: true, localPort: 19102 },
  // Held at expectedUp false until its exporter is seen read through the tunnel; the flip is its own change.
  { name: 'micros1', address: TENANTS_HOST_IPS.micros1, expectedUp: false, localPort: 19103 },
];

export class TunnelRowMismatchError extends Error {}

/** See tenantTunnel.comments.md, block 2. */
export function hostsScrapedDirectly(
  hosts: readonly MonitoredHost[],
  tunnels: readonly TunnelledHost[]
): MonitoredHost[] {
  return hosts.filter((host) => {
    const tunnel = tunnels.find((candidate) => candidate.name === host.name);
    if (tunnel === undefined) {
      return true;
    }
    if (host.address !== tunnel.address || host.expectedUp !== tunnel.expectedUp) {
      throw new TunnelRowMismatchError(
        `direct node row for ${host.name} (${host.address}, expectedUp ${String(host.expectedUp)}) does not match its tunnel row (${tunnel.address}, expectedUp ${String(tunnel.expectedUp)})`
      );
    }
    return false;
  });
}
