# Comments moved from `tenantTunnel.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface TunnelledHost extends MonitoredHost {`)

```text
The tenant hosts whose node_exporter is read through an SSH tunnel that
edge1 opens to edge-t, rather than directly on the tenants network. Each
tunnel lands on edge1's private address at its local port, and the
`node` job rewrites that address to the tenant's own `address:9100` in
`instance`, so alerts see the same series as a direct scrape would.
See render.md#tunnelled-tenant-node-targets.
```

## Block 2 (above `export function hostsScrapedDirectly(`)

```text
The direct node targets that still need a scrape of their own: every row
except the ones a tunnel stands in for. A direct row for a tunnelled host
must agree with its tunnel row on address and expectedUp, or the render
stops, so a host flipped in one place cannot quietly diverge from the other.
```
