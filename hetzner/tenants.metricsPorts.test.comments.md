# Comments moved from `tenants.metricsPorts.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `let created: Created[] = [];`)

```text
No metrics port is reachable from the public internet on any tenant host.
A Hetzner Cloud firewall filters the public
interface only, so the control that matters here is that no firewall the
tenants program declares has a rule for an exporter's port, from any source.
The exporters' own binds (the node exporter on the private address, the MySQL
exporter on loopback) are held in the roles' tests; the outside check on a
live host is the owner's step in `RUNBOOK-monitoring.md`.

The program is run with both switches on, so db-t1 and app-t1 are declared
beside edge-t and every firewall of the project is read.
```
