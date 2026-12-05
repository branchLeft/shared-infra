# Comments moved from `render.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const TENANT_POSTURE: EdgePosture = {`)

```text
The tenant edge's posture, spelled out and not borrowed from the estate's
`POSTURE`: an incident that puts the estate edge back to detect-only must not
move this one, and the reverse. The values are the estate's today.
```

## Block 2 (above `function tenantBanner(text: string): string {`)

```text
Puts this profile's banner on a file the estate renderer made. It refuses a
file that does not begin with the estate's banner, so a change to that banner
fails here and is never carried onto this edge by accident.
```

## Block 3 (above `export function renderTenantCaddyfile(`)

```text
The tenant edge's Caddyfile: the estate's global options and its two probe
listeners, one metrics listener, and the one catch-all. The catch-all answers
every request whose Host no tenant block claims with `UNKNOWN_HOST_STATUS`,
behind the throttle and the CrowdSec bouncer so a scanner walking names is
counted and banned, and not behind AppSec, which has nothing to inspect on a
request that is refused. Tenant site blocks are data the edge reconciles
from the tenant hostname descriptors and are not rendered here.
```

## Block 4 (above `export function renderTenantAdminProbingScenario(): string {`)

```text
The admin-interface probing scenario, with no hostname list: every site this edge
serves is a tenant's Ghost, so a 403 or 404 on the Ghost admin API prefix is never
counted, on any name (`render.md`, "Host scope of the Ghost files").
```

## Block 5 (above `export function renderTenantStack(`)

```text
Every generated file of the tenant stack, by its path under `stack/`. The
hand-written files (`compose.yml`, `crowdsec/config.yaml.local`) are not here.
`ansible/roles/edge_stack` classifies the same paths
(`edge_stack_tenant_crowdsec_files`), and its unit test holds the two lists equal.
```
