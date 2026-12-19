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
request that is refused. A name the routes file holds is redirected to HTTPS.
The tenant site (tenants.ts) is one block with no name; what it serves is data.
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

## Block 6 (above `export function tenantGlobalOptions(askUrl: string = TENANT_ASK_URL): string[] {`)

```text
The global options the tenant site needs. On-demand certificates are asked of the
certificate check before any order is made, and an unreachable check is a refusal.
The one HTTPS server is named, and a request whose Host differs from the name the
handshake asked for is refused with 421, so a certificate for one tenant's name never
carries a request for another's.
```

## Block 7 (above `export function renderTenantHttpsBlock(posture: EdgePosture): Block {`)

```text
The one HTTPS site: a certificate is issued on demand for a name the check admits, and
a request is proxied only to the backend the routes file holds for its Host. A name with
no route is answered 503 after the same throttle, bouncer and AppSec as a routed one.
Everything the estate's Ghost sites carry that does not depend on the tenant is carried
here; what does (the content policy, the gate, the body limit) is data and not yet read.
```

## Block 8 (above `export function tenantAdminOption(): string[] {`)

```text
Caddy reads the routes file only when its configuration is loaded, so the entry program loads
it through Caddy's admin interface after every change. The interface is a unix socket in a
directory only root can enter, not a TCP address: nothing on the network, no tenant, and no
other container on the Compose network can reach it, and no port is published for it. The
directory is mounted from the host at /run/caddy-admin; the program holds the host's end.
```
