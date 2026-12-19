# Comments moved from `render.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/**`)

```text
The file-snapshot assertions at the bottom are not snapshots in the usual
sense: `stack/` is the directory copied onto the edge host, so those three
files *are* the deployment. Writing them through Vitest is what makes
"regenerate" and "prove the committed copy is current" the same mechanism,
with no second tool to install and nothing that can render on one machine and
not another. `pnpm run render` updates them; `pnpm run test` fails if they drift.
```

## Block 2 (above `const withoutErrorBlock = (block: string): string =>`)

```text
A top-level block's text without its site-level `handle_errors`, which answers
only an error Caddy writes itself (the page `blockedPage.test.ts` holds). The
assertions that take a block as the answer to a request read the route, not it.
```

## Block 3 (above `it('every real entry declares a privateUpstream, or claims no hostnam...`)

```text
`servableSites` skips a site with no `privateUpstream` -- that is the
only field that makes an entry reachable now that `edge.ts` (the GCP
edge `cloudRunService` used to route through) is gone, removed once it
described infrastructure that no longer existed. A registry entry with
no `privateUpstream` looks like a configured site but serves nothing.

The one allowed exception is a placeholder entry the owner has not named
yet: it also claims no hostname, so it cannot look configured while serving
nothing. An entry that claims a hostname and has no upstream still fails.
```

## Block 4 (above `for (const later of ['rate_limit', 'appsec @inspected', 'reverse_prox...`)

```text
This asserts TEXTUAL position and nothing about runtime behaviour.
Measured against Caddy v2.11.4, `request_body` does not short-circuit
the handler chain: the rate limiter, AppSec and the upstream connection
all still run. Ordering is convention here, not a boundary -- do not
cite this test as evidence that an oversized body is cheap to reject.

It still earns its place: asserting only `< reverse_proxy` stayed green
with the directive moved after the chain, so the weaker form proved
nothing at all, not even about position.
```

## Block 5 (above `let served = 0;`)

```text
The `served` count is asserted because the earlier form of this test
guarded on `injectionWafPreviewOnly && privateUpstream`, which matched
ZERO entries -- website has the upstream but not the flag, blog has the
flag but no upstream. The loop body never ran, and removing the
renderer's refusal left it green. A registry guard that cannot fail is
worse than none: it reads as coverage.
```

## Block 6 (above `const rendered = render(ENFORCING);`)

```text
Express's default router (strict: false) treats a trailing slash as the
same route, so a matcher that only listed the bare path would let an
attacker who appends '/' spend the general 200/60s zone instead of this
one. A '*' suffix would close that gap too, but would also swallow any
longer, unrelated path sharing this prefix -- exact enumeration is the
narrower fix.
```

## Block 7 (above `const rendered = render(ENFORCING, [`)

```text
Caddy has no "reference a zone declared elsewhere" syntax, so each site's
route carries its own full declaration -- but caddy-ratelimit's zone
registry is keyed by name and shared process-wide (`LoadOrStore`), so
repeating the identical name attaches every site to the same counter
rather than giving each its own, which is what makes this control see a
client across tenant hostnames. `zone one_per_ip` / `zone two_per_ip`
below prove the *general* throttle does the opposite on purpose.
```

## Block 8 (above `const rendered = render(ENFORCING);`)

```text
A bare `:8080` address matches every Host, so tripping the throttle
there exercises no host routing whatsoever. This second address is the
only way to prove, before a tenant hostname resolves here, that a
request reaches the throttle *through* Caddy's site selection -- the
path a real request actually takes.
```

## Block 9 (above `const rendered = render({ ...ENFORCING, rateLimit: 'enforcing' });`)

```text
The shared magic-link zone is the property under test in §8b(4): a
budget spent on the bare port must already be spent when the same client
arrives on the host-qualified address, which is exactly what Ghost's
per-instance limiter cannot do. The *general* throttle keeps separate
zones, matching how real sites treat it.
```

## Block 10 (above `for (const posture of [DETECT_ONLY, ENFORCING]) {`)

```text
The whole discriminating power of RUNBOOK-edge.md §8b(4a). Without the
marker the catch-all answers a host-qualified request identically when
the host-qualified block is missing, so the check would pass against an
undelivered config. Asserted in the committed posture too, not only the
fully-enforcing one, because that is the config actually on the host.
```

## Block 11 (above `describe('the two throttles are independently switchable', () => {`)

```text
The two throttles are the same Caddy module protecting different things at
opposite risk profiles, and they were briefly gated behind one flag — the
magic-link directive nested inside the general one's conditional. That made
the narrow, well-derived control unreachable without also enabling a
general threshold inherited from a Cloud Armor rule that has never
enforced. These four assertions are what stop them being recoupled: each
posture is rendered and checked for the presence of one and the absence of
the other, in both directions.
```

## Block 12 (above `it('emits the magic-link matcher wherever it emits the directive that...`)

```text
The matcher is gated separately from the directive that references it, so
this is the assertion that catches the two drifting apart. A rendered
`rate_limit @members_magic_link` whose `@members_magic_link` matcher was
not emitted is a Caddyfile that fails to load — the flip would take the
whole edge down rather than throttle one path.
```

## Block 13 (above `const rendered = render(DETECT_ONLY);`)

```text
`appsec_fail_open` takes no argument and `appsec_max_timeout` is not a
token at all -- both were written from upstream's option table, which
disagrees with upstream's own Caddyfile parser. A whole-file load is the
only thing that catches this, so the CI job that runs `caddy validate` is
the real gate; these two are the cheap reminder of which spelling won.
```

## Block 14 (above `it('is what the committed posture says, so enforcement cannot arrive ...`)

```text
Exact equality against a literal, not a containment check, and the literal
is spelled out here rather than reusing a named constant. Every field of
the committed posture is a decision about what the edge does to live
traffic, so changing one has to change this line too — which is what makes
a posture flip impossible to land as an incidental diff, and impossible to
arrive at by redeploying an unchanged tree.
```

## Block 15 (above `rateLimit: 'enforcing',`)

```text
On, by the owner's ruling (2026-11-03,
"Turn it on") at the parity value, RATE_LIMIT_EVENTS per
RATE_LIMIT_WINDOW_SECONDS per direct peer address, answered 429. It
throttles every block built through protectionChain: site, redirect,
static and probe blocks, never the :9091 metrics listener. The tree
claims no key or threshold safety; the owner-run pre-apply check in
RUNBOOK-edge.md §10a (percentile and bridge-address share) gates the
live step, not this assertion.
```

## Block 16 (above `describe("the committed posture's general throttle", () => {`)

```text
The committed posture's general per-IP throttle (owner ruling of 2026-11-03,
"Turn it on"). `protectionChain` is called by the
site, redirect, static and probe blocks, so the one `rateLimit` field
throttles all of them; only the :9091 metrics listener is exempt. Each kind
is counted separately from the registries, never from a hard-coded total, so
a block that stops calling `protectionChain` fails on its own kind.

This asserts the shape of the directive in the committed posture. It claims
nothing about whether the key or the threshold is safe for real traffic: that
is the owner-run pre-apply check in RUNBOOK-edge.md §10a.
```

## Block 17 (above `describe("the committed posture's IP-decision handler", () => {`)

```text
The committed posture's IP-decision handler and the checker's failure
behaviour. Each throttled block kind is counted from the registries, never
from a hard-coded total, so a block that stops calling `protectionChain`
fails on its own kind. The decision on a slow or unreachable checker is
"let the request through": the assertions below pin each token that makes
that so, because the bouncer's default for the AppSec half is the opposite.
```

## Block 18 (above `const HANDLER = /^\t\tcrowdsec(?: @edge_untrusted)?$/gm;`)

```text
The handler only: two tabs deep, bare or skipping a verified session
(render.md, "Verified sessions"). The global options block is one tab deep
with a brace.
```

## Block 19 (above `expect(globalBlock).toMatch(/^\t\tenable_caddy_metrics$/m);`)

```text
Without this flag the bouncer registers none of its counters in Caddy's
registry, so `crowdsec_appsec_lapi_requests_failures_total` never
reaches the metrics listener and AppSecFailingOpen, in
hetzner/monitoring, reads an absent series: silent, like a healthy
edge. A bare flag: the parser rejects an argument.
```

## Block 20 (above `describe('the shared tenant domain files', () => {`)

```text
The two describe blocks that used to live here ('parity with the edge
this one replaces' and 'the parity artifact') read edge.ts and
CLOUD-ARMOR-BASELINE.md from disk to guard against this renderer drifting
from the GCP edge it was replacing. Both files were deleted once the GCP
estate they described was destroyed, so there is nothing left for this
renderer to stay in parity with. RATE_LIMIT_EVENTS and RATE_LIMIT_WINDOW_SECONDS are still
exercised directly above, against the rendered output; the TLS floor is
covered by the 'protocols tls1.2 tls1.3' assertion above too.
```

## Block 21 (above `it('renders a configuration CI can load before anything depends on it...`)

```text
Committed but never deployed. The posture flip is designed to be reviewed
as the literal configuration the host will run, which is worth nothing if
that configuration is first parsed by a Caddy binary on the day it is
flipped. CI loads this file through `caddy validate` alongside the live one,
so a directive that only appears under enforcement fails now rather than
during the flip.
```

## Block 22 (above `const sniffSafe = (block: string): boolean => {`)

```text
An unlisted upload type (`.txt`, `.json`, ...) is proxied, so it has to
carry nosniff: an unconditional header in the route, ahead of the proxy,
and one on the errors Caddy writes itself, outside the route.
```

## Block 23 (above `describe('the sign-in service public path allow-list', () => {`)

```text
Why: render.md, "`siteBlock`: public path allow-list". The sign-in service serves its
administration console and its management APIs on the same listener as its OIDC
endpoints, so the public hostname forwards an allow-list and the edge answers 404 to
the rest. What a path matcher does is Caddy's; these tests read the matcher the
renderer emitted and judge requests by it, so a path that reopens fails here.
```

## Block 24 (above `const verdict = (block: string, method: string, rawUri: string): stri...`)

```text
What the edge does with one request, read from the rendered block: refused (400 or
404) or proxied to the upstream. Caddy's `path` matcher is case-insensitive, ignores
the query, and treats a trailing `/*` as a prefix.
```
