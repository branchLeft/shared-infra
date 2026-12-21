# Comments moved from `render.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const GHOST_SETUP_PATHS = [`)

```text
Ghost's first-run owner setup, in the unversioned
form and the versioned form (`/ghost/api/<version>/admin/...`). A fresh
Ghost has no owner, and this route creates one for whoever calls it first.
Caddy's path matcher lowercases, cleans dot segments and decodes escapes
before matching, and `*` stops at a slash, hence the `/*` forms for deeper
paths. Why: `render.md`.
```

## Block 2 (above `const GHOST_SETUP_METHODS = ['POST', 'PUT'];`)

```text
POST is the claim and PUT is the second setup step. GET is the status read
Ghost's own admin sign-in makes before it shows a form, so refusing it would
break every tenant's admin login.
```

## Block 3 (above `const UPLOAD_PATH_PREFIXES = ['/content/files/', '/content/images/', ...`)

```text
Ghost serves what a tenant uploads from the tenant's own origin, under these
three prefixes, so an uploaded `.js` satisfies `script-src 'self'` and an
uploaded `.html` or `.svg` is a document that runs script. The edge refuses
the request for any file of an active type below them. Why, and why a
refusal and not a download: `render.md`.
```

## Block 4 (above `const UPLOAD_REFUSAL_STATUS = 403;`)

```text
Over the path as received: any depth below a prefix, any case, any run of
slashes. The glob matchers cover what Caddy cleans (dot segments, escapes)
that this one does not.
```

## Block 5 (above `const PROBE_LOG = '/var/log/caddy/probe.log';`)

```text
The probe listener's log, deliberately a different file: CrowdSec acquires
the access log above, and a rate-limit verification run is several hundred
rejected requests from one address in a minute. Fed into the same pipeline it
would read as probing and ban the address the host's own container traffic
arrives from.
```

## Block 6 (above `const METRICS_PORT = 9091;`)

```text
Port carrying Caddy's own Prometheus metrics, on a listener separate from
every public site. Compose publishes it on `edge1`'s private address only
(`../monitoring/stack/compose.yml`'s Prometheus scrapes it from there) --
never on the public interface, and never through the site blocks above, so
a metrics request cannot reach it by way of a hostname a client controls.
```

## Block 7 (above `const CROWDSEC_LAPI_URL = 'http://crowdsec:8080';`)

```text
Service names on the Compose network. The AppSec component is an HTTP server
inside the CrowdSec agent, on its own port; neither is published off that
network.
```

## Block 8 (above `const APPSEC_MAX_BODY_BYTES = 65536;`)

```text
Bodies larger than this are not forwarded to AppSec. Media upload through the
Ghost admin API is tens of megabytes, and copying that into a WAF on a 2-vCPU
edge costs more than the inspection is worth on a binary payload.
```

## Block 9 (above `const APPSEC_TIMEOUT = '1s';`)

```text
Bounds the added latency of an AppSec verdict. The token is `appsec_timeout`;
upstream's README documents `appsec_max_timeout`, which its own Caddyfile
parser rejects. Read the parser, not the table.
```

## Block 10 (above `const ACME_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';`)

```text
Certificate issuance is pinned rather than left to Caddy's default issuer
list, whose fallback is a second CA that has not been through the supplier
rubric every other component here has.
```

## Block 11 (above `const APPSEC_CONFIG_OUT_OF_BAND = 'crowdsecurity/crs';`)

```text
Out-of-band AppSec configuration: OWASP CRS, evaluated after the request has
been answered, feeding the scenario that bans a repeat offender. Loaded in
every posture, because detection is what the detect-only period is for.
```

## Block 12 (above `const APPSEC_CONFIG_GHOST_ADMIN = 'branchleft/ghost-admin-previews';`)

```text
Our own AppSec configuration: hooks only, no rules. It narrows two Core Rule
Set rules on one Ghost admin request shape and nothing else. Named first in
the acquisition, because CrowdSec merges the named configurations in order
and the last one's options (`default_remediation`) win; the hub's stay last.
Why, and what it narrows: `render.md`, "Ghost admin preview exclusion".
```

## Block 13 (above `const GHOST_PREVIEW_CRS_RULE_IDS = [920420, 920180] as const;`)

```text
The Core Rule Set rules Ghost admin's design and announcement-bar previews
trip, found by replaying the request in CI (`test_crowdsec_replay.py`):
920420 (request content type not allowed: `text/html`) and 920180 (a POST
with no Content-Length, which is how the bouncer forwards a bodiless POST).
```

## Block 14 (above `const GHOST_BRUTE_FORCE_SCENARIO = 'branchleft/ghost-admin-login-brut...`)

```text
Our own scenario that bans an address for repeated failed Ghost admin
sign-ins and admin API key failures. Its name is deliberately not
`HUB_ADMIN_PROBING_SCENARIO`, so the post-overflow that silences that one
never drops it. Why, and
what each number is: `render.md`, "Ghost admin brute force".
```

## Block 15 (above `const GHOST_BRUTE_FORCE_CAPACITY = 9;`)

```text
The tenth failure inside the bucket bans (capacity 9), and one failure drains
every 30 seconds. Ghost's own limiter allows five sign-in attempts per address
and then answers 429, so a person who mistypes does not reach ten; a burst does.
```

## Block 16 (above `const GHOST_FAILED_SIGNIN_STATUSES = [401, 404, 422, 429] as const;`)

```text
The statuses Ghost answers a failed sign-in (`POST /ghost/api/admin/session/`)
with: 422 a wrong password, 404 an unknown email address, 401 no credentials
or a locked account, 429 its own limiter. Not 403: a right password from a new
device is answered 403 (2FA_NEW_DEVICE_DETECTED) and is not a failure.
```

## Block 17 (above `const HUB_ADMIN_PROBING_SCENARIO = 'crowdsecurity/http-admin-interfac...`)

```text
The hub scenario that reads a 403 or 404 on any path containing `/admin` as a
probe. Ours below reads the same requests; this one is silenced so that only
ours bans.
```

## Block 18 (above `const ADMIN_PROBING_SCENARIO = 'branchleft/http-admin-interface-probi...`)

```text
Our copy of the hub's admin-interface probing scenario, which does not count
Ghost's own admin API on a Ghost hostname. The only admin-probing scenario
that bans. Why: `render.md`, "Ghost admin API and admin-interface probing".
```

## Block 19 (above `export const TRUSTED_SESSION_VAR = 'edge_trusted';`)

```text
The Caddy variable a verified session sets, and the top-level access-log
field it is written to. Only the verification call's 2xx JSON answer sets it
to `1`. Why it cannot be forged from a request: `render.md`, "Verified
sessions".
```

## Block 20 (above `const GHOST_STAFF_VERIFY_URI = '/ghost/api/admin/users/me/?';`)

```text
Where a Ghost staff session is checked: Ghost's own "who am I" endpoint,
which answers 2xx JSON only for a signed-in, origin-matching, verified staff
session. The trailing `?` empties the query, so nothing the client sent
reaches Ghost's handler but the headers.
```

## Block 21 (above `const HOSTNAME = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(...`)

```text
A hostname is written straight into a Caddyfile site address, where a space
or a brace would start a new address or a new block. The registry is
reviewed, so this is not the control that stops a hostile entry — it is what
stops a malformed one from producing a config that parses into something
other than what the entry says.
```

## Block 22 (above `const NOT_AN_UPSTREAM = new Set(['mx1']);`)

```text
`mx1` is not behind this edge and never can be: it lives in its own hcloud
project, and networks do not span projects, so it has no address on the
plan this renderer resolves against. Named here anyway, because it is a
plausible thing to type and the message it earns says why rather than
`unknown upstream host`.
```

## Block 23 (above `const EDGE_HOST = 'edge1';`)

```text
`edge1` is this host, so it is refused as an upstream except on the ports a
service on this host is deliberately published for: the monitoring stack's
pager (2586) and the Sweego receiver's webhook port (18080, the
`sweego_receiver_port` of `ansible/owner_vars/edge1.yml`). The receiver's
drain port (18081) is never listed: it is reachable from ops1 alone, and an
edge upstream on it would put it on a public route. Any other port on its own
address is the edge's own listener (a proxy loop) or an internal service
(Grafana, Prometheus) that must not be exposed by a registry typo. Widening
this is a decision, not a convenience.
```

## Block 24 (above `function paramNamePattern(): string {`)

```text
The one place the parameter name is spelled. Each character is itself or its
percent form, with either hex case accepted for the percent form; letters stay
case-sensitive. Uses no backslash or brace, so Caddyfile quoting leaves it alone.
```

## Block 25 (above `const LOG_RETENTION = '720h';`)

```text
Retention of every edge log, set explicitly rather than left to Caddy's own
defaults. The owner decided 30 days on 2026-08-24: well inside the 90-day
ceiling the website privacy notice commits to, and far
longer than abuse investigation or incident response needs. Caddy's default
happens to be about 90 days, so leaving it unset would keep the notice true by
coincidence rather than by policy.
```

## Block 26 (above `const LOG_ROLL_AT = '00:00';`)

```text
Rotation. `roll_keep_for` only prunes files that have already been rolled, so a
roll must happen even on a quiet edge. `roll_at 00:00` (UTC) rolls daily on the
clock; `roll_interval` would not, because it rolls only on the next write. Caddy
v2.11.4 accepts `roll_at` (github.com/DeRuina/timberjack v1.4.2, rotation on a
background timer). The count is 31, so 30 daily rolls are kept: Caddy's default
of 10 would cap a daily roll at 10 days and silently shorten the retention.
```

## Block 27 (above `function redactingFormat(): string[] {`)

```text
The encoder every edge log shares: Caddy's JSON, with the break-glass parameter's
value replaced in the fields the token can reach. Unindented, so each caller
nests it at its own depth.
```

## Block 28 (above `function defaultLogDirective(): string[] {`)

```text
Caddy's default logger, set in the global options. Two lines reach it that no
site's `log` block sees: the `http.log.error` line written when a handler fails
(a 502 from a refused upstream), which carries the whole request including its
URI and headers, and the line for a request whose Host matches no site block.
Left alone it writes both to stderr, and so to the container log, with a
break-glass token in clear. Same encoder and fields as `logDirective`, so no log
path the token can reach is left unfiltered. See render.md
§"defaultLogDirective: the error and no-site lines".
```

## Block 29 (above `const HSTS_VALUE = 'max-age=31536000; includeSubDomains';`)

```text
`max-age=31536000` (365 days) with `includeSubDomains` is the standard
baseline every browser vendor documents for this header. `preload` is
deliberately absent -- submitting to a browser's preload list is a
separate, slow-to-reverse decision (removal takes months to propagate),
not a rendering default this file should choose unilaterally.
```

## Block 30 (above `const STATIC_SITE_CONTENT: Record<string, string> = {};`)

```text
Page content for each `StaticSite` in `sites.ts`, keyed by `name`. Kept as
a map rather than a field on `StaticSite` itself so that registry (hostname
and addressing) and content stay in separate files, the same split the
rest of `sites.ts` draws.
```

## Block 31 (above `function ghostSetupRefusal(): string {`)

```text
Answers the matcher above with a refusal and nothing else. After the
protection chain on purpose: a client probing for an open setup is
throttled, and CrowdSec still sees it, rather than being answered for free.
```

## Block 32 (above `function uploadGuard(): string[] {`)

```text
The refusal of an uploaded file a browser would run, as lines for a Ghost
site's `route`. Two overlapping matchers, each followed by a 403: Caddy's
cleaning, case-insensitive `path` (a nested `route` makes the prefix and the
extension an AND, since two `path` lines in one matcher are an OR), and a
`path_regexp` over the path as received. Every method is refused. Placed
after the protection chain, so a client probing for an upload is throttled
and CrowdSec still sees it. The refusal names active types only; `nosniff`
(below) is what covers every other type Ghost lets a tenant upload.
```

## Block 33 (above `export const WIDGET_ASSET_PATH = '/bl-assets/';`)

```text
Ghost's front-end widgets (Portal, search, comments, the announcement bar,
the signup form, the admin toolbar), served from the tenant's own hostname so
a reader's browser contacts no CDN. The files are the pinned bundles of
`branchLeft/ghost-platform`'s `widgets/dist/`, baked into the edge image at
`/srv/bl-assets/` by `hetzner/edge/Dockerfile`; the tenant environment names
them as `<siteUrl>/bl-assets/<file>`. A name the image does not hold is a
404 from here, never passed to Ghost. The cache is an hour, not a year: the
names are not content-addressed, and a re-pin replaces the bytes under them.
Why each line: `render.md`, "Widget assets".
```

## Block 34 (above `const MEDIA_PATHS = ['/content/images/*', '/content/media/*', '/conte...`)

```text
A Ghost tenant's uploads (`/content/images/`, `/content/media/`,
`/content/files/`) answered from the tenant's own hostname by fetching them
from its object-storage bucket, so a reader's browser contacts no storage
host. Ghost's S3 adapter answers these paths with a 301 to the bucket; this
route answers first, and a bucket object is read exactly as Ghost would have
linked it (path-style, key = the request path). Only `GET` and `HEAD`, never
a client query string (an S3 query selects a version or a sub-resource), never
a cookie or credential, and none of the bucket's own response headers. A
missing object is a 404 here; a missing resized copy (`/content/images/size/`)
is first asked of Ghost, which makes it, and then read again from the bucket,
once. Why each line: `render.md`, "Tenant media".
```

## Block 35 (above `const MEDIA_TRAVERSAL_EXPRESSION = [`)

```text
Three reads of the one request, because the bucket path is built from the
decoded one (`{http.request.uri.path}`) and Caddy's `path` matcher cleans
its own copy, so no single read sees every form. The URI as received: a
`..` segment, plain or percent-encoded, after a slash plain or encoded.
The decoded path: a `..` segment, however the separators and dots were
written. The decoded path again: an escape left in it (`%2e`, `%2f`, `%25`)
was escaped twice, and the edge's own rewrites (to the bucket after a Ghost
round, to Ghost on a missing resized copy) read it a second time into a
dot segment. Ghost writes no `%` into an upload's name.
```

## Block 36 (above `function nosniffDirective(): string[] {`)

```text
`nosniff` on every response of a Ghost-backed site, deferred (`>`) so it
replaces Ghost's own copy instead of doubling it. The extension refusal
cannot list every type Ghost accepts (`.txt`, `.md`, `.json`, `.pdf`, `.zip`,
`.py` too), and a browser runs a same-origin `<script src>` of any response
not typed image, audio, video or text/csv unless this header is set.
```

## Block 37 (above `function membersMagicLinkRateLimitDirective(): string[] {`)

```text
The tighter, second throttle on top of the general per-site one above.
Independent zone, independent counter: a client can spend its general
budget on ordinary page requests and still trip this one separately on the
one path that costs mx1 deliverability rather than edge compute.
```

## Block 38 (above `function membersMagicLinkHourlyRateLimitDirective(): string[] {`)

```text
The longer, hourly cap on the same path. Its own zone and its own counter, so
the per-minute budget and this one are independent; the same matcher, so it
applies to exactly the requests the per-minute throttle sees.
```

## Block 39 (above `function webhookRateLimitDirective(zone: string): string[] {`)

```text
The tight, dedicated throttle of an inbound-webhook site, in a zone no other
block names and keyed on the direct peer like the others. Not keyed on
posture: it guards a route that is public the moment it exists, so no
setting in `posture.ts` can switch it off. See `render.md`.
```

## Block 40 (above `verification?: string[];`)

```text
The session verification (`sessionVerification`), placed after the
throttles and before the bouncer. When present, the bouncer and AppSec
run only on a request it did not verify.
```

## Block 41 (above `if (posture.rateLimit === 'enforcing') {`)

```text
Two independent conditions, not one nested in the other. The magic-link
throttle protects mx1's deliverability and the general one sheds load off
two vCPUs; they are the same Caddy module at opposite risk profiles, and
nesting them meant the narrow control could not be enabled without the
broad one.
```

## Block 42 (above `function sessionVerificationMatchers(site: EdgeSite): string[] {`)

```text
Site-scope matchers for a site whose sessions the edge verifies: which
requests are worth a verification call, and which were not verified. Why:
`render.md`, "Verified sessions".
```

## Block 43 (above `if (site.trustedSession === undefined) {`)

```text
The verification call, written out as `reverse_proxy` by hand rather than
`forward_auth`: `forward_auth` sends a non-2xx answer to the browser, which
would break Ghost's own sign-in page for an expired cookie. Here a 2xx JSON
answer sets the variable and any other answer leaves it at 0; either way the
request carries on down the route. `method GET` drops the body from the
verification call only; the request itself keeps it. Why each line:
`render.md`, "Verified sessions".
```

## Block 44 (above `const PUBLIC_PATH_DOT_SEGMENT_REGEXP =`)

```text
A `.` or `..` segment in the path of the request as it arrived, written
literally or percent-encoded, with the separator before or after it also
literal or encoded (`%2F`). Wider than `GATEWAY_DOT_SEGMENT_REGEXP`, which
reads only a literal separator: a path allow-list is judged on a path with its
dot segments resolved while the upstream is sent the path as written, so a
request that could resolve either way is refused outright. No sign-in request
carries one. Matched on the original URI for the reason the gateway's is.
```

## Block 45 (above `const PUBLIC_PATH_PATTERN = /^\/(?:[A-Za-z0-9_~.-]+\/)*[A-Za-z0-9_~.-...`)

```text
A path an allow-list entry may name: a literal path, or a literal prefix
ending in `/*`. No other wildcard, no dot segment, nothing that is not a plain
URL path character, so an entry can only ever widen by a whole segment tree.
```

## Block 46 (above `function publicPathRefusal(site: EdgeSite): { matchers: string[]; res...`)

```text
The matchers and answers of a site's public path allow-list
(`EdgeSite.publicPaths`), or nothing for a site without one. The answers
are placed before AppSec, after the throttle and the bouncer, so a request for
a path that is not public is counted against its address and refused without
reaching a WAF or the upstream. Why: `render.md`, "`siteBlock`: public path
allow-list".
```

## Block 47 (above `function webhookSiteBlock(`)

```text
A site that only receives signed callbacks (`EdgeSite.inboundWebhookPath`).
Deliberately not a Ghost block with a path matcher added: it carries none of
the Ghost matchers, so it names no zone, matcher or path of the login-mail
route. Why each line is where it is, and what it lets through: `render.md`.
```

## Block 48 (above `const GATEWAY_READ_METHODS = ['GET', 'HEAD'] as const;`)

```text
The request methods a signed object gateway is sent: the reads, `PUT` for an
object and a multipart part, `POST` for the multipart calls, `DELETE` for a
lock object. Any other method is answered by the edge. Why each, and what the
gateway itself still refuses: `render.md`, "`siteBlock`: signed object gateway".
```

## Block 49 (above `const GATEWAY_PATH_REGEXP = '^/[^/]+(?:/.*)?$';`)

```text
A path-style request is `/<bucket>` or `/<bucket>/<key>`: one non-empty first
segment. `/` (a bucket listing) and `//x` (an empty first segment) are not
request shapes the gateway serves, so they do not match. The probe paths
match too, which is why a write to one is answered before this matcher is
reached.
```

## Block 50 (above `/**`)

```text
A `.` or `..` segment in the path of the request as it arrived, written
literally or percent-encoded. Matched on the original URI and not with
`path_regexp`, because Caddy matches `path` and `path_regexp` against the path
with its dot segments already resolved while it proxies the path as it was
sent: a request for `/bucket/..` is matched as `/` and forwarded as
`/bucket/..`. A signature covers the path as the client canonicalised it, so
a server that resolves dot segments differently from the client reads a
different object than the one the client signed for. The expression carries
no brace, because a placeholder reads one.
```

## Block 51 (above `const GATEWAY_DIAL_TIMEOUT = '5s';`)

```text
Upstream timeouts of a gateway route. A checkpoint is a few hundred
kilobytes, so neither bound is generous: the dial is a hop on the private
network, and the first response byte of a state write is bounded by the
object store behind the gateway.
```

## Block 52 (above `function gatewaySiteBlock(site: EdgeSite, hostnames: string[], postur...`)

```text
A signed object gateway (`EdgeSite.signedObjectGateway`). Deliberately not the
generic block with matchers added: it carries none of the Ghost matchers, and
it forwards a request unchanged or answers it itself. It sets no `header_up`,
rewrites no path and strips no query parameter, because the client's
signature covers the method, the path, the query and the signed headers, and
the gateway recomputes it. Why each line is where it is: `render.md`.
```

## Block 53 (above `if (posture.membersMagicLinkRateLimit === 'enforcing') {`)

```text
Defined for every site, not only Ghost tenants: the matcher only ever
matches Ghost's own path, so a non-Ghost site (e.g. the marketing site)
carries an inert matcher rather than needing a flag to opt in. That is
what makes this apply to a future tenant by construction, with no entry
in `sites.ts` needed beyond `privateUpstream`.

Gated on the magic-link field, not the general one: the matcher exists only
to be referenced by `rate_limit @members_magic_link`, so emitting it under
the wrong condition either leaves a dangling reference or an orphan matcher.
```

## Block 54 (above `function staticFilesBlock(`)

```text
Why: a fixed-file hostname with the same TLS, throttle, HSTS and body-size posture as
staticBlock, and its own CSP (no script, style or font of any kind, since a text file
runs none). Each file is one literal path answered with its own media type; every other
path gets 404. Bodies are heredocs, whose lines are not indented, so each body line is
written at column 0 and only the `respond` line carries the block's indentation. See
render.md §"staticFilesBlock".
```

## Block 55 (above `'\trespond 204',`)

```text
Names which block answered. Without it the two probes are
indistinguishable on the wire: a bare `:port` address matches every
Host, so it answers a request for the host-qualified name identically
whenever that block is missing -- and a verification step that passes
with the thing it verifies absent is not a verification step. This is
what makes RUNBOOK-edge.md §8b(4a) discriminating, and it is why the
marker is a plain `header` line here rather than something that depends
on the general throttle zones: those render only under `rateLimit:
'enforcing'`, and a marker has to survive a posture that turns them off.
```

## Block 56 (above `export function metricsBlock(): Block {`)

```text
Serves the metrics `servers { metrics }` above collects. Address is a bare
port, same as `probeBlock` -- Compose, not this file, decides which host
interface it is reachable on. No protection chain: this is not
user-facing traffic, and there is nothing here for the throttle or
CrowdSec to usefully evaluate.
```

## Block 57 (above `'\tservers {',`)

```text
HTTP/3 is off because the host firewall opens tcp/443 and no UDP port.
Left on, Caddy advertises `Alt-Svc: h3` on every response and clients
retry QUIC against a port Hetzner drops upstream — which browsers survive
by falling back, after caching the advertisement and stalling first
connections in a way that looks like anything but a firewall rule.

`metrics` here only turns on collection of the per-server request
counters; it opens no listener of its own. The `metrics` handler in the
dedicated block below is the listener that actually serves them.
```

## Block 58 (above `'\t\tenable_caddy_metrics',`)

```text
A bare flag. Without it the bouncer counts nothing: its own counters of
AppSec calls and failed calls (`crowdsec_appsec_lapi_requests_total`,
`crowdsec_appsec_lapi_requests_failures_total`) are only registered in
Caddy's registry, and so served by the `metrics` listener, when it is on.
The failure counter is the one signal of a request that was let through
uninspected, and it is what AppSecFailOpenSustained in
hetzner/monitoring/render.ts reads.
```

## Block 59 (above `function assertStaticHostnamesAreDistinct(`)

```text
A static site's hostname must not be one an `EdgeSite` already serves --
Caddy would happily bind two site blocks to the same address, and whichever
one it picked would silently shadow the other. Optional and defaulted to
`[]` in `renderCaddyfile` so every existing caller -- committed fixtures
and every test that predates this registry -- keeps rendering unchanged.
```

## Block 60 (above `export function renderAppsecAcquisition(posture: EdgePosture): string {`)

```text
The AppSec acquisition file — the other half of the posture, and the reason
detect-only is a real mode rather than a claim.

In-band versus out-of-band is a property of the AppSec *configuration*, not
of the datasource, so which configurations this file names is what decides
whether a rule can block. Detect-only names only the out-of-band one; the
in-band one is named in every posture past it, with or without the
IP-decision handler.
```

## Block 61 (above `export const EVERY_HOST = 'every-host' as const;`)

```text
Which hostnames a Ghost-specific CrowdSec file narrows to. The estate's edge
serves more than Ghost, so its files name the registry's Ghost hostnames.
`EVERY_HOST` is for an edge on which every site is a tenant's Ghost and the
names are data this repository does not hold (the tenant edge,
`hetzner/edge-t/`): the file then carries no hostname at all, so no name of
the estate can be written into it. Why: `render.md`, "Host scope of the
Ghost files".
```

## Block 62 (above `if (entries === EVERY_HOST) {`)

```text
The hostnames of every Ghost tenant, for the three CrowdSec files below, or
`null` when the scope is `EVERY_HOST`. Each is checked against `HOSTNAME`,
which admits no quote, so it can be written into an expression as a quoted
literal.
```

## Block 63 (above `export function renderGhostAdminAppsecConfig(entries: HostScope): str...`)

```text
The AppSec configuration that lets Ghost admin's previews through the Core
Rule Set without a ban (`APPSEC_CONFIG_GHOST_ADMIN`). Every condition narrows:
out-of-band only, a Ghost hostname, a bodiless POST to the site root with
exactly the preview's content type and the preview header. Any other request,
including the same one with a body, is evaluated by every rule. Why:
`render.md`, "Ghost admin preview exclusion".
```

## Block 64 (above `export function renderHubAdminProbingPostoverflow(): string {`)

```text
The post-overflow whitelist that drops every overflow of the hub's
admin-interface probing scenario, so that `renderAdminProbingScenario`, which
reads the same requests, is the only one that bans. The hub item stays
installed and untouched, so its upgrades are unaffected. The file keeps the
name `ghost-admin-api-postoverflow.yaml` from when it did something narrower:
the lists the edge stack is applied from carry that path. Why:
`render.md`, "Ghost admin API and admin-interface probing".
```

## Block 65 (above `export function renderAdminProbingScenario(entries: HostScope): string {`)

```text
The admin-interface probing scenario: the hub's, line for line, but a 403 or
404 on Ghost's own admin API prefix, on a Ghost hostname and with no dot
segment (literal or percent-encoded), is not counted at all. Not pouring those
requests into the bucket is the point: a post-overflow that drops an overflow
after the fact leaves the scenario's blackhole running, and the blackhole is
kept per address across every host, so three admin API answers would mute the
scenario for that address everywhere for a minute. Why, and what the copy
costs: `render.md`, "Ghost admin API and admin-interface probing".
```

## Block 66 (above `export function renderTrustedSessionWhitelist(): string {`)

```text
The `s02-enrich` whitelist that keeps a verified request out of every
CrowdSec bucket. It drops a Caddy access-log line whose top-level
`TRUSTED_SESSION_VAR` field is `1`, before any scenario reads it. Only Caddy
writes a top-level field: everything a client sends is escaped into the line
under `request`, where `JsonExtract` on a top-level key never looks. Why:
`render.md`, "Verified sessions".
```

## Block 67 (above `export function renderGhostBruteForceScenario(entries: HostScope): st...`)

```text
The scenario that bans an address after repeated failed Ghost admin sign-ins
or admin API 401s (a bad or unknown Admin API key, a wrong sign-in
verification code) on our Ghost hostnames. Separate from the hub's admin
probing scenario so the post-overflow that silences that one cannot drop it,
and from ours, which does not count these paths at all. Why, and the
limits it carries: `render.md`, "Ghost admin brute force".
```

## Block 68 (above `export const REMEDIATION_DIR = '/etc/crowdsec-remediation';`)

```text
Where the two remediation files below are mounted in the CrowdSec container,
outside `/etc/crowdsec` for the reason the acquisition mount gives in
`compose.yml`. `config.yaml.local` points CrowdSec at both.
```

## Block 69 (above `export function renderProfiles(): string {`)

```text
CrowdSec's profiles: every ban lasts the next rung of `BAN_LADDER_MINUTES`,
chosen by how many decisions the address already had within
`BAN_LADDER_WINDOW`. Replaces the image's flat four hours. Why: `posture.md`,
"Ban length", and `render.md`, "Ban length and watch-only scenarios".

One profile for both scopes the image's two default profiles covered, an
address and a range: a decision with no `scope` takes its alert's, so one
document does what the image's two did, and the file stays a single YAML
document.
```

## Block 70 (above `export function renderSimulation(): string {`)

```text
CrowdSec's simulation file: the scenarios in `WATCH_ONLY_SCENARIOS` record
their would-be bans as simulated decisions that no bouncer receives; every
other scenario bans. Why: `posture.md`, "Watch-only scenarios".
```

## Block 71 (above `const NEXTCLOUD_NORMAL_TRAFFIC: readonly { path: string; statuses: re...`)

```text
Nextcloud's own normal traffic that the hub's log scenarios read as probing:
WebDAV sync and file browsing, Talk's API, and previews, avatars and
thumbnails. Each is a path family Nextcloud itself answers, with the
statuses it answers a signed-in client; a 401 is never in a list, so password
guessing still counts. Why each line: `render.md`, "Nextcloud profile".
```

## Block 72 (above `export function renderNextcloudWhitelist(entries: EdgeSite[]): string {`)

```text
The `s02-enrich` whitelist that keeps Nextcloud's own normal traffic out of
every log scenario, on our Nextcloud hostnames only. A request whose path has
a dot segment, encoded or not, is never dropped. Why: `render.md`,
"Nextcloud profile".
```

## Block 73 (above `const GHOST_THEME_INSTALL_METHODS = ['POST'];`)

```text
The two routes that put a theme on disk in Ghost v6.85.0: upload and install.
Both are POST, so the matcher has one method and no GET or PUT. Every other
theme route (list, active, download, activate, delete, custom settings) stays
open. Why, and why these two only: `render.md`.
```

## Block 74 (above `export function ghostThemeInstallRefusal(): string {`)

```text
Answers the theme matcher with a refusal and nothing else, after the protection
chain, as the setup refusal is. A prober of the upload is throttled and seen by
CrowdSec before it is answered. Why: `render.md`.
```
