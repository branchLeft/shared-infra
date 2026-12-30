# Comment narrative for `siteTypes.ts`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-10)

```text
The shape of the hostname registry in `sites.ts`.

**This file must not import anything.** The Hetzner Caddy renderer in
`hetzner/edge/` consumes the registry, in its own npm package with its own
dependency tree — an import here would make the registry unreadable from
there. A GCP load balancer (`edge.ts`) used to read it too, until it was
deleted once the GCP estate it described was destroyed; this constraint
predates that and outlives it.
```

## Block 2 (source lines 14-18)

```text
A host name from the estate address plan (`@branchleft/hetzner-host`), not
an address. The renderer resolves it and fails on an unknown name, so a
typo is a failed render rather than a Caddy config proxying to nothing.
```

## Block 3 (source lines 37-44)

```text
The *name* of the Cloud Run service the now-deleted GCP edge (`edge.ts`)
used to route to — a plain string, not a resource reference. Vestigial:
`edge.ts` was deleted once the GCP estate it described was destroyed,
so nothing reads this field any more.
Existing entries keep it rather than have it stripped as a side effect of
that deletion; pruning it from the type and every entry is its own pass.
```

## Block 4 (source lines 46-49)

```text
Vestigial, same reasoning as `cloudRunService` above: the region the GCP
edge's serverless NEG had to match. Nothing reads it any more.
```

## Block 5 (source lines 51-57)

```text
Set for any site with an authenticated authoring surface. With
`trustedSession` only a verified staff session skips AppSec; without it the
edge drops all AppSec rules on the admin API path prefix only, never the
Content API. Why, and what it costs: `sites.md` section "The authoring
exemption".
```

## Block 6 (source lines 59-69)

```text
What the site runs, declared by every entry that has a `privateUpstream`
(a registry test fails for one that does not). `ghost` is a Ghost tenant:
the edge refuses an uploaded script, document or stylesheet under Ghost's
upload paths and sets `nosniff` on every response, because Ghost serves a
tenant's uploads from the tenant's own origin. `nextcloud` is a Nextcloud
instance: the edge gives it a larger throttle budget and keeps its own
normal traffic out of CrowdSec's log scenarios (`hetzner/edge/render.md`,
"Nextcloud profile"). `other` is anything else and gets none of these. Why,
and what it leaves alone: `sites.md` section "What the site runs".
```

## Block 7 (source lines 71-79)

```text
A `ghost` site's media bucket. The edge then answers Ghost's upload paths
(`/content/images/`, `/content/media/`, `/content/files/`) itself, reading
the object from this bucket, so a reader's browser never contacts the
storage host. Absent: those paths reach Ghost, whose S3 adapter redirects
the browser to the bucket. The bucket name is derived from the tenant slug
in `branchLeft/ghost-platform` and copied here by hand, like the port and
the body ceiling. Why: `hetzner/edge/render.md`, "Tenant media".
```

## Block 8 (source lines 81-91)

```text
A signed-in session the edge verifies with the site itself before the
CrowdSec bouncer and AppSec. A request whose session the site confirms is
never refused by an IP ban or an AppSec verdict, and its access-log line is
whitelisted out of every CrowdSec bucket; a request without one, or whose
session the site refuses, is treated as if this field were absent.
`ghost-staff` (a Ghost site only): the staff session cookie on `/ghost/*`,
checked against that site's own Ghost. Ghost members are never trusted.
Why, and what still protects a stolen session: `hetzner/edge/render.md`,
"Verified sessions".
```

## Block 9 (source lines 93-97)

```text
Maximum request body the edge accepts, as a Caddy size string in binary
units (`MiB`, never `MB`). Required for every site served. Why and where
the value comes from: `sites.md` section "The request body ceiling".
```

## Block 10 (source lines 99-102)

```text
One literal path the edge answers itself, never proxied: `POST` gets an
empty 204, any other method 405. It runs before AppSec. See `render.md`.
```

## Block 11 (source lines 104-114)

```text
An allow-list of request paths for a site whose upstream also serves a
management surface that must not be public (the sign-in service). Set, the
edge proxies a request only when its path matches one of these, and answers
404 itself to every other path, after the throttle and CrowdSec and before
AppSec and the upstream. Each entry is a plain literal path, or a literal
prefix ending in `/*`. The private listener the entry names is untouched, so
a client on the private network still reaches every path. Why a list and not
a deny-list, and what it lets through: `hetzner/edge/render.md`, "`siteBlock`:
public path allow-list".
```

## Block 12 (source lines 116-121)

```text
Like `publicPaths`, for paths that carry static or public content on a read
and an authenticated write on the same prefix: only `GET` and `HEAD` are
proxied on these, and any other method is answered 404 by the edge. Needs
`publicPaths` to be set.
```

## Block 13 (source lines 123-128)

```text
The path the uptime probe requests on each of this site's hostnames, for a
site that answers 404 at `/` by design. Absent, the probe requests the root
(or `/healthz` for a signed object gateway). Must be a path the site's
`publicPaths` lets through: a registry test fails for one it does not.
```

## Block 14 (source lines 130-136)

```text
One literal path of a site that exists only to receive signed callbacks
from an outside sender. Set, the edge proxies `POST` on that path alone,
answers 405 to any other method on it and 404 to every other path, and
throttles it in a zone of its own. Why, and what it lets through:
`hetzner/edge/render.md`, "`siteBlock`: inbound webhook".
```

## Block 15 (source lines 138-146)

```text
Set on a site that is a signed object-store gateway: a service that speaks
path-style S3 requests signed by the client, and answers `/healthz` and
`/readyz`. The edge then forwards only those request shapes, byte for byte
(it rewrites no path and touches no header the signature covers), never
caches a response, and answers 404 or 405 itself to everything else. Why,
and what it lets through: `hetzner/edge/render.md`, "`siteBlock`: signed
object gateway".
```

## Block 16 (source lines 148-154)

```text
Where the Hetzner edge proxies this site. Absent means the site has no
private-network backend yet: it is skipped entirely by the Caddy renderer,
which is what keeps the edge from requesting a certificate for a hostname
it could not serve — a failed HTTP-01 validation loop costs Let's Encrypt
failure budget for the whole account, not just for that hostname.
```

## Block 17 (source lines 166-171)

```text
A hostname the Hetzner edge answers directly with a fixed page, or a fixed
set of text files, proxying nowhere. Always rendered, never proxied;
hostname and addressing only. Why it is distinct from `EdgeSite`: `sites.md`
section "Static sites".
```

## Block 18 (`PathRoute` and `EdgeSite.pathRoute`)

```text
One literal path of an existing site that goes to a different private
upstream, for the one case where a single hostname fronts two services and the
second is reached on one method and one path only. The edge proxies `method`
on `path` to `upstream` under the route's own `requestBodyMaxSize`; the same
path with any other method is answered 405 by the edge and reaches neither
upstream; every other request on the site is exactly what it was. The path is
matched against the request target as the client sent it, so a different case,
a trailing slash, an escape or a dot segment is not the route. The route sits
inside the site's own throttle, CrowdSec and AppSec: nothing on it is exempt.
Not a general router: it cannot be combined with `publicPaths`,
`publicReadOnlyPaths`, `inboundWebhookPath`, `signedObjectGateway`,
`trustedSession`, `injectionWafPreviewOnly` or a Ghost or Nextcloud backend,
and it cannot share a path with `discardRoute`. Why, and what it lets through:
`hetzner/edge/render.md`, "`siteBlock`: path route".
```

## Block 19 (`EdgeSite.refusedPaths`)

```text
Paths inside `publicPaths` that the edge still answers 404, for a page the
upstream serves under a public prefix and the estate does not use. Same form as
a `publicPaths` entry. Needs `publicPaths`; an entry outside it, or one that
would cover a whole `publicPaths` entry, refuses to render. Why:
`hetzner/edge/render.md`, "`siteBlock`: public path allow-list".
```

## Block 20 (`EdgeSite.rateLimitEvents`)

```text
The general throttle's budget for this one site, in the usual 60-second
window, for a site whose ordinary page makes more requests than the general
figure allows. Absent on every other site. The renderer accepts a whole
number above the general figure and no higher than the Nextcloud one, so the
field can neither switch the throttle off nor tighten it by accident. The
measurement behind each use: `hetzner/edge/posture.md`, "Photo album throttle".
```
