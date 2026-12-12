# `render.ts` notes (the tenant edge)

CMT-3 pointer target for `hetzner/edge-t/render.ts`. Update this doc, not a long comment
block, when any of the following changes.

## The tenant profile

edge-t is the tenants project's web edge. It runs the same Compose stack shape as the
estate's edge (Caddy and CrowdSec, one unit `branchleft-compose@edge`, one pin) and is
delivered by the same role, `ansible/roles/edge_stack`, selected by
`edge_stack_profile: tenant`. This directory is that profile's source of truth, as
`hetzner/edge/stack/` is the estate's. The two differ in four ways, each on purpose:

1. **No hostname is written into any file.** The estate's files name the registry's
   hostnames. A tenant's name is data (ISSUE branchLeft/workspace#1802), so this
   profile's renderer takes no registry and no hostname. The three Ghost-specific
   CrowdSec files (the admin preview exclusion and the two scenarios, admin-interface probing
   and admin brute force) are rendered with the `EVERY_HOST` scope
   (`hetzner/edge/render.md`, "Host scope of the Ghost files"). `render.test.ts` scans every
   rendered and every committed file for every name the estate registry serves or
   redirects, and for the estate's domain, and fails on one.
2. **One catch-all, and one tenant site that holds no name.** The Caddyfile has the same
   global options and probe listeners as the estate's, a metrics listener, one block on `:80`
   that answers every request no route claims with 503 (the throttle and the bouncer in
   front, no AppSec, which has nothing to inspect on a refused request), and one block on
   `:443`, the tenant site. Both read the routes file the host holds (see "Tenant names are
   data"); with no route the edge answers 503 for every name, redirects none and serves
   nothing. The `:80` catch-all is what an unregistered name keeps getting, and the tenant
   site completes a handshake only for a name the certificate check admits.
3. **Fewer CrowdSec files.** The Nextcloud profile and the verified-session whitelist are
   the estate's and have no tenant counterpart yet: nothing on this edge is Nextcloud, and
   no site here verifies sessions with the edge. Compose does not mount a `parsers`
   directory for the same reason.
4. **This host's address and name.** The metrics ports are published on
   `TENANTS_HOST_IPS.edgeT`, and CrowdSec's hostname is `edge-t`.

The posture is spelled out in `TENANT_POSTURE`, with the estate's values today, so a
posture change on one edge does not move the other.

## Tenant names are data

No file here holds a tenant's name or backend. Two things the host holds decide what this edge
serves, and both are written by one program, `branchleft-edge-entry`
(`hetzner/edge-t/entry/`), under one lock, from the same descriptor files:

- **The descriptor directory** (`/var/lib/branchleft/edge-descriptors`, one `<slug>.json` per
  published tenant). The certificate check reads it and admits a name only if a descriptor
  serves it.
- **The routes file** (`/etc/branchleft/edge-tenants/routes.map`, Compose mounts the directory
  read-only at `/etc/caddy-tenants`). One `<hostname> <address>:<port>` line per published
  tenant. Caddy `map`s the request's Host to the backend on it. A Host it does not hold maps to
  nothing and is answered 503; the proxy is reachable only through the match on a found backend.
  The program writes a line only after it has checked the hostname and backend against the
  patterns below, so the file is never Caddyfile text a descriptor could choose.

A request is admitted, and routed, in this order:

1. **TLS.** The handshake names a host (SNI). Caddy asks the certificate check
   (`http://odask:9000/`, the compose service that part of the work adds) whether it is served,
   before any order. A refusal, or no answer, fails the handshake and nothing is issued. No
   check is running today, so no handshake completes and no certificate is ordered.
2. **Strict SNI.** The server `tenant_https` refuses with 421 a request whose Host is not the name
   the handshake asked for, so a certificate for one tenant's name never carries a request for
   another's backend.
3. **The route.** The Host is looked up in the routes file; a name admitted by the check and
   missing from the file is 503, and so is a spelling the file does not hold (upper case).
4. **The protections.** Throttle, bouncer, AppSec, the Ghost setup refusal, the break-glass strip,
   the upload guard and the blocked page are the estate's own lines for a Ghost site. What the
   estate takes from its registry per site, and this edge will take from the descriptor, is not
   read yet: the content policy and its script hashes, the passphrase gate, the request body limit
   (`TENANT_REQUEST_BODY_MAX`, one value for every tenant until then) and the path exemptions.
   Until the first of those lands no tenant name is to be published.

### What the program refuses

`publish SLUG` takes one descriptor on stdin (64 KiB at most) and writes nothing unless all of
these hold: the slug matches `^[a-z0-9-]{1,63}$` and the descriptor's `slug`; `kind` is `tenant`;
the hostname is a plain name by render-core's own rules (`ours`: a label under the platform zone;
`theirs`: a name outside every domain the estate owns, no upper case, no trailing dot, no
numeric last label); `siteUrl` is exactly `https://` and that name; `appHostIp` is an RFC 1918
address and `ports.a` a whole number from 1024 to 65535; and **no other tenant's descriptor
already holds the name or the backend** (the estate renderer's two checks, one hostname and one
backend per site, applied to data). It stores only what the edge reads (`kind`, `slug`, `siteUrl`,
the hostname's own fields, `appHostIp`, `ports.a`, `version`): the file is world-readable, so an owner's
address or a database setting in the descriptor it was given never lands. Exit codes: 0 done; 1 refused, permanent; 2 usage; 3 failed
on the host (the zone file or a directory is missing, a write failed), which a retry heals.

Two descriptors that share a name or a backend despite that (a file placed by hand) are served
to neither: the routes file leaves both out, and the certificate check, which has no such rule
today, still admits the name. Closing that is the check's own change.

### What the host supplies

`/etc/branchleft/edge-zones.json`: `{"platformZone": "...", "ownedDomains": ["..."]}`, the two
values the certificate check also takes. The directories above and the program's install, its
account and its forced-command key line are the roles' (not in this change); the program
refuses with exit 3 while the zone file is absent.

## What is held equal to the estate's, and how

- The CrowdSec image line of `stack/compose.yml` equals the estate's, so a bump of one
  that is not made to the other fails here. That is why the tenant stack has no
  Dependabot entry or hub-pin check of its own.
- The meaningful lines of `stack/crowdsec/config.yaml.local` equal the estate's.
- The bytes the estate renderer makes without a hostname (the acquisition files, the
  post-overflow that silences the hub's admin-interface probing scenario so the edge's own
  scenario is the one that bans, the ban ladder, the watch-only list) are reused, under this profile's banner. The banner
  swap refuses a file that does not begin with the estate's banner.
- The CrowdSec pin is the only image held equal to the estate's. The media-cache image is
  the tenant stack's own and has its own Dependabot entry.

## The media address

Readers fetch uploaded media from one address of our own, never from the object store.
The address is a hostname under the platform domain; like every tenant name it is data, so
no file here holds it. `media.ts` renders everything else. A request takes this path:

1. **Caddy, `(tenant_media)`.** Throttle (zone `media_per_ip`, 1200 requests a minute per
   address, because a page loads many images) and the bouncer first. Then, in this order:
   a method other than GET or HEAD is 405; **any query string is 400** (so no
   `?versionId=`, no `?list-type=`, no sub-resource); a `..` segment, plain or encoded, is
   404; an active content extension (the list Ghost's own routes refuse) is 403; a path
   that is not `/<folder>/<object>` is 404. The folder is the tenant's opaque prefix.
   `map` then looks the folder up in the register's map; **a folder the map does not hold,
   or one that names a shard this file does not know, is 404**, and the cache is reachable
   only inside that known-shard handle. The cache is reached through the counted listener
   (port 18081) and told the shard by the `Host` it is sent (`<shard>.media-shard.invalid`). Cookies and credentials are dropped, and every
   answer carries `nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
2. **`media-cache` (nginx).** One cache for all shards, keyed by host and raw request path
   (so two spellings of one path cannot share an entry, and one shard's object is never
   served for another's). It collapses concurrent misses (`proxy_cache_lock`), serves a
   stale copy when the shard errors, and fetches whole objects (the client's `Range` is
   dropped upstream and answered from the cache). It sets no lifetime of its own: what is
   stored, and for how long, is what the shard listener says in `X-Accel-Expires` and
   `Cache-Control`. A response with no lifetime is not stored.
3. **The shard listener (Caddy, port 18080, server `media_shard`).** One block per shard,
   and the only thing that talks to that shard's bucket: path-style, the bucket named in
   the block, the query replaced by an empty one. 2xx and 304 are stored (browsers one day,
   the edge seven); 403 and 404 (the store says 403 for a missing object) become a 404
   stored for thirty seconds; **429 and 503 (SlowDown) become a 503 with `Retry-After` and
   `Cache-Control: no-store`, never stored**; anything else is a 502, not stored. A
   catch-all block answers 404 to a host no shard owns, because Caddy answers an unmatched
   host with an empty 200 and the cache would keep it.

### What the host supplies

Both are written by the reconciler that reads the tenant register, into
`/etc/branchleft/edge-media/`, which Compose mounts read-only at `/etc/caddy-media`. Both
are empty until a tenant exists, and the Caddyfile loads with the directory empty.

- `*.caddy`: the media address, as `<hostname> { import tenant_media }`.
- `folders/*.map`: one `<folder> <shard>` pair per line. The folder is the tenant's opaque
  prefix. The reconciler must write only values it generated (a line is Caddyfile text).

### Shards

`MEDIA_SHARDS` in `media.ts` is the list of shared buckets (name, S3 endpoint, bucket). It
is empty until the buckets exist, and with none every media request is 404. A shard's name
is what the register records for a folder; it identifies no tenant.

### Metrics, and the 750 a second

The provider allows 750 requests a second per source address and, separately, per bucket;
neither can be raised, and this edge is one source address.

- Requests to the cache: `caddy_http_requests_total{server="media_cache"}`, the one
  listener every request to the cache passes. (The cache itself exports nothing: nginx's
  own counter is not Prometheus text, and its exporter image has no shell to give the
  compose contract a health probe.)
- Upstream requests per shard, which is the rate the bucket sees:
  `caddy_http_requests_total{server="media_shard",host="<shard>.media-shard.invalid"}`.
  The catch-all's host is `_other`.
- Both are on Caddy's metrics listener, port 9091 on edge-t's private address.
- Hit ratio: `1 - sum(rate(shard requests)) / rate(cache requests)`.
- The source-address budget is the sum over shards, not any one of them.

### Cache size

`max_size=4g` and `inactive=30d` in the Compose file's inline nginx configuration. The
size is a bound on edge-t's disk, to be revisited with that host's disk. The cache holds
files under `/var/cache/nginx/media` named by the hash of the key, so a purge by folder is
not possible: erasing a tenant empties the whole cache.

### Held to the real programs

Run on stock Caddy 2.11.9 and nginx 1.30.6 against a stand-in bucket over plain HTTP,
through the rendered snippet and shard blocks less the throttle, the bouncer and the log
(the stock image has neither module): a second fetch and a HEAD are cache hits and the bucket saw one
request; an unknown folder, a folder mapped to an unknown shard, a query string, a listing
path, a version link, a dot segment (plain and encoded), a POST and an `.svg` are each
refused before the bucket is asked; a 503 from the bucket reaches the reader as a 503 with
`Retry-After` and the next fetch, once the bucket recovers, is a miss that succeeds; a
cached object is still served while the bucket answers 503; a range request is answered
206 from the cache with no `Range` reaching the bucket.
