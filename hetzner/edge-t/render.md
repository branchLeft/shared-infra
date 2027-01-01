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
   hostnames. A tenant's name is data, so this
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
   nothing but the public widget files at `/bl-assets/`, which are in its own image. The `:80` catch-all is what an unregistered name keeps getting, and the tenant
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
   Request body caps: the site-wide 64MiB cap is followed, in the same route, by `/members/*` at
   1MiB and `/ghost/api/*` at 8MiB, which excludes the Admin upload routes and `/ghost/api/admin/db*`
   (`ghostBodyCapMatchers`, `ghostBodyCapDirectives` in `hetzner/edge/ghostRequests.ts`).

### What the program refuses

`publish SLUG` takes one descriptor on stdin (64 KiB at most) and writes nothing unless all of
these hold: the slug matches `^[a-z0-9-]{1,63}$` and the descriptor's `slug`; `kind` is `tenant`;
the hostname is a plain name by render-core's own rules (`ours`: a label under the platform zone;
`theirs`: a name outside every domain the estate owns, no upper case, no trailing dot, no
numeric last label); `siteUrl` is exactly `https://` and that name; `appHostIp` is **the tenant
address of an app host, one the host's addresses file (below) holds** and not merely a private one
(this edge's own address answers with Caddy's metrics, under a customer's name), and the port of the
live colour a whole number from 40000 to 40999, the ports the app host's claim gives to customer sites
(250 blocks of four from 40000; colour a and colour b of any block are inside it), so no name is
routed to an exporter, a database or a service of the host's own. **`live`** names the colour the name
is served from, `a` or `b`; a descriptor without it is `a`, and any other value is refused. The name
routes to `ports[live]`, so a swap to colour b moves the name with the container. The port of the
live colour is required; with `live` of `b` `ports.a` need not be given, and is stored when it is. **No other tenant's descriptor
already holds the name or the backend** (the estate renderer's two checks, one hostname and one
backend per site, applied to data; the backend is the live port). It stores only what the edge reads (`kind`, `slug`, `siteUrl`,
the hostname's own fields, `appHostIp`, `ports.a`, and `live` and `ports.b` when `live` is `b`, `version`): the file is world-readable, so an owner's
address or a database setting in the descriptor it was given never lands. Exit codes: 0 done, and
**Caddy is serving the result**; 1 refused, permanent; 2 usage; 3 failed on the host (a host file or
directory is missing, a write failed, Caddy is down or did not take the change), which a retry heals.

Two descriptors that share a name or a backend despite that (a file placed by hand) are served
to neither: the routes file leaves both out, and the certificate check, which has no such rule
today, still admits the name. Closing that is the check's own change.

### What the host supplies

- `/etc/branchleft/edge-zones.json`: `{"platformZone": "...", "ownedDomains": ["..."]}`, the two
  values the certificate check also takes.
- `/etc/branchleft/edge-targets.json`: `{"appHostIps": ["10.20.1.201", ...]}`, the tenant addresses of
  the app hosts and nothing else. It is the one list of what a route may point at, so a new app host
  is a line in the address plan (`TENANTS_HOST_IPS`) that the role renders here, and no code change.
  It is root's: a regular file, not a link, owned by root, writable by no one else, each entry a
  canonical RFC 1918 address. A file that is missing or unusable refuses every verb (exit 3) and
  changes nothing, so a damaged file can never empty the routes.
- `/var/lib/branchleft/edge-admin/`, root-owned, `0700`: where Caddy makes its admin socket.
- `/opt/branchleft/edge/caddy/Caddyfile`: the file the container started from, which the program loads.

The directories above and the program's install, its account and its forced-command key line are
the roles'; the program refuses with exit 3 while either file is absent.

### How a change is served

Caddy reads the routes file only when its configuration is loaded, and nothing else loads it.
So `publish`, `withdraw` and `routes` end the same way, under the one lock: write the descriptors
and the routes file, ask Caddy (over its admin socket) which routes it is serving, and if they are
not the file's, load the Caddyfile (which imports the file) and **read the running routes back**.
Exit 0 means the read-back matched. Anything else is exit 3 and the files are put back as they were:

| Case                                                                                          | What the program does                                                                                                                                              |
| --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Caddy refuses the configuration (it validates as it loads, and keeps the old one if it fails) | exit 3; routes file and descriptors as before; Caddy still serves the old routes                                                                                   |
| Caddy answers 200 and is not serving the routes                                               | exit 3; files put back; the next run reloads                                                                                                                       |
| Caddy is down or the socket is not there                                                      | exit 3 before anything is written                                                                                                                                  |
| Killed between the write and the load                                                         | The next run of any verb, for any tenant, finds Caddy not serving what the descriptors say and loads it. A run that finds Caddy already serving them loads nothing |
| Withdraw of a name already gone                                                               | exit 0, no load, unless Caddy is behind, in which case it is repaired                                                                                              |
| Two runs at once                                                                              | Served one after the other; the lock is held until Caddy has been read back                                                                                        |

A load does not drop a response in flight: Caddy starts the new configuration before it stops the old,
and the old servers finish what they are serving (a 6-second response that another name's customer
was reading when a reload happened arrived whole, against stock Caddy; a hard stop in its place
cuts it, and the live test holds that). Connections that are idle at that moment are closed by the old servers, as Caddy
does for any reload; a client opens another. A run that changes nothing Caddy serves loads nothing.

A publish that names media is checked first: with no folder lookup in Caddy's running configuration
it is refused (exit 3, "Caddy serves no media lookup yet") before any file is written or Caddy is
loaded. A call that names no media accepts an absent lookup whatever folders are stored, so a stored
folder never blocks a withdraw, a colour switch or another site; a lookup that exists is compared in
full. Every write sits inside one `try`: a failed write,
such as a full disk, puts `routes.map`, `live-colours.txt` and `folders/media.map` back as they were.

**Going back.** The program written before the media change does not know `folders/media.map`, so it
never rewrites that file, and a folder withdrawn after the step back would stay served. A step back is
therefore its own change, a revert pull request that adds one role task removing
`/etc/branchleft/edge-media/folders/media.map` and is applied through the pipeline's gated apply like
any other role change. No command is run on the host by hand.

The admin interface is a unix socket (`admin unix//run/caddy-admin/admin.sock|0600`), in a directory
mounted from the host's `edge-admin`, which only root can enter. It listens on no address, the Compose
file publishes no port for it, and no other service mounts the directory, so no tenant, no other
container and no one on the network can reach it. The program is the only client.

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
   served for another's). It collapses concurrent misses (`proxy_cache_lock`), and fetches
   whole objects (the client's `Range` is dropped upstream and answered from the cache).
   It sets no lifetime of its own: what is stored, and for how long, is what the shard
   listener says in `X-Accel-Expires` and `Cache-Control`. A response with no lifetime is
   not stored. Once a copy is older than its lifetime, the next reader's request is sent
   to the shard as a revalidation (`proxy_cache_revalidate`): the shard answers 304 when
   the object is unchanged, so an unchanged picture costs one small request, and a
   changed one is fetched whole. Revalidation depends on the shard's answer carrying an
   `ETag` or `Last-Modified`; the shard listener passes both through, and a response with
   neither is revalidated by a full fetch. While the shard answers with errors (500 to
   504), an expired copy is still served, so a reader can see an old picture until the
   store recovers. Nothing refreshes an expired copy in the background.
3. **The shard listener (Caddy, port 18080, server `media_shard`).** One block per shard,
   and the only thing that talks to that shard's bucket: path-style, the bucket named in
   the block, the query replaced by an empty one. 2xx and 304 are stored (browsers one day,
   the edge an hour, so a picture changed or removed in the store stops coming from the
   edge within an hour); 403 and 404 (the store says 403 for a missing object) become a 404
   stored for thirty seconds; **429 and 503 (SlowDown) become a 503 with `Retry-After` and
   `Cache-Control: no-store`, never stored**; anything else is a 502, not stored. A
   catch-all block answers 404 to a host no shard owns, because Caddy answers an unmatched
   host with an empty 200 and the cache would keep it.

### What the host supplies

Both are under `/etc/branchleft/edge-media/`, which Compose mounts read-only at
`/etc/caddy-media`. The directory is made by the role and is empty until a tenant exists, and
the Caddyfile loads with it empty.

- `*.caddy`: the media address, as `<hostname> { import tenant_media }`. One static block for
  the one media name, rendered once by the role; no tenant writes it.
- `folders/media.map`: one `<folder> <shard>` line per tenant whose media is served. The entry
  program (`branchleft-edge-entry`) is the only writer. It makes the line from the descriptor's
  `media: {folder, bucket}` (the register's two facts) and the shard that the bucket maps to in
  `/etc/branchleft/edge-media-shards.json`. The line is written under the program's lock and
  served only after Caddy has been read back serving it. A descriptor that names no media
  leaves the stored line alone; `withdraw` removes it. The program writes only values it
  checked against the patterns (a line is Caddyfile text).

### Shards

`MEDIA_SHARDS` in `media.ts` is the list of shared buckets (name, S3 endpoint, bucket): the
three `branchleft-shared-media-*` buckets in `nbg1`, named `one`, `two` and `three`. A folder
mapped to no shard is still 404, and with an empty list every media request is 404. `media.ts` also
renders the bucket-to-shard pairs as `hetzner/edge-t/media-shards.json`, which the role
installs as `/etc/branchleft/edge-media-shards.json`; `media.test.ts` holds that file equal to
the render. The program refuses a descriptor whose bucket the file does not list, and an
empty list is refused with its own reason. A shard's name identifies no tenant.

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

## ActivityPub paths

For a name the host's data flags, the edge sends the ActivityPub service's public paths to the
service: `/.ghost/activitypub/*` (which includes the stored-files route under
`local-storage/`), `/.well-known/webfinger` and `/.well-known/nodeinfo`. The name-to-address map
is one file per directory under `/etc/caddy-tenants/activitypub/` (`*.map`, `<hostname>
<address>:<port>`), which the entry program is to write from the register flag (#1802 is not on
this branch, so nothing writes it yet). A name the map does not hold gets the empty default and
its paths go to the tenant site as before. The proxy sets `Host` to the request's own host and
overwrites `X-Forwarded-For` with the client's address.

The registration route `/.ghost/activitypub/v1/site*` is answered 404 to every source. The egress
address is an argument to the renderer, never a literal in this repository: with none, the route is
a 404 for every source (fail closed, and the committed Caddyfile is this case); with one, every
source but that address is answered 404 (`not remote_ip <address>`). A value that is not an IP
literal is refused at render time. `TENANT_EGRESS_ADDRESS` in `stack/compose.yml` defaults to empty
and is not read by Caddy; it is recorded for the host. Until the `edge_stack` tenant profile supplies
the address, registration is denied. The proxy strips `Set-Cookie` from the service's responses
(`header_down -Set-Cookie`), so the service cannot set cookies on the tenant's origin. The refusal
sits before the proxy. Tests check the rendered text only; no Caddy binary runs in them.
