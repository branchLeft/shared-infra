# Comment narrative for `sites.ts`

The source keeps a pointer to each block here.

## Block 1 (source lines 10-16)

```text
Placeholders until the tenant-state gateway's host exists in the estate's
address plan (`@branchleft/hetzner-host`) and its state listener's port is
fixed. The name below is a ruling; the address the
edge forwards to is not in this repository. While either is unset the state
entry claims no hostname and has no upstream, so the renderer skips it and
the edge asks for no certificate. Setting both is a deliberate step: see
"Signed object gateway sites" in `sites.md`.
```

## Block 2 (source lines 21-27)

```text
The site registry: everything the Hetzner edge serves. Hostnames and service
addressing only; nothing else about a site belongs in this file.

What the registry may hold, which renderers read it, why `cloudRunService`
and `region` linger, and how to onboard a site: see `sites.md`.
```

## Block 3 (source lines 80-88)

```text
Renamed from book.branchleft.co.uk: the site outgrew the booking-page
name it launched with -- Calendar, Talk/video and Files are all in use
now -- and cloud.<domain> is this estate's convention for a
self-hosted Nextcloud instance. book.branchleft.co.uk stays listed
here, not dropped outright, purely so it keeps a certificate and can
still appear as a redirect source below -- see the hostRedirects entry
for why. Once the old DNS record is confirmed unused and removed at
the registrar, both this entry and that redirect should be deleted in
a follow-up change.
```

## Block 4 (source lines 90-98)

```text
No cloudRunService: this site was born on Hetzner and never had a GCP
backend, per this field's own doc in siteTypes.ts.

Plain Nextcloud (official image over ordinary Compose), not AIO --
see estate.ts's ops1 comment for why AIO is ruled out on this
host. 11000 is an arbitrary host-side port chosen for this deploy,
bound to ops1's private IP in its compose file, not a value
Nextcloud itself picks -- the two must move together, same convention
as the blog entry above.
```

## Block 5 (source lines 149-156)

```text
The edge forwards only what the portal, the console and a sign-in need:
the discovery document, the OIDC endpoints (which include the key set),
the login pages with their own static files and the health probe. Every
other path -- the service's administration console and its management,
administration, system and v2 APIs -- is answered 404 here and stays
reachable on the private listener above, which is what the identity
reconciler uses. Why: `hetzner/edge/render.md`, "`siteBlock`: public path
allow-list". A new path an application needs is added here deliberately.
```

## Block 6 (source lines 205-211)

```text
The public status page, served by the Gatus stack on ops1 (the
status_page role). Port 8303 must match that role's status_page_port
and the DOCKER-USER protected ports of ops1's isolation policy (the drop
that confines the port to the gateway): the three move together.
The DNS record for this hostname must be live before this entry is
applied: Caddy requests a certificate as soon as the block renders, and
a failed HTTP-01 validation costs the account's failure budget.
```

## Block 7 (source lines 221-226)

```text
The tenant-state gateway: the S3-compatible front for tenants' Pulumi
state, reached by tenant CI on GitHub-hosted runners, whose addresses are
not a fixed list, so it is a public name. Hostname is a ruling. The
upstream is the state listener on the gateway host's private address,
plain HTTP behind this edge's TLS; the host and port come from the two
constants at the top of this file.
```

## Block 8 (source lines 259-264)

```text
Canonical-domain redirects (e.g. www → apex; apex is canonical here,
matching SITE_URL in the website's `app/lib/meta.ts`). A redirect source
must still appear in its site's `hostnames` above: it needs its own
certificate so the TLS handshake succeeds before the URL map redirects it.
```

## Block 9 (source lines 273-280)

```text
Hostnames the edge answers directly instead of proxying: a fixed page, or a
fixed set of text files. A page needs its content registered by `name` in
`STATIC_SITE_CONTENT` in `hetzner/edge/render.ts`; a set of files needs it
registered by `name` in `SHARED_TENANT_FILES` in
`hetzner/edge/sharedTenantFiles.ts`. This registry stays hostname and
addressing only, same rule as the rest of this file.
```

## Block 10 (source lines 283-288)

```text
The shared tenant domain (the private design record, D10): customer sites live
at *.sites.publicpress.co.uk, and this apex answers only the fixed files
that say PublicPress hosts those sites and does not publish them. Their
text is in hetzner/edge/sharedTenantFiles.ts. It is not a wildcard: a
tenant's own hostname does not inherit these files, and each tenant that
needs one is its own deliberate entry.
```

## Block 11 (above `requestBodyMaxSize: '1MiB',`)

```text
Not derived from a tenant stack -- this site has none. An SSR marketing
site whose only request bodies are contact-form posts; 1MiB is orders of
magnitude above anything legitimate and replaces no ceiling at all,
which is what this site had. Raise it deliberately if a real upload
surface is ever added here.
```

## Block 12 (above `cloudRunService: 'ghost-tenant-blog',`)

```text
Vestigial: the GCP edge this named a Cloud Run service for is gone —
edge.ts was deleted once the GCP estate it described was destroyed —
and nothing reads `cloudRunService` any more. Left in place rather
than stripped as a side effect of that deletion; pruning it is its
own pass.
```
