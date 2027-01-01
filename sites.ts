import type { EdgeSite, HostRedirect, StaticSite } from './siteTypes';

// Placeholders until the owner names them. While either is unset the webhook
// entry below claims no hostname and has no upstream, so the renderer skips it
// and the edge asks for no certificate. Setting both is a deliberate step: see
// the "Inbound webhook sites" section of `sites.md`.
const WEBHOOK_HOSTNAME: string | undefined = undefined;
const WEBHOOK_PORT: number | undefined = undefined;

// See sites.comments.md, block 1.
const STATE_GATEWAY_HOST: string | undefined = undefined;
const STATE_GATEWAY_PORT: number | undefined = undefined;
const STATE_GATEWAY_UNSET = STATE_GATEWAY_HOST === undefined || STATE_GATEWAY_PORT === undefined;

/** The site registry: everything the Hetzner edge serves. See sites.comments.md, block 2. */
export const sites: EdgeSite[] = [
  {
    name: 'website',
    hostnames: ['branchleft.co.uk', 'www.branchleft.co.uk'],
    cloudRunService: 'branchleft-website',
    // Port matches deploy/compose.yml's `website` service in
    // branchLeft/website -- the two must move together, and each states so.
    privateUpstream: { host: 'app1', port: 8080 },
    backend: 'other',
    // See sites.comments.md, block 11.
    requestBodyMaxSize: '1MiB',
  },

  {
    name: 'blog',
    hostnames: ['blog.branchleft.co.uk'],
    // See sites.comments.md, block 12.
    cloudRunService: 'ghost-tenant-blog',
    // Port and ceiling both belong to the tenant's own stack and are copied
    // here by hand: see "Copying a tenant's port and ceiling" in `sites.md`.
    privateUpstream: { host: 'app1', port: 8101 },
    requestBodyMaxSize: '64MiB',
    // Ghost-backed: its admin API carries author-written HTML and code, which
    // trips the injection signatures. Every Ghost tenant added here needs this
    // until there is enough admin-API traffic to prove otherwise.
    injectionWafPreviewOnly: true,
    // Ghost serves its uploads from its own origin: see `sites.md`, "What the
    // site runs".
    backend: 'ghost',
    // The tenant's media bucket (`branchleft-media-<slug>`, endpoint from the
    // tenant stack's `mediaEndpoint`): the edge reads uploads from it and
    // answers them on this hostname.
    media: { host: 'hel1.your-objectstorage.com', bucket: 'branchleft-media-blog' },
    // A signed-in Ghost staff session, verified with this Ghost, is never
    // refused by a CrowdSec ban or AppSec: hetzner/edge/render.md, "Verified
    // sessions". It is the only AppSec exemption this site has: no path skips
    // AppSec for any other client, the Content API included.
    trustedSession: 'ghost-staff',
    // No page of this site reads anything else from it: hetzner/edge/render.md, "Content API".
    contentApi: 'sign-up-box-only',
    // No page of this site uses them: hetzner/edge/render.md, "Webmentions".
    webmentions: 'refused',
  },

  {
    // The site keeps the Nextcloud stack's name, `nextcloud1`, not the host's:
    // it names the workload, and the edge's rate-limit zones derive from it.
    name: 'nextcloud1',
    // See sites.comments.md, block 3.
    hostnames: ['cloud.branchleft.co.uk', 'book.branchleft.co.uk'],
    // See sites.comments.md, block 4.
    privateUpstream: { host: 'ops1', port: 11000 },
    // Nextcloud's edge profile: hetzner/edge/render.md, "Nextcloud profile".
    backend: 'nextcloud',
    // Calendar/Talk attachments and avatars, not general file sync. Raise
    // deliberately if a real bulk-upload use case shows up.
    requestBodyMaxSize: '100MiB',
  },

  {
    // The platform's customer-facing sign-in surface. The hostname is a
    // ruling (portal.publicpress.co.uk), not a choice made here.
    name: 'tenant-portal',
    hostnames: ['portal.publicpress.co.uk'],
    // Upstream port is the tenant portal's `PORT` on ops1; its compose file
    // must publish this value on ops1's private address, and the two move
    // together. The application defaults to 8080, which both portal apps
    // would share, so each is given its own number there.
    privateUpstream: { host: 'ops1', port: 8301 },
    backend: 'other',
    // Form posts at sign-in and sign-out only; no upload surface exists.
    requestBodyMaxSize: '1MiB',
    // The test-mail reader, a token-only endpoint of its own on ops1: the one
    // path and method below reach it, every other request is the portal's. It
    // is inspected like any other path: hetzner/edge/render.md, "`siteBlock`:
    // path route".
    pathRoute: {
      path: '/test-mail/read',
      method: 'POST',
      upstream: { host: 'ops1', port: 8305 },
      requestBodyMaxSize: '4KiB',
    },
  },

  {
    // The prospects' entry: the demo request form, behind the prospect sign-in. Upstream is the
    // front door's `PORT` on ops1; see the tenant-portal entry, and the two move together.
    name: 'front-door',
    hostnames: ['start.publicpress.co.uk'],
    privateUpstream: { host: 'ops1', port: 8304 },
    backend: 'other',
    // A posted form carries a logo as base64, so the application reads up to 2 MiB itself
    // and answers 413 above it; the edge's ceiling is the same, so it refuses first.
    requestBodyMaxSize: '2MiB',
    // Signed out, every other path answers 401, a redirect or 404, so the uptime probe reads the one
    // path the application answers 200 to anyone by design.
    probePath: '/healthz',
  },

  {
    // Staff-only, but reachable like any other site: the sign-in gate is the
    // application's, not a network ACL. Hostname is a ruling.
    name: 'owner-console',
    hostnames: ['console.branchleft.co.uk'],
    // The owner console's `PORT` on ops1; see the tenant-portal entry.
    privateUpstream: { host: 'ops1', port: 8302 },
    backend: 'other',
    requestBodyMaxSize: '1MiB',
    // The reviewer GitHub App's webhook target: GitHub requires an active
    // URL before the App may subscribe to the deployment-protection event,
    // and nothing is read from it (the approval script polls). The suffix
    // keeps the path out of drive-by scans; it is not a secret.
    discardRoute: '/_github/reviewer-app-webhook-a91f3c07',
  },

  {
    // The sign-in service (Zitadel). Both applications fetch the issuer's keys
    // from this hostname, so it must stay reachable from outside. Hostname is
    // a ruling. Upstream is the sign-in service's private listener on ops1;
    // its compose file must publish this port, and the two move together.
    name: 'identity',
    hostnames: ['id.publicpress.co.uk'],
    privateUpstream: { host: 'ops1', port: 8300 },
    backend: 'other',
    // Login form posts and token requests only; no upload surface exists.
    requestBodyMaxSize: '1MiB',
    // See sites.comments.md, block 5.
    publicPaths: [
      '/.well-known/*',
      '/oauth/v2/*',
      '/oidc/v1/*',
      '/ui/login/*',
      '/debug/healthz',
      '/debug/ready',
    ],
    // Branding files the login pages show. Zitadel takes an upload on the same
    // prefix, so only a read is forwarded.
    publicReadOnlyPaths: ['/assets/v1/*'],
    // Accounts are made by the portal, never by the service's own sign-up forms.
    refusedPaths: ['/ui/login/register', '/ui/login/register/*', '/ui/login/externaluser/*'],
    // The root is answered 404 by the edge, so the uptime probe reads the one
    // document both applications fetch before every sign-in.
    probePath: '/.well-known/openid-configuration',
  },

  {
    // The owner's pager. Subscribers reach it here over TLS; publishers
    // inside the estate use the monitoring stack's own network instead. Auth
    // is on and anonymous access is denied by the instance itself, so this
    // entry exposes a login wall, not a topic.
    name: 'ntfy',
    hostnames: ['ntfy.branchleft.co.uk'],
    privateUpstream: { host: 'edge1', port: 2586 },
    backend: 'other',
    // A page and a subscription request are a few hundred bytes.
    requestBodyMaxSize: '64KiB',
  },

  {
    // The PublicPress website: a React Router server-rendered app on app1. The
    // apex serves the site; `www` is listed so it gets a certificate, and is
    // redirected to the apex in hostRedirects. No wildcard; each further name is
    // its own deliberate entry (and its own DNS record, which this registry never makes).
    name: 'publicpress-website',
    hostnames: ['publicpress.co.uk', 'www.publicpress.co.uk'],
    // Port matches the `publicpress_website_app1` role's compose file in this
    // repository, which publishes it on app1's private address; the two must
    // move together, and each states so. 8080 is the branchLeft website's.
    privateUpstream: { host: 'app1', port: 8081 },
    backend: 'other',
    // The register form posts a few short fields; 64KiB is orders of magnitude
    // above that. Raise it deliberately if an upload surface is ever added.
    // The app sets its own per-request CSP and response headers: the edge adds
    // only HSTS to a proxied site and leaves every other response header alone.
    requestBodyMaxSize: '64KiB',
  },

  {
    // The public status page, served by the Gatus stack on ops1 (the status_page role). See sites.comments.md, block 6.
    name: 'status',
    hostnames: ['status.branchleft.co.uk'],
    privateUpstream: { host: 'ops1', port: 8303 },
    backend: 'other',
    // The page answers GET requests only; no upload surface exists.
    requestBodyMaxSize: '64KiB',
  },

  {
    // See sites.comments.md, block 7.
    name: 'state-gateway',
    hostnames: STATE_GATEWAY_UNSET ? [] : ['state.branchleft.co.uk'],
    privateUpstream:
      STATE_GATEWAY_HOST === undefined || STATE_GATEWAY_PORT === undefined
        ? undefined
        : { host: STATE_GATEWAY_HOST, port: STATE_GATEWAY_PORT },
    backend: 'other',
    // A Pulumi checkpoint is a few hundred kilobytes; this is an order of
    // magnitude above it, and the edge refuses a larger body before the gateway
    // sees it.
    requestBodyMaxSize: '8MiB',
    signedObjectGateway: true,
  },

  {
    // Receives the mail provider's signed complaint callbacks, nothing else.
    // The receiver is a container on edge1; its public listener is the only
    // port named here, and its private drain listener is never routed.
    name: 'sweego-webhook',
    hostnames: WEBHOOK_HOSTNAME === undefined ? [] : [WEBHOOK_HOSTNAME],
    privateUpstream:
      WEBHOOK_HOSTNAME === undefined || WEBHOOK_PORT === undefined
        ? undefined
        : { host: 'edge1', port: WEBHOOK_PORT },
    // A complaint callback is a few hundred bytes of JSON; the receiver refuses
    // anything over 16 KiB itself, and the edge refuses it first.
    requestBodyMaxSize: '16KiB',
    // The receiver's one public route (its README names it).
    inboundWebhookPath: '/webhook',
  },
];

/** Canonical-domain redirects. See sites.comments.md, block 8. */
export const hostRedirects: HostRedirect[] = [
  { from: 'www.branchleft.co.uk', to: 'branchleft.co.uk' },
  { from: 'www.publicpress.co.uk', to: 'publicpress.co.uk' },
  // Temporary, for the book -> cloud cutover: anyone holding an old link
  // gets redirected rather than a hard break. Remove once book's DNS record
  // is retired (see the nextcloud1 entry above).
  { from: 'book.branchleft.co.uk', to: 'cloud.branchleft.co.uk' },
  // The old blog address, for the blog's move to its sites address (workspace#6254).
  // Inert until `branchleft.sites.publicpress.co.uk` is itself a site in `sites` above:
  // renderCaddyfile drops a redirect whose target it does not serve, so the live blog
  // keeps answering until the move adds that site. The move then switches this on, and
  // the blog site stops being served on this address. Path is kept by `redir ...{uri}`.
  { from: 'blog.branchleft.co.uk', to: 'branchleft.sites.publicpress.co.uk' },
];

/** Hostnames the edge answers directly instead of proxying: a fixed page, or a fixed set of text files. See sites.comments.md, block 9. */
export const staticSites: StaticSite[] = [
  {
    // See sites.comments.md, block 10.
    name: 'sites-tenant-signals',
    hostname: 'sites.publicpress.co.uk',
  },
];
