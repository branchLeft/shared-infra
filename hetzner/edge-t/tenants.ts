import { isIP } from 'node:net';

import { blockedPageErrorBlock } from '../edge/blockedPage';
import { ghostBodyCapDirectives, ghostBodyCapMatchers } from '../edge/ghostRequests';
import type { EdgePosture } from '../edge/posture';
import {
  ACCESS_LOG,
  breakGlassStrip,
  breakGlassStripMatcher,
  ghostSetupMatcher,
  ghostSetupRefusal,
  ghostThemeInstallMatcher,
  ghostThemeInstallRefusal,
  hstsDirective,
  logDirective,
  membersMagicLinkMatcher,
  nosniffDirective,
  protectionChain,
  tlsDirective,
  uploadGuard,
  widgetAssets,
  type Block,
} from '../edge/render';
import { noSiteAnswerLines } from './noSitePage';

// Why: the tenant edge's names are data, never text in this repository. Pure strings,
// spliced into the tenant Caddyfile. See render.md, "Tenant names are data".

/** Where the host puts what the descriptors decide, mounted read-only into Caddy. */
export const TENANT_DATA_DIR = '/etc/caddy-tenants';
/** One `<hostname> <address>:<port>` pair per line, written only by `branchleft-edge-entry`. */
export const TENANT_ROUTES_GLOB = `${TENANT_DATA_DIR}/*.map`;
/** The certificate check on the Compose network (services/odask in ghost-platform). */
export const TENANT_ASK_URL = 'http://odask:9000/';
export const TENANT_SERVER = 'tenant_https';
export const TENANT_UPSTREAM = 'tenant_upstream';
export const TENANT_ROUTED = 'tenant_routed';
/** The throttle zone of the one tenant site, apart from the catch-all's and the probes'. */
const TENANT_ZONE = 'tenant_per_ip';
/** The bound on one request body until a tenant's own limit is data (render.md). */
export const TENANT_REQUEST_BODY_MAX = '64MiB';
/** Where Caddy's admin socket is, inside its container; the host's end is held equal to the entry program's. */
export const TENANT_ADMIN_DIR = '/run/caddy-admin';
export const TENANT_ADMIN_SOCKET = `${TENANT_ADMIN_DIR}/admin.sock`;

/** See render.comments.md, block 8. */
export function tenantAdminOption(): string[] {
  return [`\tadmin unix/${TENANT_ADMIN_SOCKET}|0600`];
}

/** See render.comments.md, block 6. */
export function tenantGlobalOptions(askUrl: string = TENANT_ASK_URL): string[] {
  return [
    '\ton_demand_tls {',
    `\t\task ${askUrl}`,
    '\t}',
    `\tservers :443 {`,
    `\t\tname ${TENANT_SERVER}`,
    '\t\tstrict_sni_host on',
    '\t\tprotocols h1 h2',
    '\t\tmetrics',
    '\t}',
  ];
}

/**
 * The lookup both ports use: the Host the request names, mapped to a backend the host's
 * routes file holds, or to nothing. Nothing is what every other name gets.
 */
export function tenantRouteLookup(): string[] {
  return [
    `map {http.request.host} {${TENANT_UPSTREAM}} {`,
    '\tdefault ""',
    `\timport ${TENANT_ROUTES_GLOB}`,
    '}',
    `@${TENANT_ROUTED} expression \`{${TENANT_UPSTREAM}} != ""\``,
  ];
}

/** The proxy and the refusal after it; the proxy is reachable only through the lookup's match. */
export function tenantProxyLines(): string[] {
  return [
    `handle @${TENANT_ROUTED} {`,
    `\treverse_proxy {${TENANT_UPSTREAM}}`,
    '}',
    ...noSiteAnswerLines(),
  ];
}

/** See render.comments.md, block 7. */
export function renderTenantHttpsBlock(posture: EdgePosture, egressAddress: string = ''): Block {
  const tls = tlsDirective();
  const body: string[] = [
    ...logDirective(ACCESS_LOG),
    tls[0] as string,
    '\ton_demand',
    ...tls.slice(1),
    ...(posture.membersMagicLinkRateLimit === 'enforcing' ? membersMagicLinkMatcher() : []),
    ...ghostSetupMatcher(),
    ...ghostThemeInstallMatcher(),
    ...breakGlassStripMatcher(),
    ...ghostBodyCapMatchers(),
    'route {',
    ...hstsDirective().map((line) => `\t${line}`),
    ...nosniffDirective().map((line) => `\t${line}`),
    `\t${breakGlassStrip()}`,
    '\trequest_body {',
    `\t\tmax_size ${TENANT_REQUEST_BODY_MAX}`,
    '\t}',
    // Ordered after the site-wide cap: each later request_body wraps the body in a smaller limit.
    ...ghostBodyCapDirectives().map((line) => `\t${line}`),
    ...protectionChain(posture, TENANT_ZONE, { appsec: 'all', membersMagicLink: true }).map(
      (line) => `\t${line}`
    ),
    `\t${ghostSetupRefusal()}`,
    `\t${ghostThemeInstallRefusal()}`,
    ...uploadGuard().map((line) => `\t${line}`),
    // After the protection chain and the upload guard, before the route lookup: a name the
    // edge does not hold is a 404 here, never a proxied request (render.md, "Widget assets").
    ...widgetAssets().map((line) => `\t${line}`),
    ...tenantActivityPubLines(egressAddress).map((line) => `\t${line}`),
    ...tenantRouteLookup().map((line) => `\t${line}`),
    ...tenantProxyLines().map((line) => `\t${line}`),
    '}',
    ...blockedPageErrorBlock({ nosniff: true }),
  ];
  return { addresses: [':443'], body };
}

/** The one-line-per-name map of flagged hostnames to the service's private `address:port`. */
export const TENANT_ACTIVITYPUB_GLOB = `${TENANT_DATA_DIR}/activitypub/*.map`;
export const TENANT_ACTIVITYPUB_UPSTREAM = 'activitypub_upstream';
export const TENANT_ACTIVITYPUB_ROUTED = 'activitypub_routed';
export const TENANT_ACTIVITYPUB_PATHS = [
  '/.ghost/activitypub/*',
  '/.well-known/webfinger',
  '/.well-known/nodeinfo',
] as const;
/** The registration route: answered only to the tenant egress source (#5611). */
export const TENANT_ACTIVITYPUB_REGISTRATION_PATH = '/.ghost/activitypub/v1/site*';

/**
 * The registration refusal and the per-path route, in the order the :443 route needs: the
 * refusal first, then the flagged names' proxy. A name the map does not hold gets the empty
 * default, so its paths fall through to the tenant site as before.
 *
 * With no egress address the registration route is a 404 for every source (fail closed).
 * With one, every source but that address gets the 404. The address is the host's value,
 * passed in by the caller; this file never holds one (render.md, "ActivityPub paths").
 */
export function tenantActivityPubLines(egressAddress: string = ''): string[] {
  const refusal = [`@activitypub_registration {`, `\tpath ${TENANT_ACTIVITYPUB_REGISTRATION_PATH}`];
  if (egressAddress !== '') {
    refusal.push(`\tnot remote_ip ${checkedEgressAddress(egressAddress)}`);
  }
  return [
    ...refusal,
    '}',
    `respond @activitypub_registration 404`,
    `map {http.request.host} {${TENANT_ACTIVITYPUB_UPSTREAM}} {`,
    '\tdefault ""',
    `\timport ${TENANT_ACTIVITYPUB_GLOB}`,
    '}',
    `@${TENANT_ACTIVITYPUB_ROUTED} {`,
    `\tpath ${TENANT_ACTIVITYPUB_PATHS.join(' ')}`,
    `\texpression \`{${TENANT_ACTIVITYPUB_UPSTREAM}} != ""\``,
    '}',
    `handle @${TENANT_ACTIVITYPUB_ROUTED} {`,
    `\treverse_proxy {${TENANT_ACTIVITYPUB_UPSTREAM}} {`,
    '\t\theader_up Host {http.request.host}',
    '\t\theader_up X-Forwarded-For {remote_host}',
    // The service cannot set cookies on the tenant's origin.
    '\t\theader_down -Set-Cookie',
    '\t}',
    '}',
  ];
}

/** An IP literal only: anything else would be written into the Caddyfile as a matcher. */
function checkedEgressAddress(address: string): string {
  if (isIP(address) === 0) {
    throw new Error('the tenant egress address must be an IP literal');
  }
  return address;
}

/** What a plain-HTTP request for a name this edge routes is told: use HTTPS. */
export function tenantRedirectLines(): string[] {
  return [
    ...tenantRouteLookup(),
    `redir @${TENANT_ROUTED} https://{http.request.host}{http.request.uri} 308`,
  ];
}
