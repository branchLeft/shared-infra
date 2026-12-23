import { blockedPageErrorBlock } from '../edge/blockedPage';
import { noSiteAnswerLines } from './noSitePage';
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
  type Block,
} from '../edge/render';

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
/** Narrower caps on Ghost's JSON routes, below the site-wide bound (render.md, "Request body caps"). */
export const TENANT_MEMBERS_BODY_MAX = '1MiB';
export const TENANT_ADMIN_JSON_BODY_MAX = '8MiB';
/** The Admin API's upload routes and the content import: these keep the site-wide bound. */
export const TENANT_BODY_UPLOAD_PATHS = [
  '/ghost/api/admin/images/upload*',
  '/ghost/api/admin/media/upload*',
  '/ghost/api/admin/files/upload*',
  '/ghost/api/admin/themes/upload*',
  '/ghost/api/admin/members/upload*',
  '/ghost/api/admin/db*',
];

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

/** Named matchers for the two narrower caps, defined at site-block scope. */
export function tenantBodyCapMatchers(): string[] {
  return [
    '@members_body {',
    '\tpath /members/*',
    '}',
    '@admin_json_body {',
    '\tpath /ghost/api/*',
    `\tnot path ${TENANT_BODY_UPLOAD_PATHS.join(' ')}`,
    '}',
  ];
}

/** The two `request_body` directives using those matchers; each is smaller than the site cap. */
export function tenantBodyCapDirectives(): string[] {
  return [
    'request_body @members_body {',
    `\tmax_size ${TENANT_MEMBERS_BODY_MAX}`,
    '}',
    'request_body @admin_json_body {',
    `\tmax_size ${TENANT_ADMIN_JSON_BODY_MAX}`,
    '}',
  ];
}

/** See render.comments.md, block 7. */
export function renderTenantHttpsBlock(posture: EdgePosture): Block {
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
    ...tenantBodyCapMatchers(),
    'route {',
    ...hstsDirective().map((line) => `\t${line}`),
    ...nosniffDirective().map((line) => `\t${line}`),
    `\t${breakGlassStrip()}`,
    '\trequest_body {',
    `\t\tmax_size ${TENANT_REQUEST_BODY_MAX}`,
    '\t}',
    // Ordered after the site-wide cap: each later request_body wraps the body in a smaller limit.
    ...tenantBodyCapDirectives().map((line) => `\t${line}`),
    ...protectionChain(posture, TENANT_ZONE, { appsec: 'all', membersMagicLink: true }).map(
      (line) => `\t${line}`
    ),
    `\t${ghostSetupRefusal()}`,
    `\t${ghostThemeInstallRefusal()}`,
    ...uploadGuard().map((line) => `\t${line}`),
    ...tenantRouteLookup().map((line) => `\t${line}`),
    ...tenantProxyLines().map((line) => `\t${line}`),
    '}',
    ...blockedPageErrorBlock({ nosniff: true }),
  ];
  return { addresses: [':443'], body };
}

/** What a plain-HTTP request for a name this edge routes is told: use HTTPS. */
export function tenantRedirectLines(): string[] {
  return [
    ...tenantRouteLookup(),
    `redir @${TENANT_ROUTED} https://{http.request.host}{http.request.uri} 308`,
  ];
}
