import { createHash } from 'node:crypto';

import { APP_HOST_IPS, HOST_IPS } from '@branchleft/hetzner-host';

import type {
  EdgeSite,
  HostRedirect,
  PathRoute,
  PrivateUpstream,
  SiteMedia,
  StaticSite,
} from '../../sites/siteTypes';
import {
  BAN_LADDER_MINUTES,
  BAN_LADDER_WINDOW,
  MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_EVENTS,
  MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_WINDOW_SECONDS,
  MEMBERS_MAGIC_LINK_RATE_LIMIT_EVENTS,
  MEMBERS_MAGIC_LINK_RATE_LIMIT_WINDOW_SECONDS,
  NEXTCLOUD_RATE_LIMIT_EVENTS,
  RATE_LIMIT_EVENTS,
  RATE_LIMIT_WINDOW_SECONDS,
  TLS_PROTOCOLS,
  WEBHOOK_RATE_LIMIT_EVENTS,
  WATCH_ONLY_SCENARIOS,
  WEBHOOK_RATE_LIMIT_WINDOW_SECONDS,
  type EdgePosture,
} from './posture';
import { blockedPageErrorBlock } from './blockedPage';
import {
  contentApiMatchers,
  ghostBodyCapDirectives,
  ghostBodyCapMatchers,
  signUpBoxReadsOnly,
  webmentionsMatcher,
  webmentionsRefusal,
} from './ghostRequests';
import { SHARED_TENANT_FILES, type StaticTextFile } from './sharedTenantFiles';

// Why: renders config from sites.ts & posture.ts; pure strings, committed to
// stack/, hand-copied. Registry is the only hostname list. See render.md
// §"Module: Caddy configuration rendering".

export const GENERATED_BANNER = [
  '# Generated from sites.ts and hetzner/edge/posture.ts.',
  '# Regenerate with `npm run render` in hetzner/. Hand edits are overwritten.',
];

// Why: exempts author-written HTML/code/SQL from AppSec on an authoring site that
// has no verified sessions, on Ghost's authenticated admin API only, never the
// Content API; removes ALL AppSec evaluation on it. A site with verified
// sessions has no path exemption at all. See render.md §"AUTHORING_API_PATHS".
const AUTHORING_API_PATHS = ['/ghost/api/admin/*'];

/**
 * Ghost's members send-magic-link route, both trailing-slash forms, case
 * variants included by Caddy's own path-matcher lowercasing. Why: `render.md`.
 */
const MEMBERS_MAGIC_LINK_PATHS = ['/members/api/send-magic-link', '/members/api/send-magic-link/'];

/** See render.comments.md, block 1. */
const GHOST_SETUP_PATHS = [
  '/ghost/api/admin/authentication/setup',
  '/ghost/api/admin/authentication/setup/*',
  '/ghost/api/*/admin/authentication/setup',
  '/ghost/api/*/admin/authentication/setup/*',
];

/** See render.comments.md, block 2. */
const GHOST_SETUP_METHODS = ['POST', 'PUT'];

const GHOST_SETUP_REFUSAL_STATUS = 403;

/**
 * Ghost's theme upload and install routes, the only two admin routes that put
 * a theme on disk (Ghost v6.85.0, `web/api/endpoints/admin/routes.js`). Same
 * shapes as GHOST_SETUP_PATHS, trailing slash and versioned forms included;
 * there is no `/*` suffix because Ghost has no sub-route under either path.
 * See render.comments.md, block 73.
 */
const GHOST_THEME_INSTALL_PATHS = [
  '/ghost/api/admin/themes/upload',
  '/ghost/api/admin/themes/upload/',
  '/ghost/api/admin/themes/install',
  '/ghost/api/admin/themes/install/',
  '/ghost/api/*/admin/themes/upload',
  '/ghost/api/*/admin/themes/upload/',
  '/ghost/api/*/admin/themes/install',
  '/ghost/api/*/admin/themes/install/',
];

/** See render.comments.md, block 73. */
const GHOST_THEME_INSTALL_METHODS = ['POST'];

/** See render.comments.md, block 3. */
const UPLOAD_PATH_PREFIXES = ['/content/files/', '/content/images/', '/content/media/'];
const ACTIVE_CONTENT_EXTENSIONS = [
  'js',
  'mjs',
  'cjs',
  'html',
  'htm',
  'shtml',
  'xhtml',
  'xht',
  'xml',
  'xsl',
  'xslt',
  'css',
  'svg',
  'svgz',
  'kml',
  'gpx',
];

/** See render.comments.md, block 4. */
const UPLOAD_ACTIVE_PATH_REGEXP = `(?i)^/+content/+(?:files|images|media)/.*\\.(?:${ACTIVE_CONTENT_EXTENSIONS.join('|')})/*$`;

const UPLOAD_REFUSAL_STATUS = 403;

// Why: zone name re-declared per-site for shared counter via mholt/caddy-ratelimit's
// LoadOrStore. See render.md §"MEMBERS_MAGIC_LINK_ZONE".
const MEMBERS_MAGIC_LINK_ZONE = 'members_magic_link_per_ip';

// Why: a second zone, not a longer window on the first: caddy-ratelimit shares a
// zone by name, so one name cannot carry two windows. See render.md §"MEMBERS_MAGIC_LINK_ZONE".
const MEMBERS_MAGIC_LINK_HOURLY_ZONE = 'members_magic_link_hourly_per_ip';

/** Where Caddy writes the access log CrowdSec parses. */
export const ACCESS_LOG = '/var/log/caddy/access.log';

/** See render.comments.md, block 5. */
const PROBE_LOG = '/var/log/caddy/probe.log';

/** Loopback-published port the runbook's verification commands talk to. */
export const PROBE_PORT = 8080;

// Why: host-qualified probe exercises site routing (unlike bare :port); .invalid
// never resolves; global magic-link zone testable. See render.md §"PROBE_HOSTNAME".
export const PROBE_HOSTNAME = 'edge-probe.invalid';

// Why: status code alone cannot distinguish delivered config from skipped rsync;
// marker header is the only discriminator. See render.md §"PROBE_MARKER_* constants".
const PROBE_MARKER_HEADER = 'X-Edge-Probe';
export const PROBE_MARKER_HOST = 'host-routed';
export const PROBE_MARKER_BARE = 'bare-port';

/** See render.comments.md, block 6. */
const METRICS_PORT = 9091;

/** See render.comments.md, block 7. */
const CROWDSEC_LAPI_URL = 'http://crowdsec:8080';
const CROWDSEC_APPSEC_URL = 'http://crowdsec:7422';

/** See render.comments.md, block 8. */
const APPSEC_MAX_BODY_BYTES = 65536;

/** See render.comments.md, block 9. */
const APPSEC_TIMEOUT = '1s';

/** See render.comments.md, block 10. */
const ACME_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';

/**
 * In-band AppSec configuration: known-exploit shapes, evaluated before the
 * request proceeds. Loaded unless the posture is detect-only.
 */
const APPSEC_CONFIG_INBAND = 'crowdsecurity/appsec-default';

/** See render.comments.md, block 11. */
const APPSEC_CONFIG_OUT_OF_BAND = 'crowdsecurity/crs';

/** See render.comments.md, block 12. */
const APPSEC_CONFIG_GHOST_ADMIN = 'branchleft/ghost-admin-previews';

/** See render.comments.md, block 13. */
const GHOST_PREVIEW_CRS_RULE_IDS = [920420, 920180] as const;

/** Ghost's admin API prefix, as Caddy's access log writes the request URI. */
const GHOST_ADMIN_API_PREFIX = '/ghost/api/admin/';

/** See render.comments.md, block 14. */
const GHOST_BRUTE_FORCE_SCENARIO = 'branchleft/ghost-admin-login-bruteforce';

/** See render.comments.md, block 15. */
const GHOST_BRUTE_FORCE_CAPACITY = 9;
const GHOST_BRUTE_FORCE_LEAKSPEED = '30s';

/** See render.comments.md, block 16. */
const GHOST_FAILED_SIGNIN_STATUSES = [401, 404, 422, 429] as const;

/** See render.comments.md, block 17. */
const HUB_ADMIN_PROBING_SCENARIO = 'crowdsecurity/http-admin-interface-probing';

/** See render.comments.md, block 18. */
const ADMIN_PROBING_SCENARIO = 'branchleft/http-admin-interface-probing';

/** See render.comments.md, block 19. */
export const TRUSTED_SESSION_VAR = 'edge_trusted';

/** Ghost's staff session cookie. Scoped by Ghost to `/ghost`. */
const GHOST_STAFF_SESSION_COOKIE = 'ghost-admin-api-session';

/** See render.comments.md, block 20. */
const GHOST_STAFF_VERIFY_URI = '/ghost/api/admin/users/me/?';

/** The paths a Ghost staff session is checked on: where its cookie is sent. */
const GHOST_STAFF_PATHS = ['/ghost/*'];

/**
 * Bounds of the verification call. Generous, so a slow Ghost is not cut off:
 * a timeout gives no trust and the request fails as the origin itself would.
 */
const TRUSTED_SESSION_DIAL_TIMEOUT = '3s';
const TRUSTED_SESSION_RESPONSE_TIMEOUT = '10s';

/** Where the whitelist that keeps verified requests out of every bucket sits. */
const TRUSTED_SESSION_WHITELIST = 'branchleft/edge-trusted-session';

/** See render.comments.md, block 21. */
const HOSTNAME = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

const PRIVATE_ADDRESSES: Record<string, string> = { ...HOST_IPS, ...APP_HOST_IPS };

/** See render.comments.md, block 22. */
const NOT_AN_UPSTREAM = new Set(['mx1']);

/** See render.comments.md, block 23. */
const EDGE_HOST = 'edge1';
export const EDGE_HOST_ALLOWED_PORTS: ReadonlySet<number> = new Set([2586, 18080]);

export function resolvePrivateAddress(host: string, port: number): string {
  if (NOT_AN_UPSTREAM.has(host)) {
    throw new Error(`${host} is not a backend this edge proxies to`);
  }
  if (host === EDGE_HOST && !EDGE_HOST_ALLOWED_PORTS.has(port)) {
    throw new Error(
      `${host}:${port} is not a backend this edge proxies to: only ${[...EDGE_HOST_ALLOWED_PORTS].join(', ')} is published on this host for it`
    );
  }
  const address = PRIVATE_ADDRESSES[host];
  if (address === undefined) {
    throw new Error(`unknown upstream host ${host}; it must be a name in the estate address plan`);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`upstream port for ${host} must be an integer between 1 and 65535`);
  }
  return `${address}:${port}`;
}

function assertHostname(hostname: string): string {
  if (!HOSTNAME.test(hostname)) {
    throw new Error(`not a hostname this renderer will write into a Caddyfile: ${hostname}`);
  }
  return hostname;
}

/** Sites with somewhere to send traffic. See `PrivateUpstream` for why the rest are dropped. */
export function servableSites(sites: readonly EdgeSite[]): EdgeSite[] {
  return sites.filter((site) => site.privateUpstream !== undefined);
}

export interface Block {
  addresses: string[];
  body: string[];
}

// Why: the single-use break-glass sign-in token travels in this query parameter.
// See render.md §"logDirective: break-glass token redaction and strip".
const BREAK_GLASS_PARAM = 'bl_break_glass';

/** See render.comments.md, block 24. */
function paramNamePattern(): string {
  return [...BREAK_GLASS_PARAM]
    .map((ch) => {
      const hex = ch.charCodeAt(0).toString(16).toUpperCase();
      const spelled = [...hex]
        .map((digit) => (/[A-F]/.test(digit) ? `[${digit}${digit.toLowerCase()}]` : digit))
        .join('');
      return `(?:${ch}|%${spelled})`;
    })
    .join('');
}

/** The log fields the token can appear in: the request line, a refused sign-in's Referer, Ghost's 302. */
const BREAK_GLASS_LOG_FIELDS = ['request>uri', 'request>headers>Referer', 'resp_headers>Location'];

/** See render.comments.md, block 25. */
const LOG_RETENTION = '720h';

/** See render.comments.md, block 26. */
const LOG_ROLL_AT = '00:00';
const LOG_ROLL_SIZE = '100MiB';
const LOG_ROLL_KEEP = 31;

/** See render.comments.md, block 27. */
function redactingFormat(): string[] {
  // Any parameter whose name starts with the token's, in any case, loses its value.
  const pattern = `(?i)([?&]${paramNamePattern()})[^&#]*`;
  return [
    'format filter {',
    '\twrap json',
    ...BREAK_GLASS_LOG_FIELDS.map((field) => `\t${field} regexp "${pattern}" "$1=REDACTED"`),
    '}',
  ];
}

export function logDirective(path: string): string[] {
  return [
    'log {',
    `\toutput file ${path} {`,
    `\t\troll_size ${LOG_ROLL_SIZE}`,
    `\t\troll_keep ${LOG_ROLL_KEEP}`,
    `\t\troll_keep_for ${LOG_RETENTION}`,
    `\t\troll_at ${LOG_ROLL_AT}`,
    '\t}',
    ...redactingFormat().map((line) => `\t${line}`),
    '}',
  ];
}

/** See render.comments.md, block 28. */
function defaultLogDirective(): string[] {
  return ['log {', '\toutput stderr', ...redactingFormat().map((line) => `\t${line}`), '}'];
}

export function tlsDirective(): string[] {
  return ['tls {', `\tprotocols ${TLS_PROTOCOLS.join(' ')}`, '}'];
}

/** See render.comments.md, block 29. */
const HSTS_VALUE = 'max-age=31536000; includeSubDomains';

// Why: first in route (before reverse_proxy) to survive 429/403 responses; only
// control that emitted response headers before this fix. See render.md §"hstsDirective".
export function hstsDirective(): string[] {
  return [`header Strict-Transport-Security "${HSTS_VALUE}"`];
}

// Why: restricts directives to inline-only hashes; img-src/font-src support data: URIs
// when present; CSP does not govern mailto: links. See render.md §"staticSiteCsp".
export function staticSiteCsp(html: string): string {
  const source = (pattern: RegExp): string => {
    const hashes = [...html.matchAll(pattern)].map(
      ([, body]) => `'sha256-${createHash('sha256').update(body, 'utf8').digest('base64')}'`
    );
    return hashes.length > 0 ? hashes.join(' ') : "'none'";
  };
  const scriptSrc = source(/<script>([\s\S]*?)<\/script>/g);
  const styleSrc = source(/<style>([^<]*)<\/style>/g);
  const imgSrc = /<link rel='icon' [^>]*href='data:/.test(html) ? 'data:' : "'none'";
  const fontSrc = /@font-face\{[^}]*src:url\(data:/.test(html) ? 'data:' : "'none'";
  return (
    `default-src 'none'; script-src ${scriptSrc}; style-src ${styleSrc}; img-src ${imgSrc}; ` +
    `font-src ${fontSrc}; connect-src 'none'; frame-src 'none'; frame-ancestors 'none'; ` +
    "base-uri 'none'; form-action 'none'"
  );
}

function cspDirective(value: string): string[] {
  return [`header Content-Security-Policy "${value}"`];
}

/** No form on this page and no legitimate reason for a request body at all. */
const STATIC_SITE_REQUEST_BODY_MAX_SIZE = '1KiB';

const STATIC_SITE_CONTENT_TYPE = 'text/html; charset=utf-8';

/** See render.comments.md, block 30. */
const STATIC_SITE_CONTENT: Record<string, string> = {};

function staticSiteContent(site: StaticSite): string {
  const html = STATIC_SITE_CONTENT[site.name];
  if (html === undefined) {
    throw new Error(
      `static site ${site.name} has no page content registered in render.ts's STATIC_SITE_CONTENT`
    );
  }
  return html;
}

function rateLimitDirective(zone: string, events: number = RATE_LIMIT_EVENTS): string[] {
  return [
    'rate_limit {',
    `\tzone ${zone} {`,
    // Why: direct peer is client, not forwarded header; no-CDN assumption must move
    // together with this key. See render.md §"rateLimitDirective: client IP key".
    '\t\tkey {http.request.remote.host}',
    `\t\twindow ${RATE_LIMIT_WINDOW_SECONDS}s`,
    `\t\tevents ${events}`,
    '\t}',
    '}',
  ];
}

/** Named matcher for the members magic-link route, defined at site-block scope. */
export function membersMagicLinkMatcher(): string[] {
  return [
    '@members_magic_link {',
    '\tmethod POST',
    `\tpath ${MEMBERS_MAGIC_LINK_PATHS.join(' ')}`,
    '}',
  ];
}

/** Named matcher for Ghost's first-run owner setup, defined at site-block scope. */
export function ghostSetupMatcher(): string[] {
  return [
    '@ghost_setup {',
    `\tmethod ${GHOST_SETUP_METHODS.join(' ')}`,
    `\tpath ${GHOST_SETUP_PATHS.join(' ')}`,
    '}',
  ];
}

/** See render.comments.md, block 31. */
export function ghostSetupRefusal(): string {
  return `respond @ghost_setup ${GHOST_SETUP_REFUSAL_STATUS}`;
}

/** Named matcher for Ghost's theme upload and install, at site-block scope. See render.comments.md, block 73. */
export function ghostThemeInstallMatcher(): string[] {
  return [
    '@ghost_theme_install {',
    `\tmethod ${GHOST_THEME_INSTALL_METHODS.join(' ')}`,
    `\tpath ${GHOST_THEME_INSTALL_PATHS.join(' ')}`,
    '}',
  ];
}

/** See render.comments.md, block 74. */
export function ghostThemeInstallRefusal(): string {
  return `respond @ghost_theme_install ${GHOST_SETUP_REFUSAL_STATUS}`;
}

/** See render.comments.md, block 32. */
export function uploadGuard(): string[] {
  const prefixes = UPLOAD_PATH_PREFIXES.map((prefix) => `${prefix}*`).join(' ');
  const extensions = ACTIVE_CONTENT_EXTENSIONS.map((extension) => `*.${extension}`).join(' ');
  return [
    '@uploads_by_path {',
    `\tpath ${prefixes}`,
    '}',
    'route @uploads_by_path {',
    '\t@active_upload_by_path {',
    `\t\tpath ${extensions}`,
    '\t}',
    `\trespond @active_upload_by_path ${UPLOAD_REFUSAL_STATUS}`,
    '}',
    '@active_upload_by_pattern {',
    `\tpath_regexp ${UPLOAD_ACTIVE_PATH_REGEXP}`,
    '}',
    `respond @active_upload_by_pattern ${UPLOAD_REFUSAL_STATUS}`,
  ];
}

/** See render.comments.md, block 33. */
export const WIDGET_ASSET_PATH = '/bl-assets/';
export const WIDGET_ASSET_ROOT = '/srv';
const WIDGET_ASSET_CACHE_CONTROL = 'public, max-age=3600';

/** The widget route's lines, unindented. The estate and the tenant edge both splice it. */
export function widgetAssets(): string[] {
  return [
    '@widget_assets {',
    '\tmethod GET HEAD',
    `\tpath ${WIDGET_ASSET_PATH}*`,
    '}',
    'encode @widget_assets zstd gzip',
    `header @widget_assets Cache-Control "${WIDGET_ASSET_CACHE_CONTROL}"`,
    'file_server @widget_assets {',
    `\troot ${WIDGET_ASSET_ROOT}`,
    '}',
  ];
}

/** See render.comments.md, block 34. */
const MEDIA_PATHS = ['/content/images/*', '/content/media/*', '/content/files/*'];
const MEDIA_RESIZE_PATH = '/content/images/size/*';
const MEDIA_BUCKET = /^branchleft-media-[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
const MEDIA_CACHE_CONTROL = 'public, max-age=31536000, immutable';
const MEDIA_STRIPPED_RESPONSE_HEADERS = [
  'x-amz-request-id',
  'x-amz-version-id',
  'x-amz-expiration',
  'x-amz-storage-class',
  'x-rgw-object-type',
  'Strict-Transport-Security',
];
/** See render.comments.md, block 35. */
const MEDIA_TRAVERSAL_EXPRESSION = [
  "{http.request.orig_uri}.matches('(?i)(?:^|/|%2f)(?:[.]|%2e){2}(?:/|%2f|[?]|$)')",
  "{http.request.uri.path}.matches('(?:^|/)[.]{2}(?:/|$)')",
  "{http.request.uri.path}.matches('(?i)%(?:2e|2f|25)')",
].join(' || ');

function mediaBucketProxy(media: SiteMedia, suffix: string, onMiss: string[]): string[] {
  return [
    `rewrite * /${media.bucket}{http.request.uri.path}?`,
    `reverse_proxy https://${media.host} {`,
    '\theader_up Host {upstream_hostport}',
    '\theader_up -Cookie',
    '\theader_up -Authorization',
    ...MEDIA_STRIPPED_RESPONSE_HEADERS.map((name) => `\theader_down -${name}`),
    `\t@media_hit_${suffix} status 2xx 304 416`,
    `\thandle_response @media_hit_${suffix} {`,
    `\t\theader Cache-Control "${MEDIA_CACHE_CONTROL}"`,
    '\t\tcopy_response',
    '\t}',
    `\t@media_miss_${suffix} status 403 404`,
    `\thandle_response @media_miss_${suffix} {`,
    ...onMiss.map((line) => `\t\t${line}`),
    '\t}',
    '}',
  ];
}

function tenantMedia(media: SiteMedia, ghostAddress: string): string[] {
  if (!HOSTNAME.test(media.host)) {
    throw new Error(`media host "${media.host}" is not a plain hostname`);
  }
  if (!MEDIA_BUCKET.test(media.bucket)) {
    throw new Error(
      `media bucket "${media.bucket}" must be a tenant media bucket name, "branchleft-media-" ` +
        'followed by the tenant slug: the edge reads no other bucket'
    );
  }
  const resizeMiss = [
    'rewrite * {http.request.orig_uri.path}',
    `reverse_proxy ${ghostAddress} {`,
    '\t@media_bounce status 301 302 307 308',
    '\thandle_response @media_bounce {',
    ...mediaBucketProxy(media, 'retry', ['respond 404']).map((line) => `\t\t${line}`),
    '\t}',
    '}',
  ];
  return [
    '@tenant_media_traversal {',
    `\tpath ${MEDIA_PATHS.join(' ')}`,
    `\texpression \`${MEDIA_TRAVERSAL_EXPRESSION}\``,
    '}',
    'respond @tenant_media_traversal 404',
    '@tenant_media_resize {',
    '\tmethod GET HEAD',
    `\tpath ${MEDIA_RESIZE_PATH}`,
    '}',
    '@tenant_media {',
    '\tmethod GET HEAD',
    `\tpath ${MEDIA_PATHS.join(' ')}`,
    '}',
    'route @tenant_media_resize {',
    ...mediaBucketProxy(media, 'resize', resizeMiss).map((line) => `\t${line}`),
    '}',
    'route @tenant_media {',
    ...mediaBucketProxy(media, 'plain', ['respond 404']).map((line) => `\t${line}`),
    '}',
  ];
}

/** See render.comments.md, block 36. */
export function nosniffDirective(): string[] {
  return ['header >X-Content-Type-Options "nosniff"'];
}

// Why: every block that carries `protectionChain` ends with `blockedPageErrorBlock`, so a
// refusal by the bouncer or AppSec is the branded page everywhere. On a Ghost site the
// block also carries `nosniff` for an error Caddy writes itself (502, no healthy
// upstream), which the route's `header` never reaches. See render.md §"Blocked page".

// Why: the token is read only on /ghost/, so anywhere else it is stripped before
// any other handler. The gate reads the raw request target (Caddy's path matcher
// decodes and cleans, Express does not). See render.md §"logDirective: break-glass
// token redaction and strip".
export function breakGlassStripMatcher(): string[] {
  const target = '{http.request.orig_uri}';
  const hasToken = `^[^?]*[?](?:[^&]*&)*${paramNamePattern()}(?:=|&|$)`;
  const onGhost = '^/ghost(?:[/?]|$)';
  const dotSegment = '^[^?]*(?:[.]|%2[Ee])(?:[.]|%2[Ee])';
  const fires = `${target}.matches('${hasToken}') && (!${target}.matches('${onGhost}') || ${target}.matches('${dotSegment}'))`;
  return [`@break_glass_strip expression \`${fires}\``];
}

export function breakGlassStrip(): string {
  return `uri @break_glass_strip query -${BREAK_GLASS_PARAM}`;
}

/** See render.comments.md, block 37. */
function membersMagicLinkRateLimitDirective(): string[] {
  return [
    'rate_limit @members_magic_link {',
    `\tzone ${MEMBERS_MAGIC_LINK_ZONE} {`,
    '\t\tkey {http.request.remote.host}',
    `\t\twindow ${MEMBERS_MAGIC_LINK_RATE_LIMIT_WINDOW_SECONDS}s`,
    `\t\tevents ${MEMBERS_MAGIC_LINK_RATE_LIMIT_EVENTS}`,
    '\t}',
    '}',
  ];
}

/** See render.comments.md, block 38. */
function membersMagicLinkHourlyRateLimitDirective(): string[] {
  return [
    'rate_limit @members_magic_link {',
    `\tzone ${MEMBERS_MAGIC_LINK_HOURLY_ZONE} {`,
    '\t\tkey {http.request.remote.host}',
    `\t\twindow ${MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_WINDOW_SECONDS}s`,
    `\t\tevents ${MEMBERS_MAGIC_LINK_HOURLY_RATE_LIMIT_EVENTS}`,
    '\t}',
    '}',
  ];
}

/** See render.comments.md, block 39. */
function webhookRateLimitDirective(zone: string): string[] {
  return [
    'rate_limit @webhook {',
    `\tzone ${zone} {`,
    '\t\tkey {http.request.remote.host}',
    `\t\twindow ${WEBHOOK_RATE_LIMIT_WINDOW_SECONDS}s`,
    `\t\tevents ${WEBHOOK_RATE_LIMIT_EVENTS}`,
    '\t}',
    '}',
  ];
}

// Why: throttle runs before WAF (unlike Cloud Armor baseline); order protects vCPUs
// from floods reaching inspection. See render.md §"protectionChain: handler evaluation order".
export function protectionChain(
  posture: EdgePosture,
  zone: string,
  options: {
    appsec: 'none' | 'all' | 'except-authoring';
    /** The general throttle's budget; `RATE_LIMIT_EVENTS` when absent. */
    rateLimitEvents?: number;
    membersMagicLink?: boolean;
    webhookZone?: string;
    beforeAppsec?: string[];
    /** See render.comments.md, block 40. */
    verification?: string[];
  }
): string[] {
  const lines: string[] = [];
  // See render.comments.md, block 41.
  if (posture.rateLimit === 'enforcing') {
    lines.push(...rateLimitDirective(zone, options.rateLimitEvents));
  }
  if (posture.membersMagicLinkRateLimit === 'enforcing' && options.membersMagicLink) {
    lines.push(...membersMagicLinkRateLimitDirective());
    lines.push(...membersMagicLinkHourlyRateLimitDirective());
  }
  if (options.webhookZone !== undefined) {
    lines.push(...webhookRateLimitDirective(options.webhookZone));
  }
  // After the throttles, so they still count every request, verified or not,
  // and cap how many verification calls one address can cause.
  const verified = options.verification !== undefined;
  lines.push(...(options.verification ?? []));
  const unlessVerified = verified ? ' @edge_untrusted' : '';
  if (posture.crowdsec === 'enforcing') {
    lines.push(`crowdsec${unlessVerified}`);
  }
  lines.push(...(options.beforeAppsec ?? []));
  if (options.appsec === 'all') {
    lines.push(`appsec${unlessVerified}`);
  } else if (options.appsec === 'except-authoring') {
    // Only a site with no verified sessions: `@inspected` is its admin API path.
    lines.push('appsec @inspected');
  }
  return lines;
}

/** See render.comments.md, block 42. */
function sessionVerificationMatchers(site: EdgeSite): string[] {
  if (site.trustedSession !== 'ghost-staff') {
    return [];
  }
  return [
    '@edge_session_candidate {',
    `\tpath ${GHOST_STAFF_PATHS.join(' ')}`,
    `\theader Cookie *${GHOST_STAFF_SESSION_COOKIE}=*`,
    '}',
    `@edge_untrusted not vars ${TRUSTED_SESSION_VAR} 1`,
  ];
}

/** See render.comments.md, block 43. */
function sessionVerification(site: EdgeSite, upstream: string): string[] | undefined {
  if (site.trustedSession === undefined) {
    return undefined;
  }
  if (site.backend !== 'ghost') {
    throw new Error(
      `site ${site.name} sets trustedSession ${site.trustedSession}, which only a Ghost site (backend 'ghost') can verify`
    );
  }
  return [
    `vars ${TRUSTED_SESSION_VAR} 0`,
    `log_append ${TRUSTED_SESSION_VAR} {http.vars.${TRUSTED_SESSION_VAR}}`,
    `reverse_proxy @edge_session_candidate ${upstream} {`,
    '\tmethod GET',
    `\trewrite ${GHOST_STAFF_VERIFY_URI}`,
    // A Ghost Admin API key authenticates too; only the session cookie may.
    '\theader_up -Authorization',
    '\ttransport http {',
    `\t\tdial_timeout ${TRUSTED_SESSION_DIAL_TIMEOUT}`,
    `\t\tresponse_header_timeout ${TRUSTED_SESSION_RESPONSE_TIMEOUT}`,
    '\t}',
    '\t@edge_session_verified {',
    '\t\tstatus 2xx',
    '\t\theader Content-Type application/json*',
    '\t}',
    '\thandle_response @edge_session_verified {',
    `\t\tvars ${TRUSTED_SESSION_VAR} 1`,
    '\t}',
    '\thandle_response {',
    `\t\tvars ${TRUSTED_SESSION_VAR} 0`,
    '\t}',
    '}',
  ];
}

// Why: powers of two only; MB/GB are powers of ten in Caddy (~4.6% smaller); value
// must stay commensurable with tmpfs ceiling. See render.md §"BINARY_SIZE regex".
const BINARY_SIZE = /^[1-9][0-9]*(KiB|MiB|GiB)$/;

function requestBodyDirective(site: EdgeSite): string[] {
  const size = site.requestBodyMaxSize;

  if (size === undefined) {
    // Why: required of all sites, not keyed to injectionWafPreviewOnly (which is
    // temporary). Only bound Ghost tenants have. See render.md §"requestBodyDirective".
    throw new Error(
      `site ${site.name} declares no requestBodyMaxSize. Every site this edge serves needs one: ` +
        "for a tenant take it from that stack's `pulumi stack output edgeRequestBodyMaxSize` " +
        '(RUNBOOK-tenant-onboarding.md section 9); for a non-tenant site choose a bound its own ' +
        'request shapes justify.'
    );
  }

  if (!BINARY_SIZE.test(size)) {
    throw new Error(
      `site ${site.name} has requestBodyMaxSize ${size}, which is not a binary size this ` +
        'renderer will emit (KiB, MiB or GiB) -- Caddy reads MB and GB as powers of ten, and ' +
        'this value must stay commensurable with the tmpfs ceiling it is derived alongside'
    );
  }

  return ['request_body {', `\tmax_size ${size}`, '}'];
}

/**
 * A site's discard route (`EdgeSite.discardRoute`): matchers for the one path.
 * Why the path is exempt from AppSec only, and where the answers sit: `render.md`.
 */
function discardRouteMatchers(path: string): string[] {
  if (!/^\/[A-Za-z0-9_\-/]+$/.test(path)) {
    throw new Error(`discardRoute ${path} must be a plain literal path (letters, digits, _ - /)`);
  }
  return [
    '@discard {',
    `\tpath ${path}`,
    '}',
    '@discard_post {',
    '\tmethod POST',
    `\tpath ${path}`,
    '}',
  ];
}

function discardRouteResponses(): string[] {
  return ['header @discard Allow POST', 'respond @discard_post 204', 'respond @discard 405'];
}

const PATH_ROUTE_METHOD = 'POST';

const BINARY_SIZE_UNITS: Record<string, number> = { KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3 };

/** The bytes in a size `BINARY_SIZE` accepts. */
function binarySizeBytes(size: string): number {
  const [, count, unit] = /^([1-9][0-9]*)(KiB|MiB|GiB)$/.exec(size) ?? [];
  return Number(count) * (BINARY_SIZE_UNITS[unit ?? ''] ?? Number.NaN);
}

/** One or more `/segment`s of letters, digits, `_` and `-`: no query, no wildcard, no empty segment. */
const PATH_ROUTE_PATH = /^(?:\/[A-Za-z0-9_-]+)+$/;

interface PathRouteLines {
  /** Named matchers, defined at site-block scope. */
  matchers: string[];
  /** The route's own body cap, after the site's: the lesser of the two applies. */
  bodyCap: string[];
  /** After the protection chain: the wrong-method answer, then the proxy. */
  answers: string[];
}

/** A site's path route (`EdgeSite.pathRoute`), validated. Why and how: `render.md`, "`siteBlock`: path route". */
function pathRouteLines(site: EdgeSite): PathRouteLines | undefined {
  const route: PathRoute | undefined = site.pathRoute;
  if (route === undefined) {
    return undefined;
  }
  if (
    site.signedObjectGateway === true ||
    site.inboundWebhookPath !== undefined ||
    site.publicPaths !== undefined ||
    site.publicReadOnlyPaths !== undefined ||
    site.trustedSession !== undefined ||
    site.injectionWafPreviewOnly === true ||
    (site.backend !== undefined && site.backend !== 'other')
  ) {
    throw new Error(
      `site ${site.name} declares a pathRoute and cannot also be a webhook or signed object gateway site, ` +
        'a Ghost or Nextcloud site, or declare publicPaths, publicReadOnlyPaths, trustedSession or injectionWafPreviewOnly'
    );
  }
  if (!PATH_ROUTE_PATH.test(route.path)) {
    throw new Error(
      `site ${site.name} pathRoute path ${route.path} must be a plain literal path (one or more /segments of letters, digits, _ -)`
    );
  }
  if (
    site.discardRoute !== undefined &&
    site.discardRoute.toLowerCase() === route.path.toLowerCase()
  ) {
    throw new Error(`site ${site.name} pathRoute path ${route.path} is also its discardRoute`);
  }
  if (String(route.method) !== PATH_ROUTE_METHOD) {
    throw new Error(`site ${site.name} pathRoute method must be ${PATH_ROUTE_METHOD}`);
  }
  if (route.upstream === undefined) {
    throw new Error(`site ${site.name} pathRoute names no upstream`);
  }
  if (!BINARY_SIZE.test(route.requestBodyMaxSize)) {
    throw new Error(
      `site ${site.name} pathRoute requestBodyMaxSize ${route.requestBodyMaxSize} is not a binary size (KiB, MiB or GiB) this renderer will emit`
    );
  }
  const siteCap = site.requestBodyMaxSize;
  if (
    siteCap !== undefined &&
    BINARY_SIZE.test(siteCap) &&
    binarySizeBytes(route.requestBodyMaxSize) > binarySizeBytes(siteCap)
  ) {
    // The route's cap is applied after the site's, so the lesser wins: a larger one would do nothing.
    throw new Error(
      `site ${site.name} pathRoute requestBodyMaxSize ${route.requestBodyMaxSize} is larger than the site's own ${siteCap}`
    );
  }
  const onPath = `{http.request.orig_uri}.matches('^${route.path}(?:[?]|$)')`;
  return {
    matchers: [
      '@path_route_path {',
      `\texpression \`${onPath}\``,
      '}',
      '@path_route {',
      `\tmethod ${PATH_ROUTE_METHOD}`,
      `\texpression \`${onPath}\``,
      '}',
      '@path_route_wrong_method {',
      `\tnot method ${PATH_ROUTE_METHOD}`,
      `\texpression \`${onPath}\``,
      '}',
    ],
    bodyCap: ['request_body @path_route_path {', `\tmax_size ${route.requestBodyMaxSize}`, '}'],
    answers: [
      `header @path_route_wrong_method Allow ${PATH_ROUTE_METHOD}`,
      'respond @path_route_wrong_method 405',
      `reverse_proxy @path_route ${resolvePrivateAddress(route.upstream.host, route.upstream.port)}`,
    ],
  };
}

/** See render.comments.md, block 44. */
const PUBLIC_PATH_DOT_SEGMENT_REGEXP =
  '^[^?]*(?:/|%2[Ff])(?:[.]|%2[Ee])(?:[.]|%2[Ee])?(?:/|%2[Ff]|[?]|$)';

/** See render.comments.md, block 45. */
const PUBLIC_PATH_PATTERN = /^\/(?:[A-Za-z0-9_~.-]+\/)*[A-Za-z0-9_~.-]*$/;

function assertPublicPath(site: EdgeSite, path: string): void {
  const prefix = path.endsWith('/*') ? path.slice(0, -1) : path;
  if (path === '/*' || !PUBLIC_PATH_PATTERN.test(prefix) || /(?:^|\/)\.\.?(?:\/|$)/.test(prefix)) {
    throw new Error(
      `site ${site.name} public path ${path} must be a literal path or a literal prefix ending in /*`
    );
  }
}

/** Whether `path` lies wholly inside the allow-list entry `entry`. */
function isInsidePublicPath(path: string, entry: string): boolean {
  const lower = path.toLowerCase();
  return entry.endsWith('/*') && lower.startsWith(entry.slice(0, -1).toLowerCase());
}

/** See siteTypes.comments.md, block 19. */
function assertRefusedPath(site: EdgeSite, publicPaths: string[], path: string): void {
  assertPublicPath(site, path);
  if (!publicPaths.some((entry) => isInsidePublicPath(path, entry) && path !== entry)) {
    throw new Error(`site ${site.name} refused path ${path} is not inside a publicPaths prefix`);
  }
  if (publicPaths.some((entry) => entry === path || isInsidePublicPath(entry, path))) {
    throw new Error(`site ${site.name} refused path ${path} would cover a whole publicPaths entry`);
  }
}

/** See render.comments.md, block 46. */
function publicPathRefusal(site: EdgeSite): { matchers: string[]; responses: string[] } {
  const readOnly = site.publicReadOnlyPaths ?? [];
  const refused = site.refusedPaths ?? [];
  if (site.publicPaths === undefined) {
    if (readOnly.length > 0) {
      throw new Error(`site ${site.name} sets publicReadOnlyPaths without publicPaths`);
    }
    if (refused.length > 0) {
      throw new Error(`site ${site.name} sets refusedPaths without publicPaths`);
    }
    return { matchers: [], responses: [] };
  }
  if (site.publicPaths.length === 0) {
    throw new Error(`site ${site.name} sets an empty publicPaths, which would refuse every path`);
  }
  for (const path of [...site.publicPaths, ...readOnly]) {
    assertPublicPath(site, path);
  }
  for (const path of refused) {
    assertRefusedPath(site, site.publicPaths, path);
  }
  return {
    matchers: [
      ...(refused.length === 0 ? [] : [`@refused_paths path ${refused.join(' ')}`]),
      '@not_public {',
      `\tnot path ${site.publicPaths.join(' ')}`,
      ...(readOnly.length === 0
        ? []
        : ['\tnot {', '\t\tmethod GET HEAD', `\t\tpath ${readOnly.join(' ')}`, '\t}']),
      '}',
      '@public_dot_segments {',
      `\texpression \`{http.request.orig_uri}.matches('${PUBLIC_PATH_DOT_SEGMENT_REGEXP}')\``,
      '}',
    ],
    // Dot segments first: Caddy matches `path` with them resolved but proxies
    // the path as sent, so a request is refused outright rather than judged on
    // a path the upstream might read differently.
    responses: [
      'respond @public_dot_segments 400',
      ...(refused.length === 0 ? [] : ['respond @refused_paths 404']),
      'respond @not_public 404',
    ],
  };
}

const WEBHOOK_METHOD = 'POST';

/** See render.comments.md, block 47. */
function webhookSiteBlock(
  site: EdgeSite,
  path: string,
  hostnames: string[],
  posture: EdgePosture
): Block {
  const upstream = site.privateUpstream;
  if (upstream === undefined) {
    throw new Error(`site ${site.name} has no privateUpstream and must not be rendered`);
  }
  if (site.discardRoute !== undefined || site.injectionWafPreviewOnly) {
    throw new Error(
      `site ${site.name} is an inbound webhook site and cannot also declare a discardRoute or injectionWafPreviewOnly`
    );
  }
  if (!/^\/[A-Za-z0-9_\-/]+$/.test(path)) {
    throw new Error(
      `inboundWebhookPath ${path} must be a plain literal path (letters, digits, _ - /)`
    );
  }
  return {
    addresses: hostnames,
    body: [
      ...logDirective(ACCESS_LOG),
      ...tlsDirective(),
      '@webhook {',
      `\tmethod ${WEBHOOK_METHOD}`,
      `\tpath ${path}`,
      '}',
      '@webhook_wrong_method {',
      `\tnot method ${WEBHOOK_METHOD}`,
      `\tpath ${path}`,
      '}',
      'route {',
      ...hstsDirective().map((line) => `\t${line}`),
      ...requestBodyDirective(site).map((line) => `\t${line}`),
      ...protectionChain(posture, `${site.name}_per_ip`, {
        appsec: 'all',
        webhookZone: `${site.name}_inbound_per_ip`,
      }).map((line) => `\t${line}`),
      `\theader @webhook_wrong_method Allow ${WEBHOOK_METHOD}`,
      '\trespond @webhook_wrong_method 405',
      `\treverse_proxy @webhook ${resolvePrivateAddress(upstream.host, upstream.port)}`,
      // Last, matcher-less: whatever the lines above did not answer or proxy is
      // refused here, so a missed case fails closed rather than reaching upstream.
      '\trespond 404',
      '}',
      ...blockedPageErrorBlock({ nosniff: false }),
    ],
  };
}

/** See render.comments.md, block 48. */
const GATEWAY_READ_METHODS = ['GET', 'HEAD'] as const;
const GATEWAY_WRITE_METHODS = ['PUT', 'POST', 'DELETE'] as const;
const GATEWAY_METHODS = [...GATEWAY_READ_METHODS, ...GATEWAY_WRITE_METHODS] as const;

/** The two paths the gateway answers for the edge's own probes; reads only. */
const GATEWAY_PROBE_PATHS = ['/healthz', '/readyz'] as const;

/** See render.comments.md, block 49. */
const GATEWAY_PATH_REGEXP = '^/[^/]+(?:/.*)?$';

/** See render.comments.md, block 50. */
const GATEWAY_DOT_SEGMENT_REGEXP = '^[^?]*/(?:[.]|%2[Ee])(?:[.]|%2[Ee])?(?:/|[?]|$)';

/** See render.comments.md, block 51. */
const GATEWAY_DIAL_TIMEOUT = '5s';
const GATEWAY_RESPONSE_HEADER_TIMEOUT = '30s';

/** See render.comments.md, block 52. */
function gatewaySiteBlock(site: EdgeSite, hostnames: string[], posture: EdgePosture): Block {
  const upstream = site.privateUpstream;
  if (upstream === undefined) {
    throw new Error(`site ${site.name} has no privateUpstream and must not be rendered`);
  }
  if (
    site.inboundWebhookPath !== undefined ||
    site.discardRoute !== undefined ||
    site.injectionWafPreviewOnly ||
    site.trustedSession !== undefined ||
    (site.backend !== undefined && site.backend !== 'other')
  ) {
    throw new Error(
      `site ${site.name} is a signed object gateway and cannot also be a webhook, Ghost or Nextcloud site, or declare a discardRoute, injectionWafPreviewOnly or trustedSession`
    );
  }
  const address = resolvePrivateAddress(upstream.host, upstream.port);
  return {
    addresses: hostnames,
    body: [
      ...logDirective(ACCESS_LOG),
      ...tlsDirective(),
      '@gateway_probe_write {',
      `\tmethod ${GATEWAY_WRITE_METHODS.join(' ')}`,
      `\tpath ${GATEWAY_PROBE_PATHS.join(' ')}`,
      '}',
      '@gateway_wrong_method {',
      `\tnot method ${GATEWAY_METHODS.join(' ')}`,
      '}',
      '@gateway_dot_segments {',
      `\texpression \`{http.request.orig_uri}.matches('${GATEWAY_DOT_SEGMENT_REGEXP}')\``,
      '}',
      '@gateway {',
      `\tmethod ${GATEWAY_METHODS.join(' ')}`,
      `\tpath_regexp ${GATEWAY_PATH_REGEXP}`,
      '}',
      'route {',
      ...hstsDirective().map((line) => `\t${line}`),
      // Deferred (`>`), so it replaces a Cache-Control the gateway sends rather
      // than adding a second value beside it, and it reaches the edge's own
      // 404 and 405 too.
      '\theader >Cache-Control "no-store"',
      ...requestBodyDirective(site).map((line) => `\t${line}`),
      ...protectionChain(posture, `${site.name}_per_ip`, { appsec: 'all' }).map(
        (line) => `\t${line}`
      ),
      `\theader @gateway_probe_write Allow "${GATEWAY_READ_METHODS.join(', ')}"`,
      '\trespond @gateway_probe_write 405',
      `\theader @gateway_wrong_method Allow "${GATEWAY_METHODS.join(', ')}"`,
      '\trespond @gateway_wrong_method 405',
      '\trespond @gateway_dot_segments 400',
      `\treverse_proxy @gateway ${address} {`,
      '\t\ttransport http {',
      `\t\t\tdial_timeout ${GATEWAY_DIAL_TIMEOUT}`,
      `\t\t\tresponse_header_timeout ${GATEWAY_RESPONSE_HEADER_TIMEOUT}`,
      '\t\t}',
      '\t}',
      // Last, matcher-less: whatever the lines above did not answer or proxy is
      // refused here, so a missed case fails closed rather than reaching upstream.
      '\trespond 404',
      '}',
    ],
  };
}

function siteBlock(site: EdgeSite, hostnames: string[], posture: EdgePosture): Block {
  const upstream = site.privateUpstream;
  if (upstream === undefined) {
    throw new Error(`site ${site.name} has no privateUpstream and must not be rendered`);
  }
  // Before the dispatch below, so a path route on a webhook or gateway site
  // refuses to render instead of being silently dropped.
  const pathRoute = pathRouteLines(site);
  // Checked first, so a site that is both refuses to render instead of
  // silently becoming a webhook site.
  if (
    (site.signedObjectGateway === true || site.inboundWebhookPath !== undefined) &&
    (site.publicPaths !== undefined ||
      site.publicReadOnlyPaths !== undefined ||
      site.refusedPaths !== undefined)
  ) {
    throw new Error(
      `site ${site.name} is a webhook or signed object gateway, which already admits only its own paths, and cannot also declare publicPaths`
    );
  }
  if (site.signedObjectGateway === true) {
    return gatewaySiteBlock(site, hostnames, posture);
  }
  if (site.inboundWebhookPath !== undefined) {
    return webhookSiteBlock(site, site.inboundWebhookPath, hostnames, posture);
  }

  const address = resolvePrivateAddress(upstream.host, upstream.port);
  const verification = sessionVerification(site, address);
  const body: string[] = [...logDirective(ACCESS_LOG), ...tlsDirective()];
  // Only a site whose sessions the edge cannot verify keeps a path exemption: a
  // verified session is the exemption for the rest (`unlessVerified` in
  // `protectionChain`), so no anonymous request skips AppSec on any path.
  const pathExemption = site.injectionWafPreviewOnly && verification === undefined;
  if (pathExemption) {
    body.push(`@inspected not path ${AUTHORING_API_PATHS.join(' ')}`);
  }
  body.push(...sessionVerificationMatchers(site));
  if (site.discardRoute !== undefined) {
    body.push(...discardRouteMatchers(site.discardRoute));
  }
  body.push(...(pathRoute?.matchers ?? []));
  const publicPaths = publicPathRefusal(site);
  body.push(...publicPaths.matchers);
  // See render.comments.md, block 53.
  if (posture.membersMagicLinkRateLimit === 'enforcing') {
    body.push(...membersMagicLinkMatcher());
  }
  // Unconditional, unlike the throttle matcher: it is a refusal, not a
  // posture, so no posture setting may switch it off.
  body.push(...ghostSetupMatcher());
  body.push(...ghostThemeInstallMatcher());
  body.push(...breakGlassStripMatcher());
  const isGhost = site.backend === 'ghost';
  const readsOnly = site.contentApi === 'sign-up-box-only';
  if (readsOnly && !isGhost) {
    throw new Error(`site ${site.name} sets contentApi, which only a ghost site has`);
  }
  const noWebmentions = site.webmentions === 'refused';
  if (noWebmentions && !isGhost) {
    throw new Error(`site ${site.name} sets webmentions, which only a ghost site has`);
  }
  body.push(...(isGhost ? ghostBodyCapMatchers() : []));
  body.push(...(readsOnly ? contentApiMatchers() : []));
  body.push(...(noWebmentions ? [webmentionsMatcher()] : []));
  body.push(
    'route {',
    // Ahead of everything else, including request_body -- see hstsDirective's
    // own comment for why its position is load-bearing rather than tidiness.
    ...hstsDirective().map((line) => `\t${line}`),
    ...(isGhost ? nosniffDirective().map((line) => `\t${line}`) : []),
    // Before the body cap and the protection chain, so the WAF hop never carries it.
    `\t${breakGlassStrip()}`,
    // Why: does not terminate handler chain; ordering buys tidiness only. AppSec
    // caps at appsec_max_body_bytes anyway. See render.md §"siteBlock: request_body ordering".
    ...requestBodyDirective(site).map((line) => `\t${line}`),
    // After the site-wide cap: each later request_body wraps the body in a smaller limit.
    ...(isGhost ? ghostBodyCapDirectives().map((line) => `\t${line}`) : []),
    ...(pathRoute?.bodyCap ?? []).map((line) => `\t${line}`),
    ...protectionChain(posture, `${site.name}_per_ip`, {
      appsec: pathExemption ? 'except-authoring' : 'all',
      ...(site.backend === 'nextcloud' ? { rateLimitEvents: NEXTCLOUD_RATE_LIMIT_EVENTS } : {}),
      membersMagicLink: true,
      beforeAppsec: [
        ...(site.discardRoute === undefined ? [] : discardRouteResponses()),
        ...publicPaths.responses,
      ],
      ...(verification === undefined ? {} : { verification }),
    }).map((line) => `\t${line}`),
    `\t${ghostSetupRefusal()}`,
    `\t${ghostThemeInstallRefusal()}`,
    ...(readsOnly ? signUpBoxReadsOnly().map((line) => `\t${line}`) : []),
    ...(noWebmentions ? [`\t${webmentionsRefusal()}`] : []),
    ...(isGhost ? uploadGuard().map((line) => `\t${line}`) : []),
    ...(isGhost ? widgetAssets().map((line) => `\t${line}`) : []),
    ...(isGhost && site.media !== undefined
      ? tenantMedia(site.media, address).map((line) => `\t${line}`)
      : []),
    // After the whole protection chain, so the route is inspected like any other path.
    ...(pathRoute?.answers ?? []).map((line) => `\t${line}`),
    `\treverse_proxy ${address}`,
    '}'
  );
  body.push(...blockedPageErrorBlock({ nosniff: isGhost }));

  return { addresses: hostnames, body };
}

function redirectBlock(redirect: HostRedirect, zone: string, posture: EdgePosture): Block {
  return {
    addresses: [assertHostname(redirect.from)],
    body: [
      ...logDirective(ACCESS_LOG),
      ...tlsDirective(),
      'route {',
      ...hstsDirective().map((line) => `\t${line}`),
      ...protectionChain(posture, zone, { appsec: 'none' }).map((line) => `\t${line}`),
      `\tredir https://${assertHostname(redirect.to)}{uri} ${redirect.temporary ? 'temporary' : 'permanent'}`,
      '}',
      ...blockedPageErrorBlock({ nosniff: false }),
    ],
  };
}

// Why: the heredoc marker a fixed file's body is closed by. A body line equal to it
// would end the heredoc early, so the renderer refuses one. See render.md §"staticFilesBlock".
const SHARED_FILE_HEREDOC = 'SHARED_TENANT_FILE_EOF';

// See render.comments.md, block 54.
function staticFilesBlock(
  site: StaticSite,
  files: readonly StaticTextFile[],
  posture: EdgePosture
): Block {
  const routes = files.flatMap((file, index) => {
    if (!/^\/[A-Za-z0-9_./-]+$/.test(file.path) || file.path.includes('..')) {
      throw new Error(
        `static file path ${file.path} must be a plain literal path (letters, digits, _ . - /)`
      );
    }
    if (!file.body.endsWith('\n')) {
      throw new Error(
        `static file ${file.path} must end with a newline, so its heredoc closes on its own line`
      );
    }
    if (file.body.split('\n').includes(SHARED_FILE_HEREDOC)) {
      throw new Error(
        `static file ${file.path} has a body line equal to the heredoc marker ${SHARED_FILE_HEREDOC}`
      );
    }
    const matcher = `@file_${index}`;
    return [
      `${matcher} path ${file.path}`,
      `header ${matcher} Content-Type "${file.contentType}"`,
      `respond ${matcher} <<${SHARED_FILE_HEREDOC}\n${file.body}${SHARED_FILE_HEREDOC}`,
    ];
  });
  return {
    addresses: [assertHostname(site.hostname)],
    body: [
      ...logDirective(ACCESS_LOG),
      ...tlsDirective(),
      'route {',
      ...[
        ...hstsDirective(),
        ...cspDirective(staticSiteCsp('')),
        'request_body {',
        `\tmax_size ${STATIC_SITE_REQUEST_BODY_MAX_SIZE}`,
        '}',
        ...protectionChain(posture, `${site.name}_per_ip`, { appsec: 'all' }),
        ...routes,
        'respond 404',
      ].map((line) => `\t${line}`),
      '}',
      ...blockedPageErrorBlock({ nosniff: false }),
    ],
  };
}

// Why: fixed-page hostname with same TLS/throttle posture as siteBlock; no upstream,
// no members route; strict CSP (inline only). See render.md §"staticBlock".
function staticBlock(site: StaticSite, posture: EdgePosture): Block {
  const files: readonly StaticTextFile[] | undefined = SHARED_TENANT_FILES[site.name];
  if (files !== undefined) {
    return staticFilesBlock(site, files, posture);
  }
  const html = staticSiteContent(site);
  return {
    addresses: [assertHostname(site.hostname)],
    body: [
      ...logDirective(ACCESS_LOG),
      ...tlsDirective(),
      'route {',
      // Ahead of everything else, same reasoning as hstsDirective's own
      // comment: both headers must survive a 429 or a 403 from the chain
      // below, not only the 200 this block otherwise always answers.
      ...hstsDirective().map((line) => `\t${line}`),
      ...cspDirective(staticSiteCsp(html)).map((line) => `\t${line}`),
      ...['request_body {', `\tmax_size ${STATIC_SITE_REQUEST_BODY_MAX_SIZE}`, '}'].map(
        (line) => `\t${line}`
      ),
      ...protectionChain(posture, `${site.name}_per_ip`, { appsec: 'all' }).map(
        (line) => `\t${line}`
      ),
      // Set immediately ahead of `respond`, not with the headers above:
      // unlike HSTS and the CSP, this describes the 200 body specifically,
      // and a request the chain above already answered (429, 403) never
      // reaches this line.
      `\theader Content-Type "${STATIC_SITE_CONTENT_TYPE}"`,
      `\trespond "${html}" 200`,
      '}',
      ...blockedPageErrorBlock({ nosniff: false }),
    ],
  };
}

// Why: loopback listener makes posture observable before hostnames resolve;
// rendered twice (bare port and host-qualified). See render.md §"probeBlock".
export function probeBlock(
  posture: EdgePosture,
  address: string,
  generalZone: string,
  marker: string
): Block {
  const body: string[] = [...logDirective(PROBE_LOG)];
  // Carries the members magic-link matcher too, same as a real site: this is
  // what lets the throttle be trip-tested with a loopback `curl` before any
  // hostname serves the path for real, the same way the general throttle
  // already is (RUNBOOK-edge.md §8a).
  if (posture.membersMagicLinkRateLimit === 'enforcing') {
    body.push(...membersMagicLinkMatcher());
  }
  // Same refusal as a real site, so a loopback `curl` can prove it before any
  // hostname serves the path for real.
  body.push(...ghostSetupMatcher());
  body.push(...ghostThemeInstallMatcher());
  body.push(...breakGlassStripMatcher());
  body.push(
    'route {',
    `\t${breakGlassStrip()}`,
    ...protectionChain(posture, generalZone, {
      appsec: 'all',
      membersMagicLink: true,
    }).map((line) => `\t${line}`),
    `\t${ghostSetupRefusal()}`,
    `\t${ghostThemeInstallRefusal()}`,
    // See render.comments.md, block 55.
    `\theader ${PROBE_MARKER_HEADER} ${marker}`,
    '\trespond 204',
    '}',
    // The same page as a real site, so a loopback `curl` from a banned address can see it.
    ...blockedPageErrorBlock({ nosniff: false })
  );
  return { addresses: [address], body };
}

/** See render.comments.md, block 56. */
export function metricsBlock(): Block {
  return {
    addresses: [`:${METRICS_PORT}`],
    body: ['metrics'],
  };
}

export function globalOptions(): string[] {
  return [
    '{',
    // No stable ACME account and no expiry notice without one. Read from the
    // environment rather than committed, for the same reason the bouncer key
    // is: an address in a public tree is an address in a scraper's list.
    '\temail {env.ACME_EMAIL}',
    `\tacme_ca ${ACME_DIRECTORY}`,
    // See render.comments.md, block 57.
    '\tservers {',
    '\t\tprotocols h1 h2',
    '\t\tmetrics',
    '\t}',
    ...defaultLogDirective().map((line) => `\t${line}`),
    '\tcrowdsec {',
    `\t\tapi_url ${CROWDSEC_LAPI_URL}`,
    '\t\tapi_key {env.CROWDSEC_BOUNCER_KEY}',
    '\t\tticker_interval 15s',
    `\t\tappsec_url ${CROWDSEC_APPSEC_URL}`,
    `\t\tappsec_max_body_bytes ${APPSEC_MAX_BODY_BYTES}`,
    `\t\tappsec_timeout ${APPSEC_TIMEOUT}`,
    // A bare flag: the parser rejects an argument here. Absent, the bouncer
    // fails *closed*, and the appsec handler is in the route in every posture —
    // so a CrowdSec restart would answer 500 for every request on every site,
    // including in the posture that is supposed to be unable to affect one.
    '\t\tappsec_fail_open',
    // A bare flag. Without it the bouncer writes a 403 itself, with no body, and no
    // `handle_errors` ever sees it; with it the refusal is a Caddy error, so the page in
    // `blockedPageErrorBlock` answers. Status and logged line are unchanged.
    '\t\tenable_caddy_error',
    // See render.comments.md, block 58.
    '\t\tenable_caddy_metrics',
    '\t}',
    '}',
  ];
}

export function renderBlock(block: Block): string[] {
  return [`${block.addresses.join(', ')} {`, ...block.body.map((line) => `\t${line}`), '}'];
}

// Why: two sites on one upstream = one tenant serves another's content/sessions;
// typo in address is well-formed and wrong. See render.md §"assertUpstreamsAreDistinct".
function assertUpstreamsAreDistinct(servable: readonly EdgeSite[]): void {
  const seen = new Map<string, string>();
  for (const site of servable) {
    const upstream = site.privateUpstream;
    if (upstream === undefined) continue;
    // A path route's upstream is a backend of this site too, and no other site may share it.
    const proxied: Array<[PrivateUpstream, string]> = [[upstream, site.name]];
    if (site.pathRoute?.upstream !== undefined) {
      proxied.push([site.pathRoute.upstream, `${site.name} pathRoute`]);
    }
    for (const [target, label] of proxied) {
      const address = `${target.host}:${target.port}`;
      const owner = seen.get(address);
      if (owner !== undefined) {
        throw new Error(
          `sites ${owner} and ${label} both proxy to ${address}. Two hostnames sharing one ` +
            "backend means each serves the other's content and sessions -- take each site's port " +
            'from its own stack rather than from what is free on the host.'
        );
      }
      seen.set(address, label);
    }
  }
}

// Why: two sites claiming one hostname = Caddy renders two site blocks for it and
// silently lets one shadow the other. See render.md §"assertHostnamesAreDistinct".
function assertHostnamesAreDistinct(servable: readonly EdgeSite[]): void {
  const seen = new Map<string, string>();
  for (const site of servable) {
    for (const hostname of site.hostnames) {
      const owner = seen.get(hostname);
      if (owner !== undefined) {
        throw new Error(
          `sites ${owner} and ${site.name} both claim ${hostname}; Caddy would let one ` +
            'site block silently shadow the other.'
        );
      }
      seen.set(hostname, site.name);
    }
  }
}

/** See render.comments.md, block 59. */
function assertStaticHostnamesAreDistinct(
  staticSites: readonly StaticSite[],
  servableHostnames: ReadonlySet<string>
): void {
  const seen = new Set<string>();
  for (const site of staticSites) {
    if (servableHostnames.has(site.hostname)) {
      throw new Error(
        `static site ${site.name} declares ${site.hostname}, which an EdgeSite in sites.ts ` +
          'already serves -- one hostname cannot be both proxied and answered statically.'
      );
    }
    if (seen.has(site.hostname)) {
      throw new Error(`two static sites both declare ${site.hostname}.`);
    }
    seen.add(site.hostname);
  }
}

export function renderCaddyfile(
  sites: readonly EdgeSite[],
  hostRedirects: readonly HostRedirect[],
  posture: EdgePosture,
  staticSites: readonly StaticSite[] = []
): string {
  const servable = servableSites(sites);
  assertUpstreamsAreDistinct(servable);
  assertHostnamesAreDistinct(servable);
  const servableHostnames = new Set(servable.flatMap((site) => site.hostnames));
  assertStaticHostnamesAreDistinct(staticSites, servableHostnames);

  // A redirect source needs its own certificate before it can redirect
  // anything, so it is only rendered when its target is a hostname this edge
  // actually serves. Rendering it earlier would put the edge into an HTTP-01
  // retry loop for a name whose DNS still points at GCP.
  // An entry with an explicit `switchedOn` is the owner's switch: it does not
  // need its target served here (the target may be another edge's site).
  // But a switched-on entry whose source is not a served site would vanish
  // from the Caddyfile with no error, so the render refuses instead. Removing
  // the source's site entry (or its upstream) must fail loudly.
  for (const redirect of hostRedirects) {
    if (redirect.switchedOn === true && !servableHostnames.has(redirect.from)) {
      throw new Error(
        `redirect ${redirect.from} -> ${redirect.to} is switched on, but ${redirect.from} is ` +
          'not a served site in sites.ts (no site entry, or no upstream). It would disappear ' +
          'silently: keep the old site until the redirect is switched off.'
      );
    }
  }
  const redirects = hostRedirects.filter(
    (redirect) =>
      servableHostnames.has(redirect.from) &&
      (redirect.switchedOn ?? servableHostnames.has(redirect.to))
  );
  const redirectSources = new Set(redirects.map((redirect) => redirect.from));

  const blocks: Block[] = [];
  for (const site of servable) {
    const serving = site.hostnames
      .filter((hostname) => !redirectSources.has(hostname))
      .map(assertHostname);
    if (serving.length > 0) {
      blocks.push(siteBlock(site, serving, posture));
    }
    for (const redirect of redirects.filter((entry) => site.hostnames.includes(entry.from))) {
      blocks.push(redirectBlock(redirect, `${site.name}_redirect_per_ip`, posture));
    }
  }
  for (const site of staticSites) {
    blocks.push(staticBlock(site, posture));
  }
  // Host-qualified first, bare port second. Caddy picks the most specific
  // matching site regardless of order, so this is for the reader, not for it.
  blocks.push(
    probeBlock(
      posture,
      `http://${PROBE_HOSTNAME}:${PROBE_PORT}`,
      'probe_host_per_ip',
      PROBE_MARKER_HOST
    )
  );
  blocks.push(probeBlock(posture, `:${PROBE_PORT}`, 'probe_per_ip', PROBE_MARKER_BARE));
  blocks.push(metricsBlock());

  // No blank line between the banner and the global options block: `caddy fmt`
  // removes one, and a rendered file that its own formatter would rewrite makes
  // every future diff ambiguous about whether the config or the layout changed.
  const lines = [...GENERATED_BANNER, ...globalOptions()];
  for (const block of blocks) {
    lines.push('', ...renderBlock(block));
  }
  return `${lines.join('\n')}\n`;
}

/** See render.comments.md, block 60. */
export function renderAppsecAcquisition(posture: EdgePosture): string {
  const configs =
    posture.crowdsec !== 'detect-only'
      ? [APPSEC_CONFIG_GHOST_ADMIN, APPSEC_CONFIG_INBAND, APPSEC_CONFIG_OUT_OF_BAND]
      : [APPSEC_CONFIG_GHOST_ADMIN, APPSEC_CONFIG_OUT_OF_BAND];

  return `${[
    ...GENERATED_BANNER,
    'source: appsec',
    'name: edge',
    // Bound to every interface inside the container, reachable only from the
    // Compose network: the AppSec port is published nowhere.
    'listen_addr: 0.0.0.0:7422',
    'appsec_configs:',
    ...configs.map((config) => `  - ${config}`),
    'labels:',
    '  type: appsec',
  ].join('\n')}\n`;
}

/** Caddy's JSON access log, parsed by the `crowdsecurity/caddy` collection. */
export function renderCaddyLogAcquisition(): string {
  return `${[
    ...GENERATED_BANNER,
    'source: file',
    'filenames:',
    `  - ${ACCESS_LOG}`,
    'labels:',
    '  type: caddy',
  ].join('\n')}\n`;
}

/** See render.comments.md, block 61. */
export const EVERY_HOST = 'every-host' as const;
export type HostScope = EdgeSite[] | typeof EVERY_HOST;

/** See render.comments.md, block 62. */
function ghostHostnames(entries: HostScope): string[] | null {
  if (entries === EVERY_HOST) {
    return null;
  }
  const hostnames = entries
    .filter((site) => site.backend === 'ghost')
    .flatMap((site) => site.hostnames);
  for (const host of hostnames) {
    if (!HOSTNAME.test(host)) {
      throw new Error(`Ghost hostname ${host} is not a plain lower-case hostname`);
    }
  }
  return hostnames;
}

const quotedList = (values: readonly string[]): string =>
  `[${values.map((value) => `'${value}'`).join(', ')}]`;

/** See render.comments.md, block 63. */
export function renderGhostAdminAppsecConfig(entries: HostScope): string {
  const hosts = ghostHostnames(entries);
  return `${[
    ...GENERATED_BANNER,
    `name: ${APPSEC_CONFIG_GHOST_ADMIN}`,
    // No `description:`: CrowdSec reads an appsec-config strictly and has no such field.
    '# Ghost admin design and announcement previews, on our Ghost hostnames only.',
    'pre_eval:',
    '  - filter: >-',
    '      IsOutBand == true &&',
    ...(hosts === null ? [] : [`      req.Host in ${quotedList(hosts)} &&`]),
    "      req.Method == 'POST' &&",
    "      req.URL.Path == '/' &&",
    '      req.ContentLength == 0 &&',
    "      req.Header.Get('Content-Type') == 'text/html;charset=utf-8' &&",
    "      req.Header.Get('X-Ghost-Preview') != ''",
    '    apply:',
    ...GHOST_PREVIEW_CRS_RULE_IDS.map((id) => `      - RemoveOutBandRuleByID(${id})`),
  ].join('\n')}\n`;
}

/** See render.comments.md, block 64. */
export function renderHubAdminProbingPostoverflow(): string {
  return `${[
    ...GENERATED_BANNER,
    'name: branchleft/hub-admin-interface-probing-is-silenced',
    'description: The hub admin-interface probing scenario never bans; branchleft/http-admin-interface-probing does',
    'whitelist:',
    `  reason: replaced by ${ADMIN_PROBING_SCENARIO}`,
    '  expression:',
    `    - evt.Overflow.Alert.GetScenario() == '${HUB_ADMIN_PROBING_SCENARIO}'`,
  ].join('\n')}\n`;
}

/** See render.comments.md, block 65. */
export function renderAdminProbingScenario(entries: HostScope): string {
  const hosts = ghostHostnames(entries);
  return `${[
    ...GENERATED_BANNER,
    'type: leaky',
    `name: ${ADMIN_PROBING_SCENARIO}`,
    'description: Generic HTTP admin interface probing, not counting the Ghost admin API on a Ghost hostname',
    'filter: >-',
    "  evt.Meta.service == 'http' &&",
    "  evt.Meta.log_type in ['http_access-log', 'http_error-log'] &&",
    "  evt.Meta.http_status in ['404', '403'] &&",
    '  any(File("admin_interfaces.txt"), { Lower(evt.Meta.http_path) contains # }) &&',
    '  not (',
    ...(hosts === null ? [] : [`    evt.Meta.target_fqdn in ${quotedList(hosts)} &&`]),
    `    evt.Meta.http_path startsWith '${GHOST_ADMIN_API_PREFIX}' &&`,
    "    not (evt.Meta.http_path matches '(?i)[.][.]|%2e')",
    '  )',
    'groupby: evt.Meta.source_ip',
    'distinct: evt.Meta.http_path',
    'data:',
    '  - source_url: https://hub-data.crowdsec.net/web/admin_interfaces.txt',
    '    dest_file: admin_interfaces.txt',
    '    type: string',
    'capacity: 2',
    'leakspeed: 10s',
    'blackhole: 1m',
    'labels:',
    '  confidence: 3',
    '  spoofable: 0',
    '  classification:',
    '    - attack.T1595',
    '  behavior: "http:scan"',
    '  label: "HTTP Admin Interface Probing"',
    '  service: http',
    '  remediation: true',
  ].join('\n')}\n`;
}

/** See render.comments.md, block 66. */
export function renderTrustedSessionWhitelist(): string {
  return `${[
    ...GENERATED_BANNER,
    `name: ${TRUSTED_SESSION_WHITELIST}`,
    'description: Requests whose signed-in session the edge verified with the site itself',
    "filter: evt.Line.Labels.type == 'caddy'",
    'whitelist:',
    '  reason: a session the edge verified',
    '  expression:',
    `    - JsonExtract(evt.Line.Raw, '${TRUSTED_SESSION_VAR}') == '1'`,
  ].join('\n')}\n`;
}

/** See render.comments.md, block 67. */
export function renderGhostBruteForceScenario(entries: HostScope): string {
  const hosts = ghostHostnames(entries);
  return `${[
    ...GENERATED_BANNER,
    'type: leaky',
    `name: ${GHOST_BRUTE_FORCE_SCENARIO}`,
    'description: Repeated failed Ghost admin sign-ins or admin API key failures from one address',
    'filter: >-',
    "  evt.Meta.service == 'http' &&",
    "  evt.Meta.log_type == 'http_access-log' &&",
    ...(hosts === null ? [] : [`  evt.Meta.target_fqdn in ${quotedList(hosts)} &&`]),
    '  (',
    "    (evt.Meta.http_verb == 'POST' &&",
    "     evt.Meta.http_path matches '(?i)^/ghost/api/(?:[^/?]+/)?admin/session/?(?:[?]|$)' &&",
    `     evt.Meta.http_status in ${quotedList(GHOST_FAILED_SIGNIN_STATUSES.map(String))}) ||`,
    "    (evt.Meta.http_status == '401' &&",
    "     evt.Meta.http_path matches '(?i)^/ghost/api/(?:[^/?]+/)?admin/')",
    '  )',
    'groupby: evt.Meta.source_ip',
    `capacity: ${GHOST_BRUTE_FORCE_CAPACITY}`,
    `leakspeed: ${GHOST_BRUTE_FORCE_LEAKSPEED}`,
    'blackhole: 1m',
    'labels:',
    '  confidence: 3',
    '  spoofable: 0',
    '  classification:',
    '    - attack.T1110',
    '  behavior: "http:bruteforce"',
    '  label: "Ghost admin brute force"',
    '  service: http',
    '  remediation: true',
  ].join('\n')}\n`;
}

/** See render.comments.md, block 68. */
export const REMEDIATION_DIR = '/etc/crowdsec-remediation';

/** The hub's out-of-band Core Rule Set scenario, the "sixth note bans" rule. */
const OUT_OF_BAND_SCENARIO = 'crowdsecurity/crowdsec-appsec-outofband';

/** See render.comments.md, block 69. */
export function renderProfiles(): string {
  const rungs = BAN_LADDER_MINUTES.join(', ');
  const last = BAN_LADDER_MINUTES.length - 1;
  const durationExpr =
    `Sprintf('%dm', [${rungs}][min(GetDecisionsSinceCount(Alert.GetValue(), ` +
    `'${BAN_LADDER_WINDOW}'), ${last})])`;
  return `${[
    ...GENERATED_BANNER,
    'name: branchleft_remediation',
    'filters:',
    '  - Alert.Remediation == true && Alert.GetScope() in ["Ip", "Range"]',
    'decisions:',
    '  - type: ban',
    // The first rung, used only if the expression below cannot be evaluated.
    `    duration: ${BAN_LADDER_MINUTES[0]}m`,
    `duration_expr: "${durationExpr}"`,
    'on_success: break',
  ].join('\n')}\n`;
}

/** See render.comments.md, block 70. */
export function renderSimulation(): string {
  if (!WATCH_ONLY_SCENARIOS.every((name) => name === OUT_OF_BAND_SCENARIO)) {
    throw new Error(
      `only ${OUT_OF_BAND_SCENARIO} may be watch-only until the false-alarm review names another`
    );
  }
  return `${[
    ...GENERATED_BANNER,
    'simulation: false',
    'exclusions:',
    ...WATCH_ONLY_SCENARIOS.map((name) => `  - ${name}`),
  ].join('\n')}\n`;
}

/** The hostnames of every Nextcloud site, checked as `ghostHostnames` checks Ghost's. */
function nextcloudHostnames(entries: EdgeSite[]): string[] {
  const hostnames = entries
    .filter((site) => site.backend === 'nextcloud')
    .flatMap((site) => site.hostnames);
  for (const host of hostnames) {
    if (!HOSTNAME.test(host)) {
      throw new Error(`Nextcloud hostname ${host} is not a plain lower-case hostname`);
    }
  }
  return hostnames;
}

/** See render.comments.md, block 71. */
const NEXTCLOUD_NORMAL_TRAFFIC: readonly { path: string; statuses: readonly number[] }[] = [
  {
    path: '^/(?:remote|public)[.]php/(?:web)?dav(?:/|[?]|$)',
    statuses: [200, 201, 204, 207, 304, 404, 409, 412, 423],
  },
  {
    path: '^/ocs/v[12][.]php/apps/spreed/',
    statuses: [200, 201, 304, 400, 403, 404, 409, 412],
  },
  {
    path:
      '^(?:/index[.]php)?/(?:core/preview|avatar/|apps/(?:files/api/v1/thumbnail|' +
      'files_trashbin/preview|files_versions/preview|photos/api/v1/preview|' +
      'files_sharing/publicpreview|theming/))',
    statuses: [200, 304, 404],
  },
];

/** See render.comments.md, block 72. */
export function renderNextcloudWhitelist(entries: EdgeSite[]): string {
  const hosts = nextcloudHostnames(entries);
  if (hosts.length === 0) {
    throw new Error('no site has backend nextcloud, so there is no Nextcloud profile to render');
  }
  return `${[
    ...GENERATED_BANNER,
    'name: branchleft/nextcloud-profile',
    "description: Nextcloud's own normal traffic on our Nextcloud hostnames",
    'filter: >-',
    "  evt.Meta.service == 'http' &&",
    "  evt.Meta.log_type == 'http_access-log' &&",
    `  evt.Meta.target_fqdn in ${quotedList(hosts)} &&`,
    "  not (evt.Meta.http_path matches '(?i)[.][.]|%2e')",
    'whitelist:',
    "  reason: Nextcloud's own traffic on a Nextcloud hostname",
    '  expression:',
    ...NEXTCLOUD_NORMAL_TRAFFIC.map(
      ({ path, statuses }) =>
        `    - evt.Meta.http_path matches '${path}' && ` +
        `evt.Meta.http_status in ${quotedList(statuses.map(String))}`
    ),
  ].join('\n')}\n`;
}
