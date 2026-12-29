import type { EdgePosture } from '../edge/posture';
import { ACCESS_LOG, logDirective, protectionChain, renderBlock, type Block } from '../edge/render';

// Why: the media address of the tenant edge. Pure strings, spliced into the tenant
// Caddyfile. See render.md, "The media address".

/** One shared bucket. Its name identifies no tenant; the host is the bucket's S3 endpoint. */
export interface MediaShard {
  /** The name the folder register uses for this shard. */
  readonly name: string;
  /** The S3 endpoint, a plain hostname. */
  readonly host: string;
  /** The bucket, read path-style. */
  readonly bucket: string;
}

/**
 * The three shared buckets (`SHARED_BUCKET_NAMES` in `hetzner/mediaBuckets.ts`), in `nbg1`.
 * With no folder mapped to a shard, every media request is still refused.
 */
export const MEDIA_SHARDS: readonly MediaShard[] = [
  { name: 'one', host: 'nbg1.your-objectstorage.com', bucket: 'branchleft-shared-media-1' },
  { name: 'two', host: 'nbg1.your-objectstorage.com', bucket: 'branchleft-shared-media-2' },
  { name: 'three', host: 'nbg1.your-objectstorage.com', bucket: 'branchleft-shared-media-3' },
];

const SHARD_NAME = /^[a-z][a-z0-9]{0,15}$/;
const BUCKET_NAME = /^(?!-)[a-z0-9-]{3,63}(?<!-)$/;
const HOSTNAME = /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

/** Where the host puts what the tenant register decides, mounted read-only into Caddy. */
export const MEDIA_DATA_DIR = '/etc/caddy-media';
/** The site blocks that name the media address: `<name> { import tenant_media }`. */
export const MEDIA_SITES_GLOB = `${MEDIA_DATA_DIR}/*.caddy`;
/** One `<folder> <shard>` pair per line. */
export const MEDIA_FOLDERS_GLOB = `${MEDIA_DATA_DIR}/folders/*.map`;
export const MEDIA_SNIPPET = 'tenant_media';

/**
 * The cache service on the Compose network, the Caddy listener every request to it passes
 * (so Caddy's own counter is the cache's request count), and the listener it reads from.
 */
export const MEDIA_CACHE_ADDRESS = 'media-cache:8080';
export const MEDIA_CACHE_PORT = 18081;
export const MEDIA_CACHE_SERVER = 'media_cache';
export const MEDIA_SHARD_PORT = 18080;
export const MEDIA_SHARD_SERVER = 'media_shard';
const SHARD_HOST_SUFFIX = 'media-shard.invalid';

/**
 * A folder is the tenant's opaque prefix: the gateway's rule (16 to 128 of letters, digits, `_` and `-`),
 * the same rule the entry program holds in FOLDER. The register is the real gate; this only bounds the shape.
 */
const FOLDER_PATTERN = '[A-Za-z0-9_-]{16,128}';
const MEDIA_RATE_LIMIT_EVENTS = 1200;
const MEDIA_RATE_LIMIT_ZONE = 'media_per_ip';

/** What readers' browsers keep, and what the edge keeps; a missing object is remembered briefly. */
export const MEDIA_BROWSER_MAX_AGE = 86400;
export const MEDIA_EDGE_TTL_SECONDS = 3600;
export const MEDIA_MISSING_TTL_SECONDS = 30;
/** What a reader is told to wait when the bucket says it is busy. */
export const MEDIA_RETRY_AFTER_SECONDS = 2;

/** Active content is refused on this address as on a tenant's own: Ghost's extension list. */
const ACTIVE_EXTENSIONS = [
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
const ACTIVE_PATH_REGEXP = `(?i)[.](?:${ACTIVE_EXTENSIONS.join('|')})/*$`;
const TRAVERSAL_EXPRESSION =
  "{http.request.orig_uri}.matches('(?i)(?:^|/)(?:[.]|%2e){2}(?:/|%2f|[?]|$)')";
const INERT_HEADERS = [
  'header >X-Content-Type-Options "nosniff"',
  `header >Content-Security-Policy "default-src 'none'; sandbox"`,
];
/** The raster types a reader sees inline. Exact matches only: anything else is a download. */
const INLINE_IMAGE_TYPES = [
  'image/jpeg',
  'image/png',
  'image/gif',
  'image/webp',
  'image/avif',
  'image/x-icon',
  'image/vnd.microsoft.icon',
];
const BUCKET_HEADERS_STRIPPED = [
  'x-amz-request-id',
  'x-amz-version-id',
  'x-amz-expiration',
  'x-amz-storage-class',
  'x-rgw-object-type',
  'Strict-Transport-Security',
  'Set-Cookie',
];

/** The refusal of a shard list that could write a wrong route. Names and buckets must be distinct. */
export function assertShards(shards: readonly MediaShard[]): void {
  const names = new Set<string>();
  const buckets = new Set<string>();
  for (const shard of shards) {
    if (!SHARD_NAME.test(shard.name)) {
      throw new Error(`media shard name "${shard.name}" must be a short lower-case word`);
    }
    if (!HOSTNAME.test(shard.host)) {
      throw new Error(`media shard host "${shard.host}" is not a plain hostname`);
    }
    if (!BUCKET_NAME.test(shard.bucket)) {
      throw new Error(`media shard bucket "${shard.bucket}" is not a bucket name`);
    }
    if (names.has(shard.name)) {
      throw new Error(`media shard name "${shard.name}" is used twice`);
    }
    if (buckets.has(`${shard.host}/${shard.bucket}`)) {
      throw new Error(`media shard bucket "${shard.bucket}" is used twice`);
    }
    names.add(shard.name);
    buckets.add(`${shard.host}/${shard.bucket}`);
  }
}

/**
 * The bucket-to-shard file the entry program reads (`{"bucket": "shard", ...}`, nothing else), committed as
 * hetzner/edge-t/media-shards.json and held equal to this by media.test.ts. One source for the shard list.
 */
export function renderMediaShardsFile(shards: readonly MediaShard[]): string {
  assertShards(shards);
  const pairs = shards.map((shard): [string, string] => [shard.bucket, shard.name]);
  pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `${JSON.stringify(Object.fromEntries(pairs), null, 2)}\n`;
}

const tab = (lines: readonly string[], depth = 1): string[] =>
  lines.map((line) => `${'\t'.repeat(depth)}${line}`);

/** See media.comments.md, block 1. */
export function renderMediaSnippet(shards: readonly MediaShard[], posture: EdgePosture): string[] {
  assertShards(shards);
  const known =
    shards.length === 0
      ? 'false'
      : `{media_shard} in [${shards.map((shard) => `'${shard.name}'`).join(', ')}]`;
  const body: string[] = [
    ...logDirective(ACCESS_LOG),
    'route {',
    // First, so Caddy's own refusals below carry the inert headers too.
    ...tab(INERT_HEADERS),
    ...tab(
      protectionChain(posture, MEDIA_RATE_LIMIT_ZONE, {
        appsec: 'none',
        rateLimitEvents: MEDIA_RATE_LIMIT_EVENTS,
      })
    ),
    '\t@media_method not method GET HEAD',
    '\trespond @media_method 405',
    '\t@media_query expression `{http.request.uri.query} != ""`',
    '\trespond @media_query 400',
    '\t@media_traversal expression `' + TRAVERSAL_EXPRESSION + '`',
    '\trespond @media_traversal 404',
    '\t@media_active path_regexp ' + ACTIVE_PATH_REGEXP,
    '\trespond @media_active 403',
    `\t@media_object path_regexp media_object ^/(${FOLDER_PATTERN})/[^/]`,
    '\thandle @media_object {',
    '\t\tmap {http.regexp.media_object.1} {media_shard} {',
    '\t\t\tdefault ""',
    `\t\t\timport ${MEDIA_FOLDERS_GLOB}`,
    '\t\t}',
    `\t\t@media_known expression \`${known}\``,
    '\t\thandle @media_known {',
    `\t\t\treverse_proxy 127.0.0.1:${MEDIA_CACHE_PORT} {`,
    `\t\t\t\theader_up Host {media_shard}.${SHARD_HOST_SUFFIX}`,
    '\t\t\t\theader_up -Cookie',
    '\t\t\t\theader_up -Authorization',
    '\t\t\t\theader_down -Server',
    '\t\t\t\ttransport http {',
    '\t\t\t\t\tdial_timeout 1s',
    '\t\t\t\t\tresponse_header_timeout 25s',
    '\t\t\t\t}',
    // A 304 has no Content-Type, so it would fall to the attachment block below. A browser
    // merges a 304's headers into the stored answer, so it must copy through unchanged.
    '\t\t\t\t@media_unchanged status 304',
    '\t\t\t\thandle_response @media_unchanged {',
    '\t\t\t\t\tcopy_response',
    '\t\t\t\t}',
    // Caddy's response matchers take one header value each, so each inline type is its own
    // matcher that copies through. Everything else, errors included, falls to the last block.
    ...INLINE_IMAGE_TYPES.flatMap((type, index) => [
      `\t\t\t\t@media_inline_${index} header Content-Type ${type}`,
      `\t\t\t\thandle_response @media_inline_${index} {`,
      '\t\t\t\t\tcopy_response',
      '\t\t\t\t}',
    ]),
    '\t\t\t\thandle_response {',
    '\t\t\t\t\theader >Content-Disposition "attachment"',
    '\t\t\t\t\tcopy_response',
    '\t\t\t\t}',
    '\t\t\t}',
    '\t\t}',
    '\t\trespond 404',
    '\t}',
    '\trespond 404',
    '}',
  ];
  return [`(${MEDIA_SNIPPET}) {`, ...tab(body), '}'];
}

/** The two internal listeners, named so their request counters say what they count. */
export function mediaGlobalOptions(): string[] {
  return [
    `\tservers :${MEDIA_CACHE_PORT} {`,
    `\t\tname ${MEDIA_CACHE_SERVER}`,
    '\t}',
    `\tservers :${MEDIA_SHARD_PORT} {`,
    `\t\tname ${MEDIA_SHARD_SERVER}`,
    '\t\tmetrics {',
    '\t\t\tper_host',
    '\t\t}',
    '\t}',
  ];
}

/** What the bucket's answer becomes on the way to the cache. See render.md, "What the cache stores". */
function shardResponses(): string[] {
  return [
    '@media_found status 2xx 304',
    'handle_response @media_found {',
    `\theader Cache-Control "public, max-age=${MEDIA_BROWSER_MAX_AGE}"`,
    `\theader X-Accel-Expires ${MEDIA_EDGE_TTL_SECONDS}`,
    '\tcopy_response',
    '}',
    '@media_busy status 429 503',
    'handle_response @media_busy {',
    `\theader Retry-After ${MEDIA_RETRY_AFTER_SECONDS}`,
    '\theader Cache-Control "no-store"',
    '\trespond "The media store is busy. Try again shortly." 503',
    '}',
    '@media_missing status 403 404',
    'handle_response @media_missing {',
    `\theader Cache-Control "public, max-age=${MEDIA_MISSING_TTL_SECONDS}"`,
    `\theader X-Accel-Expires ${MEDIA_MISSING_TTL_SECONDS}`,
    '\trespond 404',
    '}',
    'handle_response {',
    '\theader Cache-Control "no-store"',
    '\trespond 502',
    '}',
  ];
}

/** See media.comments.md, block 2. */
export function renderMediaInternalBlocks(shards: readonly MediaShard[]): Block[] {
  assertShards(shards);
  const blocks: Block[] = [
    {
      addresses: [`http://:${MEDIA_CACHE_PORT}`],
      body: [
        `reverse_proxy ${MEDIA_CACHE_ADDRESS} {`,
        '\ttransport http {',
        '\t\tdial_timeout 3s',
        '\t\tresponse_header_timeout 20s',
        '\t}',
        '}',
      ],
    },
  ];
  blocks.push(
    ...shards.map((shard) => ({
      addresses: [`http://${shard.name}.${SHARD_HOST_SUFFIX}:${MEDIA_SHARD_PORT}`],
      body: [
        'route {',
        `\trewrite * /${shard.bucket}{http.request.uri.path}?`,
        `\treverse_proxy https://${shard.host} {`,
        '\t\theader_up Host {upstream_hostport}',
        '\t\theader_up -Cookie',
        '\t\theader_up -Authorization',
        ...tab(
          BUCKET_HEADERS_STRIPPED.map((name) => `header_down -${name}`),
          2
        ),
        '\t\ttransport http {',
        '\t\t\tdial_timeout 3s',
        '\t\t\tresponse_header_timeout 15s',
        '\t\t}',
        ...tab(shardResponses(), 2),
        '\t}',
        '}',
      ],
    }))
  );
  blocks.push({
    addresses: [`http://:${MEDIA_SHARD_PORT}`],
    body: ['header Cache-Control "no-store"', 'respond 404'],
  });
  return blocks;
}

/** The snippet, the host's own sites and register, and the shard listener, as Caddyfile text. */
export function renderMediaCaddyfileSections(
  shards: readonly MediaShard[],
  posture: EdgePosture
): string[] {
  const lines: string[] = [...renderMediaSnippet(shards, posture)];
  for (const block of renderMediaInternalBlocks(shards)) {
    lines.push('', ...renderBlock(block));
  }
  lines.push('', `import ${MEDIA_SITES_GLOB}`);
  return lines;
}
