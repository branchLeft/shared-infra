// What the edge accepts for a Ghost site ahead of Ghost itself: the size of a request body, and
// which Content API reads. Pure strings, spliced into both edges' Caddyfiles by their renderers.

/** Narrower caps on Ghost's JSON routes, below the site-wide bound (edge-t/render.md, "Request body caps"). */
export const GHOST_MEMBERS_BODY_MAX = '1MiB';
export const GHOST_ADMIN_JSON_BODY_MAX = '8MiB';
/** The Admin API's upload routes and the content import: these keep the site-wide bound. */
export const GHOST_BODY_UPLOAD_PATHS = [
  '/ghost/api/admin/images/upload*',
  '/ghost/api/admin/media/upload*',
  '/ghost/api/admin/files/upload*',
  '/ghost/api/admin/themes/upload*',
  '/ghost/api/admin/members/upload*',
  '/ghost/api/admin/db*',
];

/** Named matchers for the two narrower caps, defined at site-block scope. */
export function ghostBodyCapMatchers(): string[] {
  return [
    '@members_body {',
    '\tpath /members/*',
    '}',
    '@admin_json_body {',
    '\tpath /ghost/api/*',
    `\tnot path ${GHOST_BODY_UPLOAD_PATHS.join(' ')}`,
    '}',
  ];
}

/** The two `request_body` directives using those matchers; each is smaller than the site cap. */
export function ghostBodyCapDirectives(): string[] {
  return [
    'request_body @members_body {',
    `\tmax_size ${GHOST_MEMBERS_BODY_MAX}`,
    '}',
    'request_body @admin_json_body {',
    `\tmax_size ${GHOST_ADMIN_JSON_BODY_MAX}`,
    '}',
  ];
}

/** The Content API, unversioned and versioned. Caddy tests the decoded, cleaned path. */
const CONTENT_API = '(?i)^/+ghost/+api/+(?:[^/]+/+)?content(?:/|$)';

/**
 * The three reads Ghost's sign-up box makes on every page, each with the query it sends. The edge
 * writes this query itself, so the only thing a caller chooses is the public key.
 */
const SIGN_UP_BOX_READS = [
  { resource: 'settings', query: '' },
  { resource: 'newsletters', query: 'limit=100&' },
  { resource: 'tiers', query: 'limit=100&include=monthly_price,yearly_price,benefits&' },
];

const readPaths = (resource: string) =>
  `/ghost/api/content/${resource} /ghost/api/content/${resource}/`;

/** A dot segment, encoded or not, in the path as the client sent it. No page of a site has one. */
const DOT_SEGMENT = '(?i)^[^?]*(?:/|%2f)(?:[.]|%2e){2}(?:/|%2f|[?]|$)';

/** Named matchers for `signUpBoxReadsOnly`, at site-block scope. See render.md, "Content API". */
export function contentApiMatchers(): string[] {
  return [
    `@dot_segment expression \`{http.request.orig_uri}.matches('${DOT_SEGMENT}')\``,
    '@content_api_refused {',
    `\tpath_regexp ${CONTENT_API}`,
    '\tnot {',
    '\t\tmethod GET HEAD',
    `\t\tpath ${SIGN_UP_BOX_READS.map((read) => readPaths(read.resource)).join(' ')}`,
    '\t}',
    '}',
    ...SIGN_UP_BOX_READS.flatMap((read) => [
      `@content_api_${read.resource} path ${readPaths(read.resource)}`,
    ]),
  ];
}

/** The refusals, then the three reads with their query replaced. After the protection chain. */
export function signUpBoxReadsOnly(): string[] {
  return [
    'respond @dot_segment 403',
    'respond @content_api_refused 403',
    ...SIGN_UP_BOX_READS.map(
      (read) =>
        `rewrite @content_api_${read.resource} /ghost/api/content/${read.resource}/?${read.query}key={http.request.uri.query.key}`
    ),
  ];
}

/** Ghost's address for notices from other sites, in any spelling. See render.md, "Webmentions". */
export const webmentionsMatcher = () => '@webmentions path_regexp (?i)^/+webmentions(?:/|$)';

export const webmentionsRefusal = () => 'respond @webmentions 403';
