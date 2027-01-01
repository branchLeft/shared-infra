import { describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites/sites';
import type { EdgeSite, PathRoute, PrivateUpstream } from '../../sites/siteTypes';
import { blackboxTargets, renderPrometheusConfig } from '../monitoring/render';
import { renderStatusConfig } from '../status/render';
import type { EdgePosture } from './posture';
import { renderCaddyfile } from './render';

// Why: see render.md section "siteBlock: path route".

const ENFORCING: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};
const DETECT_ONLY: EdgePosture = {
  crowdsec: 'detect-only',
  rateLimit: 'off',
  membersMagicLinkRateLimit: 'off',
};

const PORTAL_HOST = 'portal.publicpress.co.uk';
const ROUTE_PATH = '/test-mail/read';
const READER = '10.20.1.50:8305';
const PORTAL = '10.20.1.50:8301';

const portal = sites.find((entry) => entry.name === 'tenant-portal') as EdgeSite;

/** The text of the top-level block whose address line is exactly `address`. */
function blockOf(rendered: string, address: string): string {
  const start = rendered.indexOf(`\n${address} {`);
  expect(start, `block ${address} must be rendered`).toBeGreaterThanOrEqual(0);
  return rendered.slice(start, rendered.indexOf('\n}\n', start));
}

const registryRender = (posture: EdgePosture = ENFORCING): string =>
  renderCaddyfile(sites, hostRedirects, posture, staticSites);

const portalBlock = (posture: EdgePosture = ENFORCING): string =>
  blockOf(registryRender(posture), PORTAL_HOST);

// A stand-in site with a route, on ports no registry entry uses.
const named = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({
  name: 'two-faced',
  hostnames: ['two-faced.test'],
  privateUpstream: { host: 'ops1', port: 9101 },
  backend: 'other',
  requestBodyMaxSize: '1MiB',
  pathRoute: {
    path: '/in/there',
    method: 'POST',
    upstream: { host: 'ops1', port: 9102 },
    requestBodyMaxSize: '4KiB',
  },
  ...overrides,
});

const routeWith = (overrides: Partial<PathRoute>): PathRoute => ({
  ...(named().pathRoute as PathRoute),
  ...overrides,
});

const renderOne = (entry: EdgeSite, posture: EdgePosture = ENFORCING): string =>
  renderCaddyfile([entry], [], posture);

// An oracle that reads the rendered block and decides what a request does, so a
// mutation of the block changes its answer. It models only the lines of the route.

interface Condition {
  matches: (method: string, target: string) => boolean;
}

const lines = (block: string): string[] => block.split('\n').map((line) => line.trim());

function matcherOf(all: string[], name: string): Condition {
  const open = all.indexOf(`${name} {`);
  if (open < 0) return { matches: () => false };
  const body = all.slice(open + 1, all.indexOf('}', open));
  const parts = body.map((line): Condition => {
    const method = /^(not )?method (\S+)$/.exec(line);
    if (method) {
      return { matches: (m) => (m === method[2]) !== (method[1] !== undefined) };
    }
    const target = /^expression `\{http\.request\.orig_uri\}\.matches\('(.*)'\)`$/.exec(line);
    if (target) {
      const re = new RegExp(target[1] as string);
      return { matches: (_m, t) => re.test(t) };
    }
    const negated = /^not expression `\{http\.request\.orig_uri\}\.matches\('(.*)'\)`$/.exec(line);
    if (negated) {
      const re = new RegExp(negated[1] as string);
      return { matches: (_m, t) => !re.test(t) };
    }
    throw new Error(`the oracle does not understand the matcher line: ${line}`);
  });
  return { matches: (m, t) => parts.every((part) => part.matches(m, t)) };
}

type Outcome = { upstream: string } | { status: number };

/** What the route does with a request, walking only the path route's own lines and the site's proxy. */
function decide(block: string, method: string, target: string): Outcome {
  const all = lines(block);
  const route = all.slice(all.indexOf('route {') + 1);
  for (const line of route) {
    const respond = /^respond (@path_route\S*) (\d+)$/.exec(line);
    if (respond && matcherOf(all, respond[1] as string).matches(method, target)) {
      return { status: Number(respond[2]) };
    }
    const proxy = /^reverse_proxy (?:(@path_route\S*) )?(\d+\.\d+\.\d+\.\d+:\d+)$/.exec(line);
    if (proxy && (proxy[1] === undefined || matcherOf(all, proxy[1]).matches(method, target))) {
      return { upstream: proxy[2] as string };
    }
  }
  throw new Error('the route reached its end without a proxy');
}

const BYTES: Record<string, number> = { KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3 };

/** The cap a request ends up under: the smallest `max_size` of every `request_body` that applies. */
function bodyCap(block: string, target: string): number {
  const all = lines(block);
  const caps: number[] = [];
  all.forEach((line, index) => {
    const head = /^request_body(?: (@\S+))? \{$/.exec(line);
    if (!head) return;
    const size = /^max_size (\d+)(KiB|MiB|GiB)$/.exec(all[index + 1] ?? '');
    expect(size, `request_body at line ${index} must carry a max_size`).not.toBeNull();
    if (head[1] === undefined || matcherOf(all, head[1]).matches('POST', target)) {
      caps.push(Number(size?.[1]) * (BYTES[size?.[2] as string] as number));
    }
  });
  return Math.min(...caps);
}

const upstreamOf = (outcome: Outcome): string | undefined =>
  'upstream' in outcome ? outcome.upstream : undefined;

// The four properties, each as a function of the block so a sabotage can be shown red.

const SENT_AS_ROUTE = [ROUTE_PATH, `${ROUTE_PATH}?x=1`, `${ROUTE_PATH}?`];
const NOT_THE_ROUTE = [
  '/',
  '/test-mail',
  '/test-mail/',
  `${ROUTE_PATH}/`,
  `${ROUTE_PATH}x`,
  `${ROUTE_PATH}.json`,
  `${ROUTE_PATH}/..`,
  `/x${ROUTE_PATH}`,
  `/${ROUTE_PATH}`,
  `/${ROUTE_PATH}/`,
  '//test-mail/read',
  '/test-mail//read',
  '/test-mail/./read',
  '/x/../test-mail/read',
  '/TEST-MAIL/READ',
  '/Test-Mail/Read',
  '/test-mail/Read',
  '/test-mail/%72ead',
  '/test-mail%2Fread',
  '/test-mail%2fread',
  `${ROUTE_PATH}%2F`,
  `${ROUTE_PATH}%0A`,
  `${ROUTE_PATH};x`,
  `${ROUTE_PATH}%00`,
];
const OTHER_METHODS = ['GET', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE', 'CONNECT'];

/** Mechanism 1: the `orig_uri` expression matches the target exactly, in every matcher. */
const matchesOnlyExactly = (block: string): boolean =>
  SENT_AS_ROUTE.every((t) => upstreamOf(decide(block, 'POST', t)) === READER) &&
  NOT_THE_ROUTE.every(
    (t) =>
      upstreamOf(decide(block, 'POST', t)) === PORTAL &&
      upstreamOf(decide(block, 'GET', t)) === PORTAL
  );

/** Mechanism 2: the wrong-method `respond 405`, ahead of both proxies. */
const refusesOtherMethods = (block: string): boolean =>
  upstreamOf(decide(block, 'POST', ROUTE_PATH)) === READER &&
  OTHER_METHODS.every((m) => {
    const outcome = decide(block, m, ROUTE_PATH);
    return 'status' in outcome && outcome.status === 405;
  });

/** Mechanism 3: the route's own `request_body` ceiling, which replaces nothing on any other path. */
const capsTheRoute = (block: string): boolean =>
  bodyCap(block, ROUTE_PATH) === 4 * 1024 &&
  bodyCap(block, `${ROUTE_PATH}?x=1`) === 4 * 1024 &&
  NOT_THE_ROUTE.concat(['/', '/sign-in']).every((t) => bodyCap(block, t) === 1024 ** 2);

/** Mechanism 4: the route's own `reverse_proxy` to its named upstream, the site's last. */
const proxiesToTheNamedUpstreams = (block: string): boolean =>
  upstreamOf(decide(block, 'POST', ROUTE_PATH)) === READER &&
  upstreamOf(decide(block, 'POST', '/')) === PORTAL &&
  upstreamOf(decide(block, 'GET', '/test-mail/read/')) === PORTAL;

describe('the registry entry', () => {
  it('is one route, on the tenant portal, for POST on the test-mail path to ops1:8305 under 4 KiB', () => {
    expect(
      sites.filter((entry) => entry.pathRoute !== undefined).map((entry) => entry.name)
    ).toEqual(['tenant-portal']);
    expect(portal.pathRoute).toEqual({
      path: ROUTE_PATH,
      method: 'POST',
      upstream: { host: 'ops1', port: 8305 },
      requestBodyMaxSize: '4KiB',
    });
    expect(portal.hostnames).toEqual([PORTAL_HOST]);
  });

  it('leaves the portal its own upstream and its larger body ceiling', () => {
    expect(portal.privateUpstream).toEqual({ host: 'ops1', port: 8301 });
    expect(portal.requestBodyMaxSize).toBe('1MiB');
  });
});

describe('the rendered portal block', () => {
  it('names the route in exactly three matchers, each on the raw request target and none on the path matcher', () => {
    const block = portalBlock();
    for (const name of ['@path_route_path', '@path_route', '@path_route_wrong_method']) {
      expect(block, name).toContain(`${name} {`);
    }
    const expressions = block
      .split('\n')
      .filter((line) => line.includes('/test-mail/read') && !line.includes('reverse_proxy'));
    expect(expressions).toHaveLength(3);
    for (const line of expressions) {
      expect(line.trim()).toMatch(
        /^expression `\{http\.request\.orig_uri\}\.matches\('\^\/test-mail\/read\(\?:\[\?\]\|\$\)'\)`$/
      );
    }
    expect(block).not.toMatch(/^\s+(?:not )?path .*test-mail/m);
  });

  it('proxies the route to ops1:8305 once, and the site to ops1:8301 once, and names no other address', () => {
    const block = portalBlock();
    expect(block).toContain(`reverse_proxy @path_route ${READER}`);
    expect(block.match(/reverse_proxy/g)).toHaveLength(2);
    expect(block.match(/\d+\.\d+\.\d+\.\d+:\d+/g)).toEqual([READER, PORTAL]);
  });

  it('answers a different method on the route with 405 and Allow: POST, before either proxy', () => {
    const block = portalBlock();
    expect(block).toMatch(/@path_route_wrong_method \{\s+not method POST\s+expression/);
    const wrong = block.indexOf('respond @path_route_wrong_method 405');
    expect(block.indexOf('header @path_route_wrong_method Allow POST')).toBeGreaterThan(-1);
    expect(wrong).toBeGreaterThan(-1);
    expect(wrong).toBeLessThan(block.indexOf('reverse_proxy @path_route '));
    expect(block.indexOf('reverse_proxy @path_route ')).toBeLessThan(
      block.indexOf(`reverse_proxy ${PORTAL}`)
    );
  });

  it('keeps the whole protection chain ahead of the route, under any posture: nothing on it is exempt', () => {
    const chain = {
      enforcing: ['rate_limit {', '\n\t\tcrowdsec\n', '\n\t\tappsec\n'],
      'detect-only': ['\n\t\tappsec\n'],
    };
    for (const [posture, handlers] of [
      [ENFORCING, chain.enforcing],
      [DETECT_ONLY, chain['detect-only']],
    ] as const) {
      const block = portalBlock(posture);
      const answer = block.indexOf('respond @path_route_wrong_method 405');
      const proxy = block.indexOf('reverse_proxy @path_route ');
      for (const handler of handlers) {
        const at = block.indexOf(handler);
        expect(at, handler).toBeGreaterThan(-1);
        expect(at, handler).toBeLessThan(answer);
        expect(at, handler).toBeLessThan(proxy);
      }
      // The one appsec line is the plain one, and no matcher exempts the route from it.
      expect(block.match(/\n\t\tappsec\n/g)).toHaveLength(1);
      expect(block).not.toContain('appsec @');
    }
  });

  it('carries the route cap after the site cap, and the site cap is still the 1 MiB line it was', () => {
    const block = portalBlock();
    const site = block.indexOf('request_body {\n\t\t\tmax_size 1MiB');
    const route = block.indexOf('request_body @path_route_path {\n\t\t\tmax_size 4KiB');
    expect(site).toBeGreaterThan(-1);
    expect(route).toBeGreaterThan(site);
    expect(route).toBeLessThan(block.indexOf('rate_limit {'));
  });

  it('adds lines only: the portal block without them is the block the registry rendered with no route', () => {
    const without = renderCaddyfile(
      sites.map((entry) => ({ ...entry, pathRoute: undefined })),
      hostRedirects,
      ENFORCING,
      staticSites
    );
    const stripped = portalBlock()
      .replace(/\t@path_route(_path|_wrong_method)? \{\n(?:\t\t.*\n)*\t\}\n/g, '')
      .replace(/\t\trequest_body @path_route_path \{\n\t\t\tmax_size 4KiB\n\t\t\}\n/, '')
      .replace(/\t\theader @path_route_wrong_method Allow POST\n/, '')
      .replace(/\t\trespond @path_route_wrong_method 405\n/, '')
      .replace(/\t\treverse_proxy @path_route \S+\n/, '');
    expect(stripped).toBe(blockOf(without, PORTAL_HOST));
  });

  it('leaves every other block of the edge byte for byte as it was', () => {
    const without = renderCaddyfile(
      sites.map((entry) => ({ ...entry, pathRoute: undefined })),
      hostRedirects,
      ENFORCING,
      staticSites
    );
    const others = (text: string) =>
      text.split('\n\n').filter((part) => !part.startsWith(PORTAL_HOST));
    expect(others(registryRender())).toEqual(others(without));
    expect(others(registryRender()).length).toBeGreaterThan(3);
  });

  it('is rendered by no other site: the route text appears in one block only', () => {
    expect(registryRender().split('@path_route_wrong_method {').length - 1).toBe(1);
  });
});

describe('proof 1: the path matches only exactly (the expression on the raw request target)', () => {
  it('sends the literal, with or without a query, to the reader, and every other spelling to the portal', () => {
    expect(matchesOnlyExactly(portalBlock())).toBe(true);
  });

  it('SABOTAGE: with the end anchor removed, /test-mail/readx and the like reach the reader', () => {
    const sabotaged = portalBlock().replaceAll('(?:[?]|$)', '');
    expect(upstreamOf(decide(sabotaged, 'POST', `${ROUTE_PATH}x`))).toBe(READER);
    expect(matchesOnlyExactly(sabotaged)).toBe(false);
  });

  it('SABOTAGE: with the start anchor removed, /x/test-mail/read reaches the reader', () => {
    const sabotaged = portalBlock().replaceAll("matches('^/test-mail", "matches('/test-mail");
    expect(upstreamOf(decide(sabotaged, 'POST', `/x${ROUTE_PATH}`))).toBe(READER);
    expect(matchesOnlyExactly(sabotaged)).toBe(false);
  });

  it('SABOTAGE: with the literal swapped for a prefix, /test-mail/read/ reaches the reader', () => {
    const sabotaged = portalBlock().replaceAll('(?:[?]|$)', '(?:[?/]|$)');
    expect(upstreamOf(decide(sabotaged, 'POST', `${ROUTE_PATH}/`))).toBe(READER);
    expect(matchesOnlyExactly(sabotaged)).toBe(false);
  });
});

describe('proof 2: the method restriction (the wrong-method respond ahead of both proxies)', () => {
  it('answers 405 to every other method on the path and proxies only POST', () => {
    expect(refusesOtherMethods(portalBlock())).toBe(true);
  });

  it('answers 405 to nothing off the path: another path with another method goes to the portal', () => {
    const block = portalBlock();
    for (const method of OTHER_METHODS) {
      expect(upstreamOf(decide(block, method, '/')), method).toBe(PORTAL);
    }
  });

  it('SABOTAGE: without the 405 line, a GET on the path falls through to the portal upstream', () => {
    const sabotaged = portalBlock().replace(/\t\trespond @path_route_wrong_method 405\n/, '');
    expect(upstreamOf(decide(sabotaged, 'GET', ROUTE_PATH))).toBe(PORTAL);
    expect(refusesOtherMethods(sabotaged)).toBe(false);
  });

  it('SABOTAGE: with the proxy matching any method, a GET on the path reaches the reader', () => {
    const sabotaged = portalBlock().replace(/(@path_route \{\n)\t\tmethod POST\n/, '$1');
    const unguarded = sabotaged.replace(/\t\trespond @path_route_wrong_method 405\n/, '');
    expect(upstreamOf(decide(unguarded, 'GET', ROUTE_PATH))).toBe(READER);
    expect(refusesOtherMethods(unguarded)).toBe(false);
  });
});

describe('proof 3: the body cap is the route own (a second request_body, matched on the path)', () => {
  it('holds the route to 4 KiB and every other request to the site 1 MiB', () => {
    expect(capsTheRoute(portalBlock())).toBe(true);
  });

  it('SABOTAGE: without the route request_body, the route is held to the site 1 MiB', () => {
    const sabotaged = portalBlock().replace(
      /\t\trequest_body @path_route_path \{\n\t\t\tmax_size 4KiB\n\t\t\}\n/,
      ''
    );
    expect(bodyCap(sabotaged, ROUTE_PATH)).toBe(1024 ** 2);
    expect(capsTheRoute(sabotaged)).toBe(false);
  });

  it('SABOTAGE: with the route cap on every path, the rest of the portal is held to 4 KiB', () => {
    const sabotaged = portalBlock().replace('request_body @path_route_path {', 'request_body {');
    expect(bodyCap(sabotaged, '/')).toBe(4 * 1024);
    expect(capsTheRoute(sabotaged)).toBe(false);
  });
});

describe('proof 4: the upstreams (the route own reverse_proxy, the site proxy untouched)', () => {
  it('sends the route to ops1:8305 and every other request to ops1:8301', () => {
    expect(proxiesToTheNamedUpstreams(portalBlock())).toBe(true);
  });

  it('SABOTAGE: with the route pointed at the portal upstream, the reader is never reached', () => {
    const sabotaged = portalBlock().replace(
      `reverse_proxy @path_route ${READER}`,
      `reverse_proxy @path_route ${PORTAL}`
    );
    expect(upstreamOf(decide(sabotaged, 'POST', ROUTE_PATH))).toBe(PORTAL);
    expect(proxiesToTheNamedUpstreams(sabotaged)).toBe(false);
  });

  it('SABOTAGE: with the site proxy pointed at the reader, every other path reaches the reader', () => {
    const sabotaged = portalBlock().replace(`reverse_proxy ${PORTAL}`, `reverse_proxy ${READER}`);
    expect(upstreamOf(decide(sabotaged, 'POST', '/'))).toBe(READER);
    expect(proxiesToTheNamedUpstreams(sabotaged)).toBe(false);
  });

  it('refuses a site and a route that proxy to one address, and a route that shares a backend with another site', () => {
    const sameAsSite = named({
      pathRoute: routeWith({ upstream: { host: 'ops1', port: 9101 } }),
    });
    expect(() => renderOne(sameAsSite)).toThrow(/both proxy to ops1:9101/);
    const other: EdgeSite = {
      name: 'other',
      hostnames: ['other.test'],
      privateUpstream: { host: 'ops1', port: 9102 },
      backend: 'other',
      requestBodyMaxSize: '1MiB',
    };
    expect(() => renderCaddyfile([named(), other], [], ENFORCING)).toThrow(
      /both proxy to ops1:9102/
    );
  });

  it('refuses an upstream host the renderer does not know, or edge1 on a port it does not publish', () => {
    expect(() =>
      renderOne(named({ pathRoute: routeWith({ upstream: { host: 'nowhere', port: 9102 } }) }))
    ).toThrow(/unknown upstream host nowhere/);
    expect(() =>
      renderOne(named({ pathRoute: routeWith({ upstream: { host: 'edge1', port: 9102 } }) }))
    ).toThrow(/not a backend this edge proxies to/);
    expect(() =>
      renderOne(named({ pathRoute: routeWith({ upstream: { host: 'mx1', port: 587 } }) }))
    ).toThrow(/not a backend this edge proxies to/);
  });
});

describe('proof 5: validation refuses what the mechanism cannot honour', () => {
  it('renders the stand-in site as written', () => {
    const block = blockOf(renderOne(named()), 'two-faced.test');
    expect(block).toContain('reverse_proxy @path_route 10.20.1.50:9102');
    expect(block).toContain('reverse_proxy 10.20.1.50:9101');
    expect(block).toContain("matches('^/in/there(?:[?]|$)')");
    expect(bodyCap(block, '/in/there')).toBe(4 * 1024);
    expect(bodyCap(block, '/')).toBe(1024 ** 2);
  });

  it('refuses a path that is not a plain literal, a query character included', () => {
    for (const bad of [
      '',
      '/',
      'nope',
      '/a/*',
      '/a b',
      '/a?x=1',
      '/a?',
      '/a#x',
      '/a{http.request.uri}',
      '/a/',
      '//a',
      '/a//b',
      '/a/../b',
      '/a/./b',
      '/a%2Fb',
      '/a.b',
      '/a\nb',
      '/a\n',
      "/a')",
      '/a|b',
      '/a(b)',
      '/A\\b',
    ]) {
      expect(
        () => renderOne(named({ pathRoute: routeWith({ path: bad }) })),
        JSON.stringify(bad)
      ).toThrow(/pathRoute path [\s\S]* must be a plain literal path/);
    }
  });

  it('refuses a path that collides with the discard route, in any case', () => {
    for (const discardRoute of ['/in/there', '/IN/There']) {
      expect(() => renderOne(named({ discardRoute }))).toThrow(/is also its discardRoute/);
    }
    expect(() => renderOne(named({ discardRoute: '/elsewhere' }))).not.toThrow();
  });

  it('refuses a site that also has a public path allow-list, whether or not the path is in it', () => {
    for (const publicPaths of [['/in/there'], ['/in/*'], ['/other']]) {
      expect(() => renderOne(named({ publicPaths })), publicPaths.join()).toThrow(
        /cannot also .* publicPaths/
      );
    }
    expect(() => renderOne(named({ publicPaths: ['/x'], publicReadOnlyPaths: ['/y'] }))).toThrow(
      /publicReadOnlyPaths/
    );
    expect(() => renderOne(named({ publicReadOnlyPaths: ['/y'] }))).toThrow(/publicReadOnlyPaths/);
  });

  it('refuses a missing upstream, and a missing or non-binary body cap', () => {
    expect(() =>
      renderOne(
        named({ pathRoute: routeWith({ upstream: undefined as unknown as PrivateUpstream }) })
      )
    ).toThrow(/pathRoute names no upstream/);
    for (const bad of ['', '4KB', '4MB', '4GB', '0KiB', '04KiB', '4 KiB', '4kib', 'KiB', '-4KiB']) {
      expect(
        () => renderOne(named({ pathRoute: routeWith({ requestBodyMaxSize: bad }) })),
        bad
      ).toThrow(/pathRoute requestBodyMaxSize .* is not a binary size/);
    }
    expect(() =>
      renderOne(
        named({ pathRoute: routeWith({ requestBodyMaxSize: undefined as unknown as string }) })
      )
    ).toThrow(/is not a binary size/);
  });

  it('refuses a route cap larger than the site cap, which the lesser-of-two ordering would ignore', () => {
    expect(() =>
      renderOne(named({ pathRoute: routeWith({ requestBodyMaxSize: '2MiB' }) }))
    ).toThrow(/is larger than the site's own 1MiB/);
    expect(() =>
      renderOne(named({ pathRoute: routeWith({ requestBodyMaxSize: '1MiB' }) }))
    ).not.toThrow();
    expect(() =>
      renderOne(
        named({
          requestBodyMaxSize: '64KiB',
          pathRoute: routeWith({ requestBodyMaxSize: '1024KiB' }),
        })
      )
    ).toThrow(/is larger/);
  });

  it('refuses any method but POST', () => {
    for (const method of ['GET', 'PUT', 'post', '']) {
      expect(() =>
        renderOne(named({ pathRoute: routeWith({ method: method as 'POST' }) }))
      ).toThrow(/pathRoute method must be POST/);
    }
  });

  it('refuses a site that is not an ordinary site: webhook, gateway, Ghost, Nextcloud, trusted session, authoring', () => {
    const refused: Array<Partial<EdgeSite>> = [
      { inboundWebhookPath: '/webhook' },
      { signedObjectGateway: true },
      { backend: 'ghost' },
      { backend: 'nextcloud' },
      { trustedSession: 'ghost-staff', backend: 'ghost' },
      { injectionWafPreviewOnly: true },
    ];
    for (const overrides of refused) {
      expect(() => renderOne(named(overrides)), JSON.stringify(overrides)).toThrow(
        /declares a pathRoute and cannot also be/
      );
    }
    expect(() => renderOne(named({ backend: undefined }))).not.toThrow();
  });

  it('refuses to render with no body ceiling on the site, as before', () => {
    expect(() => renderOne(named({ requestBodyMaxSize: undefined }))).toThrow(
      /declares no requestBodyMaxSize/
    );
  });

  it('renders identically for a site with no route: the new lines never appear', () => {
    const block = blockOf(renderOne(named({ pathRoute: undefined })), 'two-faced.test');
    expect(block).not.toContain('path_route');
    expect(block.match(/reverse_proxy/g)).toHaveLength(1);
  });
});

describe('monitoring and the status page', () => {
  const withoutRoute = sites.map((entry) => ({ ...entry, pathRoute: undefined }));

  it('probe the hostname alone: the route is not a target and its path is written nowhere', () => {
    expect(blackboxTargets(sites)).toEqual(blackboxTargets(withoutRoute));
    expect(blackboxTargets(sites)).toContain(`https://${PORTAL_HOST}`);
    expect(blackboxTargets(sites).filter((target) => target.includes('test-mail'))).toEqual([]);
    expect(renderPrometheusConfig(sites)).toBe(renderPrometheusConfig(withoutRoute));
    expect(renderStatusConfig(sites)).toBe(renderStatusConfig(withoutRoute));
    expect(renderPrometheusConfig(sites)).not.toContain(ROUTE_PATH);
    expect(renderStatusConfig(sites)).not.toContain(ROUTE_PATH);
  });

  it('SABOTAGE: a probe path equal to the route path would be written into both, so the oracle sees it', () => {
    const probed = sites.map((entry) =>
      entry.name === 'tenant-portal' ? { ...entry, probePath: ROUTE_PATH } : entry
    );
    expect(renderPrometheusConfig(probed)).toContain(`https://${PORTAL_HOST}${ROUTE_PATH}`);
    expect(renderStatusConfig(probed)).toContain(`https://${PORTAL_HOST}${ROUTE_PATH}`);
  });

  it('no registry site probes the path of its own route', () => {
    for (const entry of sites.filter((candidate) => candidate.pathRoute !== undefined)) {
      expect(entry.probePath, entry.name).not.toBe(entry.pathRoute?.path);
    }
  });
});

describe('the configuration CI loads before anything depends on it', () => {
  it('renders a site with a route on its own, the shape the committed edge carries for the portal', async () => {
    await expect(renderOne(named())).toMatchFileSnapshot('./validation/Caddyfile.path-route');
  });
});
