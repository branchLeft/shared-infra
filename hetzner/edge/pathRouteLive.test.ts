import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites/sites';
import {
  CONTAINER_LIMITS,
  IMAGE_LIMITS,
  ensureImage,
  probeEngineSync,
  removeByName,
  startContainer,
  takeSlot,
  type Slot,
} from './dockerHarness';
import type { EdgePosture } from './posture';
import { renderCaddyfile } from './render';

// Why: see render.md section "siteBlock: path route". The lines under test are cut out of the
// portal block the renderer writes for the registry, so the real route is what runs.

const ENFORCING: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};

const ROUTE_PATH = '/test-mail/read';
const READER = '10.20.1.50:8305';
const PORTAL = '10.20.1.50:8301';
const LOCAL_READER = '127.0.0.1:8082';
const LOCAL_PORTAL = '127.0.0.1:8083';

/** The portal block of the registry render, from its address line to its closing brace. */
function portalBlock(): string {
  const rendered = renderCaddyfile(sites, hostRedirects, ENFORCING, staticSites);
  const start = rendered.indexOf('\nportal.publicpress.co.uk {');
  expect(start, 'the portal block must be rendered').toBeGreaterThanOrEqual(0);
  return rendered.slice(start, rendered.indexOf('\n}\n', start));
}

interface Parts {
  matchers: string[];
  siteCap: string;
  routeCap: string;
  header: string;
  wrongMethod: string;
  routeProxy: string;
  siteProxy: string;
}

/** The route lines of a variant, in the order the renderer writes them. */
const ROUTE_ORDER = [
  'siteCap',
  'routeCap',
  'header',
  'wrongMethod',
  'routeProxy',
  'siteProxy',
] as const;

const dedent = (text: string, tabs: number): string =>
  text.replace(new RegExp(`^\\t{0,${tabs}}`, 'gm'), '');

/** Each line the route adds, exactly as the renderer wrote it, with its two upstreams made local. */
function partsOf(block: string): Parts {
  const matchers = block.match(/\t@path_route(?:_path|_wrong_method)? \{\n(?:\t\t.*\n)*\t\}\n/g);
  expect(matchers, 'three route matchers must be rendered').toHaveLength(3);
  const one = (pattern: RegExp): string => {
    const found = block.match(pattern);
    expect(found, `${pattern} must be rendered once`).toHaveLength(1);
    return dedent((found as RegExpMatchArray)[0], 2);
  };
  const local = (text: string): string =>
    text.replaceAll(READER, LOCAL_READER).replaceAll(PORTAL, LOCAL_PORTAL);
  return {
    matchers: (matchers as string[]).map((text) => dedent(text, 1)),
    siteCap: one(/\t\trequest_body \{\n\t\t\tmax_size 1MiB\n\t\t\}\n/g),
    routeCap: one(/\t\trequest_body @path_route_path \{\n\t\t\tmax_size 4KiB\n\t\t\}\n/g),
    header: one(/\t\theader @path_route_wrong_method Allow POST\n/g),
    wrongMethod: one(/\t\trespond @path_route_wrong_method 405\n/g),
    routeProxy: local(one(/\t\treverse_proxy @path_route \S+\n/g)),
    siteProxy: local(one(/\t\treverse_proxy 10\.20\.1\.50:8301\n/g)),
  };
}

const indent = (text: string, tabs: number): string =>
  text
    .split('\n')
    .map((line) => (line === '' ? line : `${'\t'.repeat(tabs)}${line}`))
    .join('\n');

/** One site, answering on the Host `host`, built from the parts the variant keeps. */
function variant(
  host: string,
  parts: Parts,
  options: { drop?: (typeof ROUTE_ORDER)[number]; matchers?: string[] } = {}
): string {
  const route = ROUTE_ORDER.filter((key) => key !== options.drop)
    .map((key) => parts[key])
    .join('');
  const matchers = (options.matchers ?? parts.matchers).join('');
  return `http://${host}:8081 {\n${indent(matchers, 1)}\troute {\n${indent(route, 2)}\t}\n}\n`;
}

const caddyfile = (parts: Parts): string => {
  const nativePath = [
    `@path_route_path {\n\tpath ${ROUTE_PATH}\n}\n`,
    `@path_route {\n\tmethod POST\n\tpath ${ROUTE_PATH}\n}\n`,
    `@path_route_wrong_method {\n\tnot method POST\n\tpath ${ROUTE_PATH}\n}\n`,
  ];
  return [
    '{\n\tadmin off\n\tauto_https off\n}\n',
    variant('green.test', parts),
    // Sabotage 1, exact matching: Caddy's own `path` matcher in place of the raw-target expression.
    variant('native-path.test', parts, { matchers: nativePath }),
    // Sabotage 2, the method restriction: no wrong-method answer.
    variant('no-method-answer.test', parts, { drop: 'wrongMethod' }),
    // Sabotage 3, the body cap: no route ceiling.
    variant('no-route-cap.test', parts, { drop: 'routeCap' }),
    // Sabotage 4, the upstream: no route proxy.
    variant('no-route-proxy.test', parts, { drop: 'routeProxy' }),
    ':8082 {\n\trespond "reader" 200\n}\n',
    ':8083 {\n\trespond "portal" 200\n}\n',
  ].join('');
};

const CADDY_IMAGE =
  'caddy:2.11.4-alpine@sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648';
const LABEL = 'branchleft.agent=edge-path-route-test';

// The docker calls are bounded and killed by dockerHarness: a silent engine
// fails this block in seconds with a message, it does not hold the commit.
const engine = probeEngineSync();
const dockerUp = engine.up;
if (!dockerUp && process.env.CI) {
  throw new Error(`docker is required for the live-Caddy path route check in CI: ${engine.reason}`);
}
if (!dockerUp) {
  console.warn(
    `SKIPPED: the live-Caddy path route check did not run (${engine.reason}). ` +
      'The rendered-output tests still ran; CI runs this block.'
  );
}

interface Answer {
  status: number;
  body: string;
  allow: string | undefined;
}

/** One request with the target exactly as given, and `bytes` of body when set. */
function send(
  port: number,
  host: string,
  method: string,
  target: string,
  body?: { bytes: number }
): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port, path: target, method, headers: { host }, timeout: 5_000 },
      (res) => {
        const parts: Buffer[] = [];
        res.on('data', (chunk: Buffer) => parts.push(chunk));
        res.on('end', () => {
          const allow = res.headers.allow;
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(parts).toString('utf8'),
            allow: Array.isArray(allow) ? allow.join(',') : allow,
          });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('no answer from the container within 5s')));
    req.on('error', reject);
    if (body === undefined) {
      req.end();
    } else {
      req.end(Buffer.alloc(body.bytes, 'a'));
    }
  });
}

const reached = async (port: number, host: string, method: string, target: string) =>
  (await send(port, host, method, target)).body;

const SENT_AS_ROUTE = [ROUTE_PATH, `${ROUTE_PATH}?x=1`, `${ROUTE_PATH}?`];
const NOT_THE_ROUTE = [
  '/',
  '/test-mail',
  `${ROUTE_PATH}/`,
  `${ROUTE_PATH}x`,
  `${ROUTE_PATH}.json`,
  `/x${ROUTE_PATH}`,
  `/${ROUTE_PATH}`,
  '//test-mail/read',
  '/test-mail//read',
  '/test-mail/./read',
  '/x/../test-mail/read',
  `${ROUTE_PATH}/..`,
  '/TEST-MAIL/READ',
  '/Test-Mail/Read',
  '/test-mail/Read',
  '/test-mail/%72ead',
  '/test-mail%2Fread',
  `${ROUTE_PATH}%2F`,
  `${ROUTE_PATH}%0A`,
  `${ROUTE_PATH};x`,
];
const OTHER_METHODS = ['GET', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'];

describe('the Caddyfile the live check loads', () => {
  const text = caddyfile(partsOf(portalBlock()));

  it('is the route lines of the portal block with local upstreams, once per variant, and nothing else', () => {
    expect(text.match(/^http:\/\/\S+:8081 \{$/gm)).toHaveLength(5);
    expect(text).not.toContain('10.20.1.50');
    expect(text.match(new RegExp(`reverse_proxy @path_route ${LOCAL_READER}`, 'g'))).toHaveLength(
      4
    );
    expect(text.match(new RegExp(`reverse_proxy ${LOCAL_PORTAL}`, 'g'))).toHaveLength(5);
    expect(text.match(/respond @path_route_wrong_method 405/g)).toHaveLength(4);
    expect(text.match(/request_body @path_route_path \{/g)).toHaveLength(4);
    for (const unavailable of ['crowdsec', 'appsec', 'rate_limit', 'tls ', 'log {']) {
      expect(text).not.toContain(unavailable);
    }
  });
});

const title = `the path route under a real Caddy${dockerUp ? '' : ` (SKIPPED: ${engine.reason})`}`;

describe.skipIf(!dockerUp)(title, { timeout: 180_000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'path-route-'));
  const name = `bl-path-route-${process.pid}`;
  let port = 0;
  let slot: Slot | undefined;

  afterAll(async () => {
    try {
      await removeByName(name);
    } finally {
      slot?.release();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  const SLOT_WAIT_MS = 90_000;
  const setupBudgetMs =
    SLOT_WAIT_MS +
    IMAGE_LIMITS.inspectMs +
    IMAGE_LIMITS.pullMs +
    CONTAINER_LIMITS.createMs +
    CONTAINER_LIMITS.startMs +
    CONTAINER_LIMITS.portMs +
    CONTAINER_LIMITS.removeMs +
    30_000;

  beforeAll(async () => {
    slot = await takeSlot({ waitMs: SLOT_WAIT_MS, label: 'edge-path-route-test' });
    await ensureImage(CADDY_IMAGE);
    writeFileSync(join(dir, 'Caddyfile'), caddyfile(partsOf(portalBlock())));
    port = await startContainer({
      name,
      label: LABEL,
      image: CADDY_IMAGE,
      containerPort: 8081,
      mountSource: join(dir, 'Caddyfile'),
      mountTarget: '/etc/caddy/Caddyfile',
    });
    for (let i = 0; i < 50; i += 1) {
      try {
        await send(port, 'green.test', 'GET', '/');
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    throw new Error('caddy did not start');
  }, setupBudgetMs);

  describe('the route as the renderer writes it', () => {
    it.each(SENT_AS_ROUTE)('sends a POST to %s to the reader', async (target) => {
      expect(await reached(port, 'green.test', 'POST', target)).toBe('reader');
    });

    it.each(NOT_THE_ROUTE)(
      'sends %s, by POST or GET, to the portal and never the reader',
      async (target) => {
        expect(await reached(port, 'green.test', 'POST', target)).toBe('portal');
        expect(await reached(port, 'green.test', 'GET', target)).toBe('portal');
      }
    );

    it.each(OTHER_METHODS)(
      'answers a %s on the route with 405 and Allow: POST, reaching neither upstream',
      async (method) => {
        const answer = await send(port, 'green.test', method, ROUTE_PATH);
        expect(answer.status).toBe(405);
        expect(answer.allow).toBe('POST');
        expect(answer.body).toBe('');
      }
    );

    it('lets a body of exactly 4 KiB through to the reader and refuses 4 KiB and a byte', async () => {
      const ok = await send(port, 'green.test', 'POST', ROUTE_PATH, { bytes: 4096 });
      expect({ status: ok.status, body: ok.body }).toEqual({ status: 200, body: 'reader' });
      const over = await send(port, 'green.test', 'POST', ROUTE_PATH, { bytes: 4097 });
      expect(over.status).toBe(413);
      expect(over.body).not.toBe('reader');
    });

    it('holds every other path to the site 1 MiB, not the route 4 KiB', async () => {
      const big = await send(port, 'green.test', 'POST', '/', { bytes: 65536 });
      expect({ status: big.status, body: big.body }).toEqual({ status: 200, body: 'portal' });
      const near = await send(port, 'green.test', 'POST', `${ROUTE_PATH}x`, { bytes: 65536 });
      expect({ status: near.status, body: near.body }).toEqual({ status: 200, body: 'portal' });
    });
  });

  // Each variant removes one mechanism from the same lines. The assertions that
  // pass above must fail here, or the check above proves nothing.
  describe('SABOTAGE: with a mechanism removed, the same requests go the wrong way', () => {
    it('exact matching: with Caddy path matcher in place of the raw-target expression, other spellings reach the reader', async () => {
      const spellings = [
        '/TEST-MAIL/READ',
        '//test-mail/read',
        '/x/../test-mail/read',
        '/test-mail/./read',
      ];
      const hits = await Promise.all(
        spellings.map((target) => reached(port, 'native-path.test', 'POST', target))
      );
      expect(hits).toContain('reader');
    });

    it('the method restriction: without the wrong-method answer, a GET on the route reaches the portal upstream', async () => {
      expect(await reached(port, 'no-method-answer.test', 'GET', ROUTE_PATH)).toBe('portal');
    });

    it('the body cap: without the route ceiling, 4 KiB and a byte reaches the reader', async () => {
      const over = await send(port, 'no-route-cap.test', 'POST', ROUTE_PATH, { bytes: 4097 });
      expect({ status: over.status, body: over.body }).toEqual({ status: 200, body: 'reader' });
    });

    it('the upstream: without the route proxy, a POST on the route reaches the portal', async () => {
      expect(await reached(port, 'no-route-proxy.test', 'POST', ROUTE_PATH)).toBe('portal');
    });
  });
});
