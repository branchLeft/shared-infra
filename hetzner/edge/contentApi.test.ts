import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites/sites';
import type { EdgeSite } from '../../sites/siteTypes';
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
import {
  contentApiMatchers,
  ghostBodyCapDirectives,
  ghostBodyCapMatchers,
  signUpBoxReadsOnly,
  webmentionsMatcher,
  webmentionsRefusal,
} from './ghostRequests';
import { POSTURE } from './posture';
import { renderCaddyfile } from './render';

// Why: see render.md section "siteBlock: Content API".

const ghost = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({
  name: 'tenant-one',
  hostnames: ['tenant-one.test'],
  privateUpstream: { host: 'app1', port: 2368 },
  requestBodyMaxSize: '64MiB',
  backend: 'ghost',
  ...overrides,
});

/** The text of the top-level block whose address line starts with `address`. */
function blockOf(rendered: string, address: string): string {
  const start = rendered.indexOf(`\n${address} {`);
  expect(start, `block ${address} must be rendered`).toBeGreaterThanOrEqual(0);
  return rendered.slice(start, rendered.indexOf('\n}\n', start));
}

const indent = (lines: string[], tabs: number) =>
  lines.map((line) => `${'\t'.repeat(tabs)}${line}`).join('\n');

describe('the Content API rule and the smaller body caps in a rendered site block', () => {
  const blog = blockOf(
    renderCaddyfile(sites, hostRedirects, POSTURE, staticSites),
    'blog.branchleft.co.uk'
  );

  it('is on the blog, every line of it, after the protection chain and before the upstream', () => {
    expect(blog).toContain(indent(contentApiMatchers(), 1));
    const rule = blog.indexOf(indent(signUpBoxReadsOnly(), 2));
    expect(rule).toBeGreaterThan(blog.indexOf('\tappsec @'));
    expect(rule).toBeLessThan(blog.indexOf('@widget_assets {'));
    expect(blog.indexOf('\tappsec @')).toBeGreaterThan(0);
    expect(blog).toContain(`\n\t${webmentionsMatcher()}\n`);
    const webmentions = blog.indexOf(`\n\t\t${webmentionsRefusal()}\n`);
    expect(webmentions).toBeGreaterThan(rule);
    expect(webmentions).toBeLessThan(blog.indexOf('@widget_assets {'));
  });

  it('caps the blog’s JSON routes after its site-wide cap', () => {
    expect(blog).toContain(indent(ghostBodyCapMatchers(), 1));
    const site = blog.indexOf('\t\trequest_body {\n\t\t\tmax_size 64MiB');
    expect(site).toBeGreaterThan(0);
    expect(blog.indexOf(indent(ghostBodyCapDirectives(), 2))).toBeGreaterThan(site);
  });

  it('is absent from a ghost site that does not ask for it, which still has the caps', () => {
    const block = blockOf(renderCaddyfile([ghost()], [], POSTURE), 'tenant-one.test');
    expect(block).not.toContain('content_api');
    expect(block).not.toContain('webmentions');
    expect(block).toContain(indent(ghostBodyCapDirectives(), 2));
  });

  it('refuses to render on a site that is not ghost', () => {
    const site = ghost({ backend: 'other', contentApi: 'sign-up-box-only' });
    expect(() => renderCaddyfile([site], [], POSTURE)).toThrow(/contentApi, which only a ghost/);
    const other = ghost({ backend: 'other', webmentions: 'refused' });
    expect(() => renderCaddyfile([other], [], POSTURE)).toThrow(/webmentions, which only a ghost/);
  });
});

// A real Caddy from the public pinned image, loading the renderer's own lines. `ruled.test` has
// the rule and the caps; `open.test` has neither, and is what shows the rule is what answers.
const CADDY_IMAGE =
  'caddy:2.11.4-alpine@sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648';
const engine = probeEngineSync();
if (!engine.up && process.env.CI) {
  throw new Error(`docker is required for the live Content API check in CI: ${engine.reason}`);
}

const PROXY = '\t\treverse_proxy 127.0.0.1:9101';
const CADDYFILE = [
  '{\n\tadmin off\n\tauto_https off\n}',
  'http://ruled.test:8081 {',
  indent(ghostBodyCapMatchers(), 1),
  indent(contentApiMatchers(), 1),
  indent([webmentionsMatcher()], 1),
  '\troute {',
  '\t\trequest_body {\n\t\t\tmax_size 64MiB\n\t\t}',
  indent(ghostBodyCapDirectives(), 2),
  indent(signUpBoxReadsOnly(), 2),
  indent([webmentionsRefusal()], 2),
  PROXY,
  '\t}',
  '}',
  'http://open.test:8081 {',
  '\troute {',
  PROXY,
  '\t}',
  '}',
  // The second hop reads the whole body before the third answers with the address it was sent.
  'http://:9101 {',
  '\treverse_proxy 127.0.0.1:9201 {\n\t\trequest_buffers unlimited\n\t}',
  '}',
  'http://:9201 {',
  '\trespond "{http.request.method} {http.request.orig_uri}"',
  '}',
  '',
].join('\n');

interface Answer {
  status: number;
  body: string;
}

function send(
  port: number,
  path: string,
  { host = 'ruled.test', method = 'GET', bytes = 0 } = {}
): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const headers = { host, ...(bytes > 0 ? { 'content-length': bytes } : {}) };
    const req = request(
      { host: '127.0.0.1', port, path, method, headers, timeout: 30_000 },
      (res) => {
        let body = '';
        res.on('data', (d: Buffer) => (body += d.toString()));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
        res.on('error', () => resolve({ status: 0, body: 'closed' }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('no answer from the container within 30s')));
    req.on('error', (error: NodeJS.ErrnoException) => {
      // The server may refuse and close before a large upload ends; that is a refusal too.
      if (bytes > 0 && (error.code === 'ECONNRESET' || error.code === 'EPIPE')) {
        resolve({ status: 0, body: 'closed' });
      } else {
        reject(error);
      }
    });
    req.end(bytes > 0 ? Buffer.alloc(bytes, 0x61) : undefined);
  });
}

const MiB = 1024 * 1024;
const title = `the Content API rule under a real Caddy${engine.up ? '' : ` (SKIPPED: ${engine.reason})`}`;

describe.skipIf(!engine.up)(title, { timeout: 180_000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'content-api-'));
  const name = `bl-content-api-${process.pid}`;
  const SLOT_WAIT_MS = 90_000;
  let port = 0;
  let slot: Slot | undefined;

  beforeAll(
    async () => {
      slot = await takeSlot({ waitMs: SLOT_WAIT_MS, label: 'edge-content-api-test' });
      await ensureImage(CADDY_IMAGE);
      writeFileSync(join(dir, 'Caddyfile'), CADDYFILE);
      port = await startContainer({
        name,
        label: 'branchleft.agent=edge-content-api-test',
        image: CADDY_IMAGE,
        containerPort: 8081,
        mountSource: join(dir, 'Caddyfile'),
        mountTarget: '/etc/caddy/Caddyfile',
      });
      for (let i = 0; ; i += 1) {
        try {
          await send(port, '/');
          return;
        } catch (error) {
          if (i >= 50) throw error;
          await new Promise((r) => setTimeout(r, 200));
        }
      }
    },
    SLOT_WAIT_MS +
      IMAGE_LIMITS.inspectMs +
      IMAGE_LIMITS.pullMs +
      CONTAINER_LIMITS.createMs +
      CONTAINER_LIMITS.startMs +
      CONTAINER_LIMITS.portMs +
      CONTAINER_LIMITS.removeMs +
      30_000
  );

  afterAll(async () => {
    try {
      expect(await removeByName(name), 'the container must be removed by name').toBeUndefined();
    } finally {
      slot?.release();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  const REFUSED = [
    '/ghost/api/content',
    '/ghost/api/content/',
    '/ghost/api/content/posts/?key=k',
    '/ghost/api/content/posts/slug/a/?key=k',
    '/ghost/api/content/authors/?key=k',
    '/ghost/api/content/tags/?key=k',
    '/ghost/api/content/pages/?key=k',
    '/ghost/api/content/offers/1/?key=k',
    '/ghost/api/content/search-index/posts/?key=k',
    '/ghost/api/content/tiers/1/?key=k',
    '/ghost/api/content/settingsx/?key=k',
    '/ghost/api/v5/content/posts/?key=k',
    '/ghost/api/canary/content/tiers/?key=k',
    '/ghost/api/v5/content/posts/slug/a/?key=k',
    '/GHOST/api/v5//%63ontent/posts/?key=k',
    '/ghost/api/v5/content?key=k',
    '//ghost/api/content/posts/?key=k',
    '/ghost//api///content//posts/?key=k',
    '/GHOST/API/CONTENT/POSTS/?key=k',
    '/ghost/api/%63ontent/posts/?key=k',
    '/%67host/api/content/posts/?key=k',
    '/ghost%2fapi%2Fcontent%2fposts/?key=k',
    '/ghost/api/./content/posts/?key=k',
    '/ghost/api/admin/../content/posts/?key=k',
    '/ghost/api/content/tiers/../posts/?key=k',
    '/ghost/api/content/tiers/%2e%2e/posts/?key=k',
    '/ghost/api/content/posts/slug/a%2f..%2f..%2f..%2f..%2f..%2f..%2fx/?key=k',
    '/ghost/api/content/posts/slug/a%2F%2E%2e%2f%2e%2E%2f..%2f..%2f..%2f..?key=k',
  ];
  it.each(REFUSED)('refuses GET %s', async (path) => {
    expect((await send(port, path)).status).toBe(403);
  });

  it.each(['POST', 'PUT', 'DELETE', 'OPTIONS'])(
    'refuses %s on a permitted read',
    async (method) => {
      expect((await send(port, '/ghost/api/content/tiers/?key=k', { method })).status).toBe(403);
    }
  );

  // SABOTAGE: the same addresses with no rule reach the second hop, so the rule is what refuses.
  it.each(REFUSED)('SABOTAGE: with no rule, GET %s reaches the site', async (path) => {
    expect((await send(port, path, { host: 'open.test' })).status).toBe(200);
  });

  // The second half of each case is the SABOTAGE: with no rule the same POST reaches the site.
  it.each([
    '/webmentions',
    '/webmentions/',
    '/webmentions/receive',
    '/webmentions/receive/',
    '/webmentions/receive/?a=b',
    '//webmentions//receive/',
    '/WebMentions/Receive/',
    '/%77ebmentions/receive/',
    '/webmentions%2freceive/',
    '/a/../webmentions/receive/',
  ])('refuses a POST to %s, which reaches the site with no rule', async (path) => {
    expect((await send(port, path, { method: 'POST' })).status).toBe(403);
    expect((await send(port, path, { method: 'POST', host: 'open.test' })).status).toBe(200);
  });

  const TIERS =
    '/ghost/api/content/tiers/?limit=100&include=monthly_price,yearly_price,benefits&key=';
  it.each([
    ['/ghost/api/content/settings/?key=abc', '/ghost/api/content/settings/?key=abc'],
    [
      '/ghost/api/content/newsletters/?limit=100&key=abc',
      '/ghost/api/content/newsletters/?limit=100&key=abc',
    ],
    [
      '/ghost/api/content/tiers/?limit=100&include=monthly_price%2Cyearly_price%2Cbenefits&key=abc',
      `${TIERS}abc`,
    ],
    ['/ghost/api/content/tiers?key=abc', `${TIERS}abc`],
    // Whatever else a caller adds is dropped, and nothing in the key can add a parameter.
    ['/ghost/api/content/tiers/?key=abc&filter=x&fields=y&filter[]=z', `${TIERS}abc`],
    ['/ghost/api/content/tiers/?key=abc%26filter%3Dx', `${TIERS}abc%26filter%3Dx`],
    ['/ghost/api/content/tiers/?key=abc%23%0a%20x', `${TIERS}abc%23%0A+x`],
  ])('sends the sign-up box read %s on as the edge wrote it', async (path, sent) => {
    const answer = await send(port, path);
    expect(answer.status).toBe(200);
    expect(decodeURI(answer.body).replaceAll('%2C', ',')).toBe(decodeURI(`GET ${sent}`));
  });

  it.each([
    ['GET', '/'],
    ['GET', '/introducing-publicpress/'],
    ['GET', '/rss/'],
    ['GET', '/content/images/2026/11/logo.png'],
    ['GET', '/a..b/?x=/../'],
    ['GET', '/ghost/'],
    ['GET', '/ghost/api/admin/site/'],
    ['POST', '/ghost/api/admin/session/'],
    ['GET', '/ghost/api/admin/posts/?filter=status:draft&limit=5'],
    ['GET', '/members/api/member/'],
    ['POST', '/members/api/send-magic-link/'],
    ['GET', '/members/api/comments/counts/?ids=1'],
    ['GET', '/webmentions-explained/'],
    ['GET', '/tag/webmentions/'],
  ])('passes %s %s on unchanged', async (method, path) => {
    expect(await send(port, path, { method })).toEqual({ status: 200, body: `${method} ${path}` });
  });

  it.each([
    ['/members/api/send-magic-link/', 2],
    ['/ghost/api/admin/session/', 9],
  ])('refuses a POST to %s of %i MiB before the site reads it', async (path, size) => {
    const options = { method: 'POST', bytes: size * MiB };
    const answer = await send(port, path, options);
    expect([0, 413]).toContain(answer.status);
    expect(answer.body).not.toContain('POST');
    // SABOTAGE: with no cap the same body is read.
    expect((await send(port, path, { ...options, host: 'open.test' })).status).toBe(200);
  });

  it('still takes a 9 MiB image upload', async () => {
    const options = { method: 'POST', bytes: 9 * MiB };
    expect((await send(port, '/ghost/api/admin/images/upload/', options)).status).toBe(200);
  });
});
