import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  ensureImage,
  probeEngineSync,
  removeByName,
  startContainer,
  takeSlot,
  type Slot,
} from '../edge/dockerHarness';
import { ghostBodyCapDirectives, ghostBodyCapMatchers } from '../edge/ghostRequests';
import {
  TENANT_DATA_DIR,
  TENANT_REQUEST_BODY_MAX,
  tenantGlobalOptions,
  tenantProxyLines,
  tenantRouteLookup,
} from './tenants';

// Why: render.md, "Tenant names are data". The real lookup, proxy and global-option lines run
// on stock Caddy against a stand-in certificate check and two stand-in backends. The test CA is
// Caddy's internal one (`local_certs`): no certificate is ever requested from a live authority.

const CADDY_IMAGE =
  'caddy:2.11.4-alpine@sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648';
const LABEL = 'branchleft.agent=edge-t-tenants-test';

const A = 'a.tenants.test';
const B = 'b.tenants.test';
/** Admitted by the stand-in check, and in no routes file. */
const UNROUTED = 'c.tenants.test';
const UNKNOWN = 'x.tenants.test';

const engine = probeEngineSync();
if (!engine.up && process.env.CI) {
  throw new Error(`docker is required for the live-Caddy tenant check in CI: ${engine.reason}`);
}
if (!engine.up) {
  console.warn(`SKIPPED: the live-Caddy tenant check did not run (${engine.reason}). CI runs it.`);
}

/** The Caddyfile under test: the renderer's own global options, lookup and proxy lines. */
function caddyfile(): string {
  const lookup = tenantRouteLookup().join('\n').replaceAll(TENANT_DATA_DIR, '/etc/caddy/tenants');
  const indent = (text: string, tabs: number) =>
    text
      .split('\n')
      .map((line) => '\t'.repeat(tabs) + line)
      .join('\n');
  return [
    '{',
    '\tadmin off',
    '\tlocal_certs',
    ...tenantGlobalOptions('http://127.0.0.1:9000/'),
    '}',
    ':443 {',
    '\ttls {',
    '\t\ton_demand',
    '\t}',
    // The renderer's own body caps, in the renderer's order: the site-wide cap, then the two
    // narrower ones, all ahead of the lookup and the proxy.
    ...ghostBodyCapMatchers().map((line) => `\t${line}`),
    '\troute {',
    indent(`request_body {\n\tmax_size ${TENANT_REQUEST_BODY_MAX}\n}`, 2),
    indent(ghostBodyCapDirectives().join('\n'), 2),
    indent(lookup, 2),
    indent(tenantProxyLines().join('\n'), 2),
    '\t}',
    '}',
    'http://:9000 {',
    ...[A, B, UNROUTED].flatMap((name, i) => [
      `\t@served${i} query domain=${name}`,
      `\trespond @served${i} 200`,
    ]),
    '\trespond 403',
    '}',
    // Each backend is a second hop that reads the whole request body before it answers: the
    // body is buffered in full, so a body the front did not cap would reach this hop.
    'http://:9101 {',
    '\treverse_proxy 127.0.0.1:9201 {',
    '\t\trequest_buffers unlimited',
    '\t}',
    '}',
    'http://:9201 {',
    '\trespond "backend-a"',
    '}',
    'http://:9102 {',
    '\treverse_proxy 127.0.0.1:9202 {',
    '\t\trequest_buffers unlimited',
    '\t}',
    '}',
    'http://:9202 {',
    '\trespond "backend-b"',
    '}',
    '',
  ].join('\n');
}

type Answer =
  | { kind: 'answer'; status: number; body: string }
  | { kind: 'handshake-refused' }
  | { kind: 'closed' };

/** One HTTPS request: the handshake names `sni`, the request line's Host header names `host`. */
function get(port: number, sni: string, host: string): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: '127.0.0.1',
        port,
        servername: sni,
        rejectUnauthorized: false,
        path: '/',
        headers: { host },
        timeout: 5_000,
      },
      (res) => {
        let body = '';
        res.on('data', (d: Buffer) => (body += d.toString()));
        res.on('end', () => resolve({ kind: 'answer', status: res.statusCode ?? 0, body }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('no answer from the container within 5s')));
    req.on('error', (error: NodeJS.ErrnoException) => {
      const code = String(error.code ?? '');
      if (code === 'ECONNRESET' || code === 'EPROTO' || code.startsWith('ERR_SSL')) {
        resolve({ kind: 'handshake-refused' });
      } else {
        reject(error);
      }
    });
    req.end();
  });
}

/**
 * One HTTPS POST of `bytes` zero bytes to `path`. The server may answer and close before the
 * upload ends; that is a refusal too, so a closed connection comes back as `closed`.
 */
function post(port: number, sni: string, path: string, bytes: number): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: '127.0.0.1',
        port,
        servername: sni,
        rejectUnauthorized: false,
        method: 'POST',
        path,
        headers: { host: sni, 'content-type': 'application/json', 'content-length': bytes },
        timeout: 30_000,
      },
      (res) => {
        let body = '';
        res.on('data', (d: Buffer) => (body += d.toString()));
        res.on('end', () => resolve({ kind: 'answer', status: res.statusCode ?? 0, body }));
        res.on('error', () => resolve({ kind: 'closed' }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('no answer from the container within 30s')));
    req.on('error', (error: NodeJS.ErrnoException) => {
      const code = String(error.code ?? '');
      if (code === 'ECONNRESET' || code === 'EPIPE') {
        resolve({ kind: 'closed' });
      } else {
        reject(error);
      }
    });
    req.end(Buffer.alloc(bytes, 0x61));
  });
}

const MiB = 1024 * 1024;

describe.skipIf(!engine.up)('the tenant site on stock Caddy', () => {
  const dir = mkdtempSync(join(tmpdir(), 'edge-t-tenants-'));
  const name = `bl-edge-t-tenants-${process.pid}`;
  let slot: Slot | undefined;
  let port = 0;

  afterAll(async () => {
    try {
      await removeByName(name);
    } finally {
      slot?.release();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  beforeAll(async () => {
    slot = await takeSlot({ waitMs: 120_000, label: 'edge-t-tenants-test' });
    await ensureImage(CADDY_IMAGE);
    mkdirSync(join(dir, 'tenants'));
    writeFileSync(join(dir, 'tenants', 'routes.map'), `${A} 127.0.0.1:9101\n${B} 127.0.0.1:9102\n`);
    const text = caddyfile();
    expect(text).not.toMatch(/letsencrypt|acme_ca|zerossl/i);
    writeFileSync(join(dir, 'Caddyfile'), text);
    port = await startContainer({
      name,
      label: LABEL,
      image: CADDY_IMAGE,
      containerPort: 443,
      mountSource: dir,
      mountTarget: '/etc/caddy',
    });
    for (let i = 0; ; i += 1) {
      try {
        const first = await get(port, A, A);
        if (first.kind === 'answer') break;
      } catch (e) {
        if (i >= 50) throw new Error(`caddy did not start: ${String(e)}`);
      }
      await new Promise((r) => setTimeout(r, 200));
    }
  }, 180_000);

  it('serves each published name from its own backend', async () => {
    expect(await get(port, A, A)).toEqual({ kind: 'answer', status: 200, body: 'backend-a' });
    expect(await get(port, B, B)).toEqual({ kind: 'answer', status: 200, body: 'backend-b' });
  });

  it('refuses the handshake for a name the certificate check does not admit', async () => {
    expect(await get(port, UNKNOWN, UNKNOWN)).toEqual({ kind: 'handshake-refused' });
  });

  it('answers 503 for a name the check admits and the routes file does not hold', async () => {
    const answer = await get(port, UNROUTED, UNROUTED);
    expect(answer).toMatchObject({ kind: 'answer', status: 503 });
  });

  it('refuses a request whose Host is another tenant’s name than the one the handshake asked for', async () => {
    const answer = await get(port, A, B);
    expect(answer).toMatchObject({ kind: 'answer', status: 421 });
    expect(JSON.stringify(answer)).not.toContain('backend-b');
  });

  it('refuses a 2 MiB POST to /members/ before any backend reads it', async () => {
    const answer = await post(port, A, '/members/api/send-magic-link/', 2 * MiB);
    expect(JSON.stringify(answer)).not.toContain('backend-a');
    expect(answer.kind === 'closed' || (answer.kind === 'answer' && answer.status === 413)).toBe(
      true
    );
  });

  it('refuses a 9 MiB POST to an Admin JSON route before any backend reads it', async () => {
    const answer = await post(port, A, '/ghost/api/admin/posts/', 9 * MiB);
    expect(JSON.stringify(answer)).not.toContain('backend-a');
    expect(answer.kind === 'closed' || (answer.kind === 'answer' && answer.status === 413)).toBe(
      true
    );
  });

  it('accepts a 2 MiB POST to an Admin upload route, which keeps the site-wide cap', async () => {
    const answer = await post(port, A, '/ghost/api/admin/images/upload/', 2 * MiB);
    expect(answer).toEqual({ kind: 'answer', status: 200, body: 'backend-a' });
  });

  it('does not route a spelling of a published name that the routes file does not hold', async () => {
    const answer = await get(port, A, A.toUpperCase());
    expect(answer).toMatchObject({ kind: 'answer', status: 503 });
    expect(JSON.stringify(answer)).not.toContain('backend-');
  });
});
