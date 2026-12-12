import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  TENANT_ASK_URL,
  TENANT_DATA_DIR,
  TENANT_ROUTES_GLOB,
  TENANT_SERVER,
  renderTenantHttpsBlock,
  tenantGlobalOptions,
} from './tenants';
import { TENANT_POSTURE, renderTenantCaddyfile } from './render';

// Why: render.md, "Tenant names are data". The behaviour these lines describe is run on stock
// Caddy by tenants.live.test.ts; this file holds the shape of the rendered files.

const STACK = path.join(__dirname, 'stack');
const compose = readFileSync(path.join(STACK, 'compose.yml'), 'utf8');
const caddyfile = renderTenantCaddyfile();

const blockOf = (text: string, address: string): string => {
  const start = text.indexOf(`\n${address} {\n`);
  expect(start, `the block ${address} is rendered`).toBeGreaterThanOrEqual(0);
  return text.slice(start, text.indexOf('\n}\n', start));
};
const count = (text: string, needle: string): number => text.split(needle).length - 1;

describe('the tenant site is one block that names no host', () => {
  const block = blockOf(caddyfile, ':443');

  it('is rendered once, and asks the certificate check before any order', () => {
    expect(count(caddyfile, '\n:443 {\n')).toBe(1);
    expect(block).toContain('on_demand');
    expect(caddyfile).toContain(`ask ${TENANT_ASK_URL}`);
    expect(count(caddyfile, 'on_demand_tls {')).toBe(1);
  });

  it('names its one server and refuses a Host that differs from the SNI', () => {
    const options = tenantGlobalOptions().join('\n');
    expect(options).toContain(`name ${TENANT_SERVER}`);
    expect(options).toContain('strict_sni_host on');
    expect(caddyfile).toContain(options);
  });

  it('proxies only to the backend its lookup found, and only when it found one', () => {
    expect(count(block, 'reverse_proxy')).toBe(1);
    expect(block).toContain('reverse_proxy {tenant_upstream}');
    const proxy = block.indexOf('reverse_proxy');
    const handle = block.lastIndexOf('handle @tenant_routed {', proxy);
    expect(handle).toBeGreaterThan(block.indexOf('map {http.request.host}'));
    expect(block.slice(handle, proxy)).not.toContain('}');
    expect(block).toContain('default ""');
    const refusals = block.split('\n').filter((line) => line.startsWith('\t\trespond "No site'));
    expect(refusals).toHaveLength(1);
  });

  it('keeps the estate’s protections: the throttle, the bouncer, AppSec and the setup refusal', () => {
    for (const needle of ['zone tenant_per_ip', 'crowdsec', 'appsec', 'respond @ghost_setup 403']) {
      expect(block, needle).toContain(needle);
    }
    expect(block.indexOf('crowdsec')).toBeLessThan(block.indexOf('reverse_proxy'));
    expect(block.indexOf('respond @ghost_setup 403')).toBeLessThan(block.indexOf('reverse_proxy'));
  });

  it('is the block the renderer writes, in every posture', () => {
    for (const posture of [
      TENANT_POSTURE,
      { ...TENANT_POSTURE, rateLimit: 'off' as const, membersMagicLinkRateLimit: 'off' as const },
    ]) {
      const rendered = renderTenantHttpsBlock(posture);
      expect(rendered.addresses).toEqual([':443']);
      expect(rendered.body.join('\n')).toContain('reverse_proxy {tenant_upstream}');
    }
  });
});

describe('both ports read the same routes file', () => {
  it('imports the routes glob in the plain-HTTP catch-all and in the tenant site', () => {
    expect(TENANT_ROUTES_GLOB).toBe(`${TENANT_DATA_DIR}/*.map`);
    expect(count(caddyfile, `import ${TENANT_ROUTES_GLOB}`)).toBe(2);
    const http = blockOf(caddyfile, ':80');
    expect(http).toContain(`import ${TENANT_ROUTES_GLOB}`);
    expect(http).toContain(
      'redir @tenant_routed https://{http.request.host}{http.request.uri} 308'
    );
    expect(http).toContain('respond "No site is served at this name." 503');
    expect(http).not.toContain('reverse_proxy');
  });

  it('mounts the directory the entry program writes, read-only', () => {
    expect(compose).toContain(`- /etc/branchleft/edge-tenants:${TENANT_DATA_DIR}:ro`);
  });
});

describe('the edge entry program', () => {
  // Python is not in the Node suite's own runner, so the program's unit tests run from here: a
  // refusal that is never run guards nothing.
  it('passes its unit tests', () => {
    const result = spawnSync(
      'python3',
      ['-m', 'unittest', 'discover', '-s', path.join(__dirname, 'entry'), '-p', 'test_*.py'],
      { encoding: 'utf8', timeout: 60_000 }
    );
    expect(`${result.stdout}${result.stderr}`, 'unittest output').toMatch(/OK/);
    expect(result.status).toBe(0);
  });
});
