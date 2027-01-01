import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  TENANT_ADMIN_DIR,
  TENANT_ADMIN_SOCKET,
  TENANT_ASK_URL,
  TENANT_DATA_DIR,
  TENANT_ROUTES_GLOB,
  TENANT_SERVER,
  TENANT_UPSTREAM,
  renderTenantHttpsBlock,
  tenantGlobalOptions,
} from './tenants';
import { TENANT_POSTURE, renderTenantCaddyfile } from './render';
import { NO_SITE_PAGE_HEREDOC } from './noSitePage';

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
    // The ActivityPub route has its own reverse_proxy in this block; only the tenant one is counted here.
    expect(count(block, 'reverse_proxy {tenant_upstream}')).toBe(1);
    expect(block).toContain('reverse_proxy {tenant_upstream}');
    const proxy = block.indexOf('reverse_proxy {tenant_upstream}');
    const handle = block.lastIndexOf('handle @tenant_routed {', proxy);
    expect(handle).toBeGreaterThan(block.indexOf('map {http.request.host}'));
    expect(block.slice(handle, proxy)).not.toContain('}');
    expect(block).toContain('default ""');
    const refusals = block
      .split('\n')
      .filter((line) => line.trim() === `respond <<${NO_SITE_PAGE_HEREDOC}`);
    expect(refusals).toHaveLength(1);
  });

  it('keeps the estate’s protections: the throttle, the bouncer, AppSec and the setup refusal', () => {
    for (const needle of [
      'zone tenant_per_ip',
      'crowdsec',
      'appsec',
      'respond @ghost_setup 403',
      'respond @ghost_theme_install 403',
    ]) {
      expect(block, needle).toContain(needle);
    }
    expect(block.indexOf('crowdsec')).toBeLessThan(block.indexOf('reverse_proxy'));
    expect(block.indexOf('respond @ghost_setup 403')).toBeLessThan(block.indexOf('reverse_proxy'));
    expect(block.indexOf('respond @ghost_theme_install 403')).toBeLessThan(
      block.indexOf('reverse_proxy')
    );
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

// Why: render.md, "Request body caps". The members API and the Admin API's JSON routes take a
// smaller body than the site-wide ceiling; the upload routes and the content import keep it.
describe('the tenant site narrows the body cap on Ghost’s JSON routes', () => {
  const block = blockOf(caddyfile, ':443');
  const UPLOAD_EXEMPTIONS = [
    '/ghost/api/admin/images/upload*',
    '/ghost/api/admin/media/upload*',
    '/ghost/api/admin/files/upload*',
    '/ghost/api/admin/themes/upload*',
    '/ghost/api/admin/members/upload*',
    '/ghost/api/admin/db*',
  ];

  it('keeps the site-wide ceiling as the first request_body in the route', () => {
    expect(block).toContain('\t\trequest_body {\n\t\t\tmax_size 64MiB\n\t\t}');
  });

  it('caps /members/* at one mebibyte, with its own matcher', () => {
    expect(block).toContain('\t@members_body {\n\t\tpath /members/*\n\t}');
    expect(block).toContain('\t\trequest_body @members_body {\n\t\t\tmax_size 1MiB\n\t\t}');
  });

  it('caps /ghost/api/* at eight mebibytes, excepting the upload routes and the import', () => {
    const matcher =
      /\t@admin_json_body \{\n\t\tpath \/ghost\/api\/\*\n\t\tnot path (.+)\n\t\}/.exec(block);
    expect(matcher, 'the @admin_json_body matcher').not.toBeNull();
    const exempt = (matcher?.[1] ?? '').split(' ');
    expect(exempt).toEqual(UPLOAD_EXEMPTIONS);
    expect(block).toContain('\t\trequest_body @admin_json_body {\n\t\t\tmax_size 8MiB\n\t\t}');
  });

  it('defines both matchers before the route, and applies the narrower caps after the site-wide one', () => {
    const route = block.indexOf('\troute {');
    expect(route).toBeGreaterThan(block.indexOf('\t@members_body {'));
    expect(route).toBeGreaterThan(block.indexOf('\t@admin_json_body {'));
    const site = block.indexOf('\t\trequest_body {\n');
    const members = block.indexOf('\t\trequest_body @members_body {');
    const admin = block.indexOf('\t\trequest_body @admin_json_body {');
    expect(site).toBeGreaterThan(route);
    expect(members).toBeGreaterThan(site);
    expect(admin).toBeGreaterThan(members);
    expect(admin).toBeLessThan(block.indexOf('reverse_proxy {tenant_upstream}'));
  });

  it('is the block the renderer writes, so the committed Caddyfile carries it', () => {
    expect(renderTenantHttpsBlock(TENANT_POSTURE).body.join('\n')).toContain(
      'request_body @admin_json_body {'
    );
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
    expect(http).toContain('respond <<EDGE_NO_SITE_PAGE_EOF');
    expect(http).toContain('EDGE_NO_SITE_PAGE_EOF 503');
    expect(http).not.toContain('reverse_proxy');
  });

  it('mounts the directory the entry program writes, read-only', () => {
    expect(compose).toContain(`- /etc/branchleft/edge-tenants:${TENANT_DATA_DIR}:ro`);
  });
});

describe('a change reaches Caddy through an admin socket nothing else can reach', () => {
  const program = readFileSync(path.join(__dirname, 'entry', 'branchleft_edge_entry.py'), 'utf8');
  const constant = (name: string): string => {
    const found = new RegExp(`^${name} = "([^"]+)"$`, 'm').exec(program);
    expect(found, `the program defines ${name}`).not.toBeNull();
    return (found as RegExpExecArray)[1] as string;
  };

  it('moves the admin interface to one unix socket that only root can open', () => {
    expect(count(caddyfile, `\tadmin unix/${TENANT_ADMIN_SOCKET}|0600\n`)).toBe(1);
    expect(count(caddyfile, '\tadmin ')).toBe(1);
  });

  it('listens on no address, publishes no port for it, and gives nothing else the socket', () => {
    expect(caddyfile).not.toMatch(/2019|admin off|admin (?!unix\/)/);
    expect(compose).not.toContain('2019');
    // One mount only, read-write because Caddy makes the socket there; no other service has it.
    expect(count(compose, TENANT_ADMIN_DIR)).toBe(1);
    expect(compose).toContain(`- /var/lib/branchleft/edge-admin:${TENANT_ADMIN_DIR}\n`);
  });

  it('is held equal to the entry program: the socket, the Caddyfile it loads, the lookup it reads back', () => {
    const socket = constant('ADMIN_SOCKET');
    expect(path.posix.dirname(socket)).toBe('/var/lib/branchleft/edge-admin');
    expect(path.posix.basename(socket)).toBe(path.posix.basename(TENANT_ADMIN_SOCKET));
    expect(compose).toContain(`- ${path.posix.dirname(socket)}:${TENANT_ADMIN_DIR}\n`);
    // The Caddyfile the program loads is the one the container started from (`./caddy:/etc/caddy`).
    expect(compose).toContain('- ./caddy:/etc/caddy:ro');
    expect(constant('CADDYFILE')).toBe('/opt/branchleft/edge/caddy/Caddyfile');
    expect(constant('UPSTREAM_PLACEHOLDER')).toBe(`{${TENANT_UPSTREAM}}`);
    expect(count(caddyfile, `map {http.request.host} {${TENANT_UPSTREAM}} {`)).toBe(2);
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
  }, 90_000);
});
