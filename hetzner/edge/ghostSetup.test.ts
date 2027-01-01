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
import { POSTURE, type EdgePosture } from './posture';
import { renderCaddyfile } from './render';

// Why: see render.md section "siteBlock: Ghost first-run setup refusal".

const DETECT_ONLY: EdgePosture = {
  crowdsec: 'detect-only',
  rateLimit: 'off',
  membersMagicLinkRateLimit: 'off',
};
const ENFORCING: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};

const tenant = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({
  name: 'tenant-one',
  hostnames: ['tenant-one.test'],
  privateUpstream: { host: 'app1', port: 2368 },
  requestBodyMaxSize: '64MiB',
  injectionWafPreviewOnly: true,
  ...overrides,
});

const render = (posture: EdgePosture, entries: EdgeSite[] = [tenant()]) =>
  renderCaddyfile(entries, [], posture);

/** The text of the first top-level block whose address line starts with `address`. */
function blockOf(rendered: string, address: string): string {
  const start = rendered.indexOf(`\n${address} {`);
  expect(start, `block ${address} must be rendered`).toBeGreaterThanOrEqual(0);
  const end = rendered.indexOf('\n}\n', start);
  return rendered.slice(start, end);
}

const MATCHER = '@ghost_setup {';
const REFUSAL = 'respond @ghost_setup 403';

describe('the Ghost first-run setup refusal in a rendered site block', () => {
  it.each([
    ['detect-only', DETECT_ONLY],
    ['enforcing', ENFORCING],
    ['the committed posture', POSTURE],
  ])('is present under %s', (_name, posture) => {
    const block = blockOf(render(posture), 'tenant-one.test');
    expect(block).toContain(MATCHER);
    expect(block).toContain(REFUSAL);
  });

  it('matches the unversioned and versioned paths, with and without a trailing slash', () => {
    const block = blockOf(render(ENFORCING), 'tenant-one.test');
    const pathLine = block.split('\n').find((l) => l.includes('/authentication/setup'));
    const methodLine = block.slice(block.indexOf(MATCHER)).split('\n')[1];
    expect(methodLine?.trim()).toBe('method POST PUT');
    expect(pathLine?.trim().split(/\s+/)).toEqual([
      'path',
      '/ghost/api/admin/authentication/setup',
      '/ghost/api/admin/authentication/setup/*',
      '/ghost/api/*/admin/authentication/setup',
      '/ghost/api/*/admin/authentication/setup/*',
    ]);
  });

  it('refuses after the protection chain and before the upstream, so a prober is still throttled', () => {
    const block = blockOf(render(ENFORCING), 'tenant-one.test');
    const route = block.slice(block.indexOf('route {'));
    const chain = route.indexOf('appsec @inspected');
    const refusal = route.indexOf(REFUSAL);
    const upstream = route.indexOf('reverse_proxy');
    expect(chain).toBeGreaterThanOrEqual(0);
    expect(refusal).toBeGreaterThan(chain);
    expect(upstream).toBeGreaterThan(refusal);
  });

  it('is not keyed on a site flag: a non-authoring site carries it too', () => {
    const block = blockOf(
      render(ENFORCING, [tenant({ injectionWafPreviewOnly: false })]),
      'tenant-one.test'
    );
    expect(block).toContain(REFUSAL);
  });

  it('is on every served registry site, so a tenant added later has it by construction', () => {
    const rendered = renderCaddyfile(sites, hostRedirects, ENFORCING, staticSites);
    const served = sites.filter((s) => s.privateUpstream !== undefined);
    expect(served.length).toBeGreaterThan(0);
    for (const s of served) {
      const block = blockOf(rendered, s.hostnames[0]!);
      expect(block, `${s.name} must refuse Ghost's setup route`).toContain(REFUSAL);
    }
  });

  it('is on the loopback probe listeners too, so it can be proven before any site serves', () => {
    const rendered = render(ENFORCING);
    expect(blockOf(rendered, ':8080')).toContain(REFUSAL);
    expect(blockOf(rendered, 'http://edge-probe.invalid:8080')).toContain(REFUSAL);
  });

  it('is absent from redirect and static blocks, which are not Ghost', () => {
    const rendered = renderCaddyfile(
      [tenant({ hostnames: ['apex.test', 'www.apex.test'] })],
      [{ from: 'www.apex.test', to: 'apex.test' }],
      ENFORCING,
      staticSites
    );
    expect(blockOf(rendered, 'www.apex.test')).not.toContain('ghost_setup');
    for (const s of staticSites) {
      expect(blockOf(rendered, s.hostname)).not.toContain('ghost_setup');
    }
  });
});

// Theme upload and install: see render.md section "siteBlock: Ghost theme upload
// and install refusal". Same placement rules as the setup refusal above.
const THEME_MATCHER = '@ghost_theme_install {';
const THEME_REFUSAL = 'respond @ghost_theme_install 403';

describe('the Ghost theme upload and install refusal in a rendered site block', () => {
  it.each([
    ['detect-only', DETECT_ONLY],
    ['enforcing', ENFORCING],
    ['the committed posture', POSTURE],
  ])('is present under %s', (_name, posture) => {
    const block = blockOf(render(posture), 'tenant-one.test');
    expect(block).toContain(THEME_MATCHER);
    expect(block).toContain(THEME_REFUSAL);
  });

  it('matches exactly the upload and install paths, POST only', () => {
    const block = blockOf(render(ENFORCING), 'tenant-one.test');
    const from = block.indexOf(THEME_MATCHER);
    const lines = block.slice(from).split('\n');
    expect(lines[1]?.trim()).toBe('method POST');
    expect(lines[2]?.trim().split(/\s+/)).toEqual([
      'path',
      '/ghost/api/admin/themes/upload',
      '/ghost/api/admin/themes/upload/',
      '/ghost/api/admin/themes/install',
      '/ghost/api/admin/themes/install/',
      '/ghost/api/*/admin/themes/upload',
      '/ghost/api/*/admin/themes/upload/',
      '/ghost/api/*/admin/themes/install',
      '/ghost/api/*/admin/themes/install/',
    ]);
  });

  it('refuses after the protection chain and before the upstream', () => {
    const block = blockOf(render(ENFORCING), 'tenant-one.test');
    const route = block.slice(block.indexOf('route {'));
    const chain = route.indexOf('appsec @inspected');
    const refusal = route.indexOf(THEME_REFUSAL);
    const upstream = route.indexOf('reverse_proxy');
    expect(chain).toBeGreaterThanOrEqual(0);
    expect(refusal).toBeGreaterThan(chain);
    expect(upstream).toBeGreaterThan(refusal);
  });

  it('is on every served registry site', () => {
    const rendered = renderCaddyfile(sites, hostRedirects, ENFORCING, staticSites);
    for (const s of sites.filter((x) => x.privateUpstream !== undefined)) {
      expect(blockOf(rendered, s.hostnames[0]!), s.name).toContain(THEME_REFUSAL);
    }
  });

  it('is on the loopback probe listeners too', () => {
    const rendered = render(ENFORCING);
    expect(blockOf(rendered, ':8080')).toContain(THEME_REFUSAL);
    expect(blockOf(rendered, 'http://edge-probe.invalid:8080')).toContain(THEME_REFUSAL);
  });

  it('is absent from redirect and static blocks, which are not Ghost', () => {
    const rendered = renderCaddyfile(
      [tenant({ hostnames: ['apex.test', 'www.apex.test'] })],
      [{ from: 'www.apex.test', to: 'apex.test' }],
      ENFORCING,
      staticSites
    );
    expect(blockOf(rendered, 'www.apex.test')).not.toContain('ghost_theme_install');
    for (const s of staticSites) {
      expect(blockOf(rendered, s.hostname)).not.toContain('ghost_theme_install');
    }
  });
});

// A real Caddy, built from the public pinned image, loading the renderer's
// own matcher and refusal lines. The full edge image needs two modules this
// check has no use for; the matcher and `respond` are core Caddy.
const CADDY_IMAGE =
  'caddy:2.11.4-alpine@sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648';
const LABEL = 'branchleft.agent=edge-ghost-setup-test';

// The docker calls are bounded and killed by dockerHarness: a silent engine
// fails this block in seconds with a message, it does not hold the commit.
const engine = probeEngineSync();
const dockerUp = engine.up;
if (!dockerUp && process.env.CI) {
  throw new Error(`docker is required for the live-Caddy refusal check in CI: ${engine.reason}`);
}
if (!dockerUp) {
  console.warn(
    `SKIPPED: the live-Caddy refusal check did not run (${engine.reason}). ` +
      'The rendered-output tests above still ran; CI runs this block.'
  );
}

/** Extract a named matcher and its refusal exactly as the renderer emits them. */
function refusalSnippet(rendered: string, name: string): string {
  const block = blockOf(rendered, 'tenant-one.test');
  const from = block.indexOf(`@${name} {`);
  expect(from, `the site block must carry @${name}`).toBeGreaterThanOrEqual(0);
  const matcher = block.slice(from, block.indexOf('}', from) + 1);
  const refusal = block.split('\n').find((line) => line.trim().startsWith(`respond @${name} `));
  expect(refusal, 'the site block must carry the refusal line').toBeDefined();
  return `${matcher}\n\t${refusal!.trim()}`;
}

/** The setup refusal alone, for the sabotage run that keeps setup and drops themes. */
function setupSnippet(rendered: string): string {
  return refusalSnippet(rendered, 'ghost_setup');
}

/** Both refusals, as the renderer emits them. */
function allSnippet(rendered: string): string {
  return `${setupSnippet(rendered)}\n\t${refusalSnippet(rendered, 'ghost_theme_install')}`;
}

function get(
  port: number,
  rawPath: string,
  method = 'GET',
  headers: Record<string, string> = {}
): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port, path: rawPath, method, headers, timeout: 5_000 },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      }
    );
    req.on('timeout', () => req.destroy(new Error('no answer from the container within 5s')));
    req.on('error', reject);
    req.end(method === 'POST' || method === 'PUT' ? '{}' : undefined);
  });
}

// The reason rides in the title so every listing of skipped tests carries it.
const caddyTitle = `the refusal under a real Caddy${dockerUp ? '' : ` (SKIPPED: ${engine.reason})`}`;

describe.skipIf(!dockerUp)(caddyTitle, { timeout: 180_000 }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'ghost-setup-'));
  const name = `bl-ghost-setup-${process.pid}`;
  let port = 0;
  let slot: Slot | undefined;

  const start = async (snippet: string) => {
    writeFileSync(
      join(dir, 'Caddyfile'),
      `{\n\tadmin off\n\tauto_https off\n}\n:8081 {\n\t${snippet.replace(/\n/g, '\n\t')}\n\trespond "reached the upstream" 200\n}\n`
    );
    port = await startContainer({
      name,
      label: LABEL,
      image: CADDY_IMAGE,
      containerPort: 8081,
      mountSource: join(dir, 'Caddyfile'),
      mountTarget: '/etc/caddy/Caddyfile',
    });
    expect(port).toBeGreaterThan(0);
  };
  const stop = async () => {
    const left = await removeByName(name);
    expect(left, 'the container must be removed by name').toBeUndefined();
  };

  async function waitUp() {
    for (let i = 0; i < 50; i += 1) {
      try {
        await get(port, '/');
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    throw new Error('caddy did not start');
  }

  afterAll(async () => {
    try {
      await removeByName(name);
    } finally {
      slot?.release();
      rmSync(dir, { recursive: true, force: true });
    }
    // One 10 s removal plus the 2 s kill grace, so 30 s is above any path here.
  }, 30_000);

  const REFUSED = [
    '/ghost/api/admin/authentication/setup',
    '/ghost/api/admin/authentication/setup/',
    '/ghost/api/admin/authentication/setup/three/',
    '/GHOST/API/ADMIN/AUTHENTICATION/SETUP/',
    '//ghost/api/admin/authentication/setup/',
    '/ghost/api/v5/admin/authentication/setup/',
    '/ghost/api/canary/admin/authentication/setup/',
    '/ghost/api/admin/authentication/setup/../setup/',
    '/ghost/api/admin/authentication/%73etup/',
    '/ghost/api/admin/./authentication/setup/',
    '/ghost/api/admin/authentication/setup/?x=1',
  ];
  const PASSED = [
    '/',
    '/ghost/api/admin/site/',
    '/ghost/api/admin/authentication/session/',
    '/ghost/api/admin/authentication/password_reset/',
    '/ghost/api/content/posts/',
  ];

  // Worst case, every step silent: the slot wait, the image inspection, the pull,
  // create, start and port read, then one removal; each step is bounded on its
  // own, so the sum of the bounds (plus a margin) is what this hook may take.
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
    slot = await takeSlot({ waitMs: SLOT_WAIT_MS, label: 'edge-ghost-setup-test' });
    await ensureImage(CADDY_IMAGE);
    await start(allSnippet(render(ENFORCING)));
    await waitUp();
  }, setupBudgetMs);

  it.each(REFUSED)('refuses a POST and a PUT to %s', async (path) => {
    expect(await get(port, path, 'POST')).toBe(403);
    expect(await get(port, path, 'PUT')).toBe(403);
  });

  // Ghost's own admin reads the setup status before it shows sign-in, reset,
  // signup or signin-verify. Refusing the read locks every tenant out.
  it.each(REFUSED)('lets a GET to %s through: the admin sign-in page needs it', async (path) => {
    expect(await get(port, path, 'GET')).toBe(200);
  });

  it('refuses the claim whatever Host it arrives under, trailing dot included', async () => {
    for (const host of [
      'tenant-one.test',
      'tenant-one.test.',
      'TENANT-ONE.TEST.',
      'tenant-one.test:443',
    ]) {
      const path = '/ghost/api/admin/authentication/setup/';
      expect(await get(port, path, 'POST', { host }), host).toBe(403);
    }
  });

  it.each([
    ['GET', '/ghost/'],
    ['GET', '/ghost/api/admin/authentication/setup-status/'],
    ['POST', '/ghost/api/admin/authentication/session/'],
    ['POST', '/ghost/api/admin/authentication/password_reset/'],
    ['POST', '/members/api/send-magic-link/'],
    ['POST', '/members/api/send-magic-link'],
    ['PUT', '/ghost/api/admin/authentication/password_reset/'],
    ['GET', '/members/api/member/'],
    ['POST', '/ghost/api/admin/authentication/'],
  ])('does not match the blog path: %s %s', async (method, path) => {
    expect(await get(port, path, method)).toBe(200);
  });

  it.each(PASSED)('leaves %s reachable', async (path) => {
    expect(await get(port, path)).toBe(200);
  });

  // The sabotage case: with the rule removed the same probe reaches the
  // upstream. Without this, a green run above would also be what a Caddy that
  // ignored the config produced.
  it('SABOTAGE: with the rule removed, the owner-creating requests reach the upstream', async () => {
    await stop();
    await start('');
    await waitUp();
    expect(await get(port, '/ghost/api/admin/authentication/setup/', 'POST')).toBe(200);
    expect(await get(port, '/ghost/api/admin/authentication/setup/', 'PUT')).toBe(200);
  });

  // The setup sabotage above leaves a container with no rules. Put the full
  // rule set back before the theme cases below read it.
  it('restores the full rule set after the sabotage run', async () => {
    await stop();
    await start(allSnippet(render(ENFORCING)));
    await waitUp();
    expect(await get(port, '/ghost/api/admin/authentication/setup/', 'POST')).toBe(403);
  });

  // Theme upload and install: the POST variants never reach Ghost.
  const THEME_REFUSED = [
    '/ghost/api/admin/themes/upload',
    '/ghost/api/admin/themes/upload/',
    '/ghost/api/admin/themes/install',
    '/ghost/api/admin/themes/install/',
    '/ghost/api/v5/admin/themes/upload/',
    '/ghost/api/canary/admin/themes/install/',
    '/GHOST/API/ADMIN/THEMES/UPLOAD/',
    '//ghost/api/admin/themes/upload/',
    '/ghost/api/admin/themes/upload/../upload/',
    '/ghost/api/admin/themes/%75pload/',
    '/ghost/api/admin/themes/install/?x=1',
  ];
  it.each(THEME_REFUSED)('refuses a POST to %s', async (path) => {
    expect(await get(port, path, 'POST')).toBe(403);
  });

  // Every other theme route, and the refused paths' other methods, stay open:
  // reading and activating a theme still work.
  it.each([
    ['GET', '/ghost/api/admin/themes/'],
    ['GET', '/ghost/api/admin/themes/active/'],
    ['GET', '/ghost/api/admin/themes/x/download/'],
    ['PUT', '/ghost/api/admin/themes/x/activate/'],
    ['PUT', '/ghost/api/admin/themes/install/activate'],
    ['DELETE', '/ghost/api/admin/themes/x'],
    ['GET', '/ghost/api/admin/themes/upload/'],
    ['GET', '/ghost/api/admin/themes/install'],
    ['PUT', '/ghost/api/admin/custom_theme_settings/'],
  ])('lets %s %s through', async (method, path) => {
    expect(await get(port, path, method)).toBe(200);
  });

  // The theme sabotage: with only the setup rule in place, the theme POST
  // reaches the upstream. Shows the theme refusal is what answers it.
  it('SABOTAGE: with the theme rule removed, a theme upload reaches the upstream', async () => {
    await stop();
    const rendered = render(ENFORCING);
    await start(setupSnippet(rendered));
    await waitUp();
    expect(await get(port, '/ghost/api/admin/themes/upload/', 'POST')).toBe(200);
    expect(await get(port, '/ghost/api/admin/themes/install/', 'POST')).toBe(200);
    await stop();
    await start(allSnippet(rendered));
    await waitUp();
    expect(await get(port, '/ghost/api/admin/themes/upload/', 'POST')).toBe(403);
  });
});
