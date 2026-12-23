import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

import { HOST_IPS, TENANTS_HOST_IPS } from '@branchleft/hetzner-host';
import { describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites';
import { POSTURE } from '../edge/posture';
import {
  renderAdminProbingScenario,
  renderCaddyfile,
  renderGhostAdminAppsecConfig,
  renderGhostBruteForceScenario,
} from '../edge/render';
import {
  TENANT_POSTURE,
  UNKNOWN_HOST_STATUS,
  renderTenantAdminProbingScenario,
  renderTenantCaddyfile,
  renderTenantGhostAdminAppsecConfig,
  renderTenantHubAdminProbingPostoverflow,
  renderTenantGhostBruteForceScenario,
  renderTenantStack,
} from './render';

const STACK = path.join(__dirname, 'stack');
const ESTATE_STACK = path.join(__dirname, '..', 'edge', 'stack');

/** The files of the tenant stack that a person writes, so nothing renders them. */
const HAND_WRITTEN = ['compose.yml', 'compose.override.yml.j2', 'crowdsec/config.yaml.local'];

/** See render.test.comments.md, block 1. */
const ESTATE_HOSTNAMES: readonly string[] = [
  ...sites.flatMap((site) => site.hostnames),
  ...hostRedirects.flatMap((redirect) => [redirect.from, redirect.to]),
  ...staticSites.map((site) => site.hostname),
];

/** The estate's own domain, which no tenant file has a reason to name at all. */
const ESTATE_DOMAIN = 'branchleft.co.uk';

// The refusal page tells a visitor whom to write to. Those words, whole, are set aside: the
// address alone is not, because a directive could carry it (`redir https://info@...`).
const CONTACT_WORDS = 'email info@branchleft.co.uk and give the time below.';

/** What in `whole` names the estate: a registered hostname, or its domain. */
function estateNames(whole: string): string[] {
  const text = whole.replaceAll(CONTACT_WORDS, '');
  const found = ESTATE_HOSTNAMES.filter((hostname) => {
    const pattern = new RegExp(
      `(?<![a-z0-9.-])${hostname.replaceAll('.', '[.]')}(?![a-z0-9-])`,
      'i'
    );
    return pattern.test(text);
  });
  if (text.toLowerCase().includes(ESTATE_DOMAIN)) {
    found.push(ESTATE_DOMAIN);
  }
  return [...new Set(found)];
}

function filesUnder(directory: string, prefix = ''): string[] {
  return readdirSync(directory)
    .sort()
    .flatMap((entry) => {
      const relative = prefix === '' ? entry : `${prefix}/${entry}`;
      return statSync(path.join(directory, entry)).isDirectory()
        ? filesUnder(path.join(directory, entry), relative)
        : [relative];
    });
}

const read = (...parts: string[]): string => readFileSync(path.join(...parts), 'utf8');

/** A file's lines with comments and blank lines dropped: what the file says, not how. */
const meaning = (text: string): string[] =>
  text.split('\n').filter((line) => line.trim() !== '' && !line.trim().startsWith('#'));

describe('the committed tenant stack directory', () => {
  it('is what this renderer produces', async () => {
    for (const [file, rendered] of renderTenantStack()) {
      await expect(rendered).toMatchFileSnapshot(`./stack/${file}`);
    }
  });

  it('holds the rendered files and the two hand-written ones, and nothing else', () => {
    expect(filesUnder(STACK)).toEqual([...renderTenantStack().keys(), ...HAND_WRITTEN].sort());
  });

  it('carries its own banner, never the estate registry as its source', () => {
    for (const [file, rendered] of renderTenantStack()) {
      expect(rendered, file).toMatch(/^# Generated from hetzner\/edge-t\/render\.ts/);
      expect(rendered, file).not.toContain('sites.ts');
    }
  });
});

// Why: render.md, "The tenant profile". The estate's names are the one thing this edge's
// files must never carry; each test below has a control that shows the check can fail.
describe('no hostname of the estate reaches the tenant stack', () => {
  it('has a list of estate names to check against', () => {
    expect(ESTATE_HOSTNAMES.length).toBeGreaterThan(5);
    expect(ESTATE_HOSTNAMES).toContain('blog.branchleft.co.uk');
  });

  it('control: the check finds the estate in the estate edge’s own files', () => {
    expect(estateNames(renderCaddyfile(sites, hostRedirects, POSTURE, staticSites))).toContain(
      'blog.branchleft.co.uk'
    );
    expect(estateNames(renderGhostAdminAppsecConfig(sites))).toContain('blog.branchleft.co.uk');
    expect(estateNames(renderAdminProbingScenario(sites))).toContain('blog.branchleft.co.uk');
    expect(estateNames(renderGhostBruteForceScenario(sites))).toContain('blog.branchleft.co.uk');
  });

  it('control: only the words of the page are set aside, not the address by itself', () => {
    expect(estateNames(`tell the host: ${CONTACT_WORDS}`)).toEqual([]);
    for (const text of [
      'reverse_proxy branchleft.co.uk',
      'other@branchleft.co.uk',
      'info@branchleft.co.uk.example',
      'email info@branchleft.co.uk',
      'redir https://info@branchleft.co.uk/x',
      'reverse_proxy https://info@branchleft.co.uk',
    ]) {
      expect(estateNames(text), text).toContain(ESTATE_DOMAIN);
    }
  });

  it('names none in any file the renderer produces', () => {
    for (const [file, rendered] of renderTenantStack()) {
      expect(estateNames(rendered), file).toEqual([]);
    }
  });

  it('names none in any file committed under the tenant stack directory', () => {
    for (const file of filesUnder(STACK)) {
      expect(estateNames(read(STACK, file)), file).toEqual([]);
    }
  });

  it('takes no hostname or registry as an argument that could carry one in', () => {
    expect(renderTenantGhostAdminAppsecConfig).toHaveLength(0);
    expect(renderTenantAdminProbingScenario).toHaveLength(0);
    expect(renderTenantHubAdminProbingPostoverflow).toHaveLength(0);
    expect(renderTenantGhostBruteForceScenario).toHaveLength(0);
    expect(renderTenantCaddyfile.length).toBeLessThanOrEqual(2);
  });

  it('narrows no Ghost file to a hostname list, because every name here is a tenant’s', () => {
    const files = renderTenantStack();
    for (const file of [
      'crowdsec/appsec-configs/ghost-admin-previews.yaml',
      'crowdsec/postoverflows/ghost-admin-api-postoverflow.yaml',
      'crowdsec/scenarios/http-admin-interface-probing.yaml',
      'crowdsec/scenarios/ghost-admin-login-bruteforce.yaml',
      'crowdsec/scenarios/http-admin-interface-probing.yaml',
    ]) {
      const text = files.get(file) ?? '';
      expect(text, file).not.toMatch(/req\.Host in|target_fqdn'?\)? in|target_fqdn in/);
      expect(text, file).not.toMatch(/\[\s*'[^']*\.[^']*'/);
    }
  });
});

describe('the tenant Caddyfile', () => {
  const caddyfile = renderTenantCaddyfile();
  const addresses = [...caddyfile.matchAll(/^(\S.*) \{$/gm)].map((match) => match[1]);

  it('answers an unknown Host on port 80 with 503, behind the throttle and the bouncer', () => {
    expect(UNKNOWN_HOST_STATUS).toBe(503);
    const block = caddyfile.slice(
      caddyfile.indexOf(':80 {'),
      caddyfile.indexOf('\n}\n', caddyfile.indexOf(':80 {'))
    );
    expect(block).toContain('handle {');
    expect(block).toContain('respond <<EDGE_NO_SITE_PAGE_EOF');
    expect(block).toContain(`EDGE_NO_SITE_PAGE_EOF ${UNKNOWN_HOST_STATUS}`);
    expect(block).not.toContain('No site is served at this name.');
    expect(block).toContain('zone unknown_host_per_ip');
    expect(block).toContain('crowdsec');
    expect(block).not.toContain('appsec');
  });

  it('has the catch-all, the two probes, the metrics listener, the tenant site, the media snippet and its shard listener, and no site of any name', () => {
    expect(addresses).toEqual([
      ':80',
      'http://edge-probe.invalid:8080',
      ':8080',
      ':9091',
      ':443',
      '(tenant_media)',
      'http://:18081',
      'http://:18080',
    ]);
    expect(caddyfile.match(/reverse_proxy (\S+)/g)).toEqual([
      'reverse_proxy {tenant_upstream}',
      'reverse_proxy 127.0.0.1:18081',
      'reverse_proxy media-cache:8080',
    ]);
    // The one `tls` is the tenant site's, on demand, and the site's address names no host.
    expect(caddyfile.match(/^\s*tls\b/gm)).toHaveLength(1);
    expect(caddyfile).toMatch(/^:443 \{\n(?:.*\n)*?\ttls \{\n\t\ton_demand\n/m);
  });

  it('is spelled out in posture, not borrowed from the estate’s', () => {
    expect(TENANT_POSTURE).toEqual(POSTURE);
    expect(TENANT_POSTURE).not.toBe(POSTURE);
  });
});

describe('the tenant Compose file', () => {
  const compose = read(STACK, 'compose.yml');
  const estateCompose = read(ESTATE_STACK, 'compose.yml');

  it('pins CrowdSec to exactly the image the estate pins', () => {
    const imageLine = (text: string): string | undefined =>
      text.split('\n').find((line) => line.includes('crowdsecurity/crowdsec:'));
    expect(imageLine(compose)).toBeDefined();
    expect(imageLine(compose)).toEqual(imageLine(estateCompose));
  });

  it('publishes its metrics ports on this host’s private address and never the estate’s', () => {
    expect(compose).toContain(`'${TENANTS_HOST_IPS.edgeT}:9091:9091'`);
    expect(compose).toContain(`'${TENANTS_HOST_IPS.edgeT}:6060:6060'`);
    expect(compose).not.toContain(HOST_IPS.edge1);
    expect(compose).toContain('CUSTOM_HOSTNAME: edge-t');
    expect(compose).not.toContain('CUSTOM_HOSTNAME: edge1');
  });

  it('keeps the CrowdSec hub data writable under the read-only root, so a hub upgrade can refresh it', () => {
    // The image preloads its hub data under /staging and links each file into the data
    // directory at start. Those links resolve into /staging, which the read-only root
    // makes unwritable, so the data directory's own volume must cover the staging copy.
    expect(compose).toContain('crowdsec-staging-data:/staging/var/lib/crowdsec/data');
    expect(compose).toMatch(/\n {2}crowdsec-staging-data:\n/);
  });

  it('runs every service with a read-only root, no capabilities but those named, and limits (CON-5, CON-6, CON-10)', () => {
    const services = ['caddy', 'crowdsec', 'media-cache'];
    for (const name of services) {
      const start = compose.indexOf(`\n  ${name}:\n`);
      expect(start, `${name} is a service`).toBeGreaterThanOrEqual(0);
      const after = compose.slice(start + 1).search(/\n(?: {2}[a-z-]+:|volumes:)\n/);
      const block = after < 0 ? compose.slice(start) : compose.slice(start, start + 1 + after);
      expect(block, `${name} read_only`).toContain('read_only: true');
      expect(block, `${name} cap_drop`).toMatch(/cap_drop:\n\s+- ALL\n/);
      expect(block, `${name} no-new-privileges`).toContain('no-new-privileges:true');
      expect(block, `${name} pids_limit`).toMatch(/pids_limit: \d+/);
      expect(block, `${name} cpus`).toMatch(/cpus: '[\d.]+'/);
    }
  });

  it('mounts every directory the stack holds for CrowdSec, and no parsers directory', () => {
    for (const mount of [
      './crowdsec/acquis.d:',
      './crowdsec/config.yaml.local:',
      './crowdsec/appsec-configs:',
      './crowdsec/postoverflows:',
      './crowdsec/scenarios:',
      './crowdsec/remediation:',
    ]) {
      expect(compose, mount).toContain(mount);
    }
    expect(compose).not.toContain('./crowdsec/parsers');
    expect(filesUnder(STACK).some((file) => file.startsWith('crowdsec/parsers/'))).toBe(false);
  });
});

describe('the tenant CrowdSec overlay', () => {
  it('says what the estate’s overlay says, so the two cannot drift', () => {
    expect(meaning(read(STACK, 'crowdsec/config.yaml.local'))).toEqual(
      meaning(read(ESTATE_STACK, 'crowdsec/config.yaml.local'))
    );
  });
});
