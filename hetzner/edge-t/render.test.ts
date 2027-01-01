import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

import { HOST_IPS, TENANTS_HOST_IPS } from '@branchleft/hetzner-host';
import { describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites/sites';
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
import { MEDIA_SHARDS } from './media';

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
      'http://one.media-shard.invalid:18080',
      'http://two.media-shard.invalid:18080',
      'http://three.media-shard.invalid:18080',
      'http://:18080',
    ]);
    expect(caddyfile.match(/reverse_proxy (\S+)/g)).toEqual([
      'reverse_proxy {activitypub_upstream}',
      'reverse_proxy {tenant_upstream}',
      'reverse_proxy 127.0.0.1:18081',
      'reverse_proxy media-cache:8080',
      'reverse_proxy https://nbg1.your-objectstorage.com',
      'reverse_proxy https://nbg1.your-objectstorage.com',
      'reverse_proxy https://nbg1.your-objectstorage.com',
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

// Why: render.md, "Widget assets". The tenant site answers /bl-assets/* itself, after the
// protections and before the route lookup, so a name the image does not hold is a 404 here
// and never a proxied request. Each check below has a control that shows it can fail.
const httpsBlock = (caddyfile: string): string => {
  // A line of its own: the global options also name `servers :443 {`.
  const start = caddyfile.indexOf('\n:443 {\n') + 1;
  expect(start, 'the :443 block').toBeGreaterThan(0);
  const end = caddyfile.indexOf('\n}\n', start);
  return caddyfile.slice(start, end);
};

/** The directives of the :443 route that come before the widget matcher, and where it is. */
function widgetRouteFacts(block: string): {
  widgetAt: number;
  beforeWidget: string;
  proxyAt: number;
  uploadAt: number;
} {
  return {
    widgetAt: block.indexOf('\t\t@widget_assets {'),
    beforeWidget: block.slice(0, Math.max(0, block.indexOf('\t\t@widget_assets {'))),
    proxyAt: block.indexOf('\t\treverse_proxy {tenant_upstream}'),
    uploadAt: block.indexOf('respond @active_upload_by_pattern 403'),
  };
}

/** Returns the reasons the widget route is missing, out of place or shadowed; empty when it holds. */
function widgetRouteProblems(caddyfile: string): string[] {
  const block = httpsBlock(caddyfile);
  const facts = widgetRouteFacts(block);
  const problems: string[] = [];
  if (facts.widgetAt < 0) return ['no @widget_assets matcher in the :443 block'];
  if (!block.includes('\t\t\tpath /bl-assets/*')) problems.push('matcher is not /bl-assets/*');
  if (!block.includes('\t\t\tmethod GET HEAD')) problems.push('matcher is not GET and HEAD');
  if (!block.includes('\t\tfile_server @widget_assets {\n\t\t\troot /srv\n\t\t}'))
    problems.push('file_server is not rooted at /srv');
  if (facts.uploadAt < 0 || facts.uploadAt > facts.widgetAt)
    problems.push('not after the upload guard');
  if (facts.proxyAt < 0 || facts.proxyAt < facts.widgetAt) problems.push('not before the proxy');
  // Shadowing: an unconditional respond, redir, handle or proxy before the matcher answers
  // every path, so the widget route could never be reached.
  const unconditional = facts.beforeWidget
    .split('\n')
    .filter((line) => /^\t\t(respond|redir|handle|reverse_proxy|file_server|abort)\b/.test(line))
    .filter((line) => !/^\t\t(respond|redir) @/.test(line) && !/^\t\thandle @/.test(line));
  if (unconditional.length > 0) problems.push(`shadowed by: ${unconditional.join(' | ')}`);
  return problems;
}

describe('the tenant edge serves /bl-assets/ itself', () => {
  it('holds the route in the :443 block, in the order render.md gives', () => {
    expect(widgetRouteProblems(renderTenantCaddyfile())).toEqual([]);
  });

  it('control: a Caddyfile without the route is reported', () => {
    const without = renderTenantCaddyfile().replace(/\t\t@widget_assets \{[\s\S]*?\n\t\t\}\n/, '');
    expect(widgetRouteProblems(without)).toContain('no @widget_assets matcher in the :443 block');
  });

  it('control: a route placed before the proxy-shadowing response is reported', () => {
    const shadowed = renderTenantCaddyfile().replace(
      '\t\t@widget_assets {',
      '\t\trespond "x" 404\n\t\t@widget_assets {'
    );
    expect(widgetRouteProblems(shadowed).some((p) => p.startsWith('shadowed by'))).toBe(true);
  });

  it('serves no directory listing and has no browse directive', () => {
    expect(httpsBlock(renderTenantCaddyfile())).not.toMatch(/\bbrowse\b/);
    expect(httpsBlock(renderTenantCaddyfile())).not.toMatch(/\bpass_thru\b/);
  });
});

// Why: render.md, "ActivityPub paths" (#5606, #5611). The per-path upstream and the registration
// refusal are the host's data and one environment value, never a literal here. Each check has a
// control that shows it can fail. No Caddy binary runs in these tests, so they check the rendered
// text; the behaviour is the host's to prove on the edge.

/** The ActivityPub lines of the :443 route, in the order they are rendered. */
function activityPubFacts(block: string): {
  registrationAt: number;
  refusal: string;
  mapAt: number;
  proxyAt: number;
  widgetAt: number;
} {
  return {
    registrationAt: block.indexOf('@activitypub_registration {'),
    refusal: block.slice(
      block.indexOf('@activitypub_registration {'),
      block.indexOf('respond @activitypub_registration 404')
    ),
    mapAt: block.indexOf('map {http.request.host} {activitypub_upstream}'),
    proxyAt: block.indexOf('\t\treverse_proxy {activitypub_upstream}'),
    widgetAt: block.indexOf('\t\t@widget_assets {'),
  };
}

/**
 * Returns why the registration route is not refused as the egress address requires: every
 * source but that address for a set address, every source for an empty one. Empty when it is.
 */
function registrationProblems(caddyfile: string, egressAddress: string): string[] {
  const block = httpsBlock(caddyfile);
  const facts = activityPubFacts(block);
  if (facts.registrationAt < 0) return ['no @activitypub_registration matcher'];
  const problems: string[] = [];
  if (!facts.refusal.includes('\tpath /.ghost/activitypub/v1/site*'))
    problems.push('matcher is not the registration path');
  if (egressAddress === '') {
    if (facts.refusal.includes('remote_ip'))
      problems.push('registration route has a source allowance with no egress address');
  } else if (!facts.refusal.includes(`\tnot remote_ip ${egressAddress}`)) {
    problems.push('matcher does not refuse every source but the egress address');
  }
  if (!block.includes('respond @activitypub_registration 404'))
    problems.push('refusal is not a 404');
  return problems;
}

/** The lines of the service's reverse_proxy block, from its opening line to its closing brace. */
function activityPubProxyBlock(block: string): string {
  const rest = block.slice(block.indexOf('reverse_proxy {activitypub_upstream} {'));
  return rest.slice(0, rest.search(/\n\s*\}\n/));
}

// A documentation-range address (RFC 5737), used only as a test input: no rendered file holds it.
const TEST_EGRESS = '192.0.2.10';

describe('the ActivityPub paths on the tenant edge', () => {
  const caddyfile = renderTenantCaddyfile();
  const block = httpsBlock(caddyfile);

  it('sends the three path families to the flagged name’s upstream, after the protections', () => {
    expect(block).toContain(
      '\t\t@activitypub_routed {\n\t\t\tpath /.ghost/activitypub/* /.well-known/webfinger /.well-known/nodeinfo\n'
    );
    expect(block).toContain('\t\t\texpression `{activitypub_upstream} != ""`');
    const facts = activityPubFacts(block);
    expect(facts.mapAt).toBeGreaterThan(facts.widgetAt);
    expect(facts.proxyAt).toBeGreaterThan(facts.mapAt);
  });

  it('reads the flagged names from the host’s data directory, and no other', () => {
    expect(block).toContain('\t\timport /etc/caddy-tenants/activitypub/*.map');
    expect(block).toContain('\t\tdefault ""');
  });

  it('keeps Host and overwrites X-Forwarded-For with the real client address', () => {
    expect(block).toContain('header_up Host {http.request.host}');
    expect(block).toContain('header_up X-Forwarded-For {remote_host}');
  });

  it('strips Set-Cookie from the service’s responses, so it cannot set cookies on the origin', () => {
    expect(activityPubProxyBlock(block)).toContain('header_down -Set-Cookie');
  });

  it('set-cookie control: without the strip the proxy block is reported', () => {
    const unstripped = caddyfile.replace('header_down -Set-Cookie\n', '');
    expect(activityPubProxyBlock(httpsBlock(unstripped))).not.toContain('header_down -Set-Cookie');
  });

  it('fails closed with no egress address: the registration route is a 404 for every source', () => {
    expect(registrationProblems(caddyfile, '')).toEqual([]);
    const facts = activityPubFacts(block);
    expect(facts.registrationAt).toBeLessThan(facts.proxyAt);
  });

  it('allows only the egress address when one is set (#5611)', () => {
    const set = renderTenantCaddyfile(TENANT_POSTURE, MEDIA_SHARDS, TEST_EGRESS);
    expect(registrationProblems(set, TEST_EGRESS)).toEqual([]);
    const facts = activityPubFacts(httpsBlock(set));
    expect(facts.registrationAt).toBeLessThan(facts.proxyAt);
  });

  it('outside-refused control: a registration route open to any source is reported', () => {
    const set = renderTenantCaddyfile(TENANT_POSTURE, MEDIA_SHARDS, TEST_EGRESS);
    const widened = set.replace(`\tnot remote_ip ${TEST_EGRESS}\n`, '');
    expect(registrationProblems(widened, TEST_EGRESS)).toContain(
      'matcher does not refuse every source but the egress address'
    );
  });

  it('widened-allowance control: an address set where none is expected is reported', () => {
    const set = renderTenantCaddyfile(TENANT_POSTURE, MEDIA_SHARDS, TEST_EGRESS);
    expect(registrationProblems(set, '')).toContain(
      'registration route has a source allowance with no egress address'
    );
  });

  it('refuses a value that is not an IP literal rather than writing it into the Caddyfile', () => {
    expect(() => renderTenantCaddyfile(TENANT_POSTURE, MEDIA_SHARDS, '{env.X}')).toThrow(
      'IP literal'
    );
  });

  it('holds no literal address or name for the service or a flagged name in the committed render', () => {
    expect(block).not.toMatch(/remote_ip/);
    expect(block).not.toMatch(/\b10\.20\.1\.\d+/);
  });
});
