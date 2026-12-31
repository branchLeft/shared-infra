import type { EdgePosture } from '../edge/posture';
import {
  ACCESS_LOG,
  EVERY_HOST,
  GENERATED_BANNER,
  PROBE_HOSTNAME,
  PROBE_MARKER_BARE,
  PROBE_MARKER_HOST,
  PROBE_PORT,
  globalOptions,
  logDirective,
  metricsBlock,
  probeBlock,
  protectionChain,
  renderAppsecAcquisition,
  renderBlock,
  renderCaddyLogAcquisition,
  renderAdminProbingScenario,
  renderGhostAdminAppsecConfig,
  renderGhostBruteForceScenario,
  renderHubAdminProbingPostoverflow,
  renderProfiles,
  renderSimulation,
  type Block,
} from '../edge/render';
import {
  MEDIA_SHARDS,
  mediaGlobalOptions,
  renderMediaCaddyfileSections,
  type MediaShard,
} from './media';
import {
  renderTenantHttpsBlock,
  tenantAdminOption,
  tenantGlobalOptions,
  tenantRedirectLines,
} from './tenants';
import { NO_SITE_STATUS, noSiteAnswerLines } from './noSitePage';

// Why: the tenant edge's profile of the estate renderer. Pure strings, committed to
// stack/. It takes no hostname and no registry: every name it serves is a tenant's and
// is data this repository does not hold. See render.md §"The tenant profile".

/** See render.comments.md, block 1. */
export const TENANT_POSTURE: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};

/** What an unknown Host on port 80 is answered with, and the one status this edge gives it. */
export const UNKNOWN_HOST_STATUS = NO_SITE_STATUS;

/** The one catch-all's throttle zone, named so no tenant site can share its counter. */
const UNKNOWN_HOST_ZONE = 'unknown_host_per_ip';

const ESTATE_BANNER = GENERATED_BANNER.join('\n');
const TENANT_BANNER = [
  '# Generated from hetzner/edge-t/render.ts and hetzner/edge-t/render.md.',
  '# Regenerate with `npm run render` in hetzner/. Hand edits are overwritten.',
].join('\n');

/** See render.comments.md, block 2. */
function tenantBanner(text: string): string {
  if (!text.startsWith(`${ESTATE_BANNER}\n`)) {
    throw new Error('the estate renderer no longer begins its files with its banner');
  }
  return `${TENANT_BANNER}\n${text.slice(ESTATE_BANNER.length + 1)}`;
}

/** See render.comments.md, block 3. */
export function renderTenantCaddyfile(
  posture: EdgePosture = TENANT_POSTURE,
  shards: readonly MediaShard[] = MEDIA_SHARDS,
  egressAddress: string = ''
): string {
  const catchAll: Block = {
    addresses: [':80'],
    body: [
      ...logDirective(ACCESS_LOG),
      'route {',
      ...protectionChain(posture, UNKNOWN_HOST_ZONE, { appsec: 'none' }).map((line) => `\t${line}`),
      ...tenantRedirectLines().map((line) => `\t${line}`),
      ...noSiteAnswerLines().map((line) => `\t${line}`),
      '}',
    ],
  };
  const blocks: Block[] = [
    catchAll,
    probeBlock(
      posture,
      `http://${PROBE_HOSTNAME}:${PROBE_PORT}`,
      'probe_host_per_ip',
      PROBE_MARKER_HOST
    ),
    probeBlock(posture, `:${PROBE_PORT}`, 'probe_per_ip', PROBE_MARKER_BARE),
    metricsBlock(),
    renderTenantHttpsBlock(posture, egressAddress),
  ];
  const options = globalOptions();
  const lines = [
    ...TENANT_BANNER.split('\n'),
    ...options.slice(0, -1),
    ...mediaGlobalOptions(),
    ...tenantAdminOption(),
    ...tenantGlobalOptions(),
    ...options.slice(-1),
  ];
  for (const block of blocks) {
    lines.push('', ...renderBlock(block));
  }
  lines.push('', ...renderMediaCaddyfileSections(shards, posture));
  return `${lines.join('\n')}\n`;
}

/** The AppSec acquisition file, as the estate's, which names no hostname. */
export function renderTenantAppsecAcquisition(posture: EdgePosture = TENANT_POSTURE): string {
  return tenantBanner(renderAppsecAcquisition(posture));
}

/** Caddy's access-log acquisition, as the estate's, which names no hostname. */
export function renderTenantCaddyLogAcquisition(): string {
  return tenantBanner(renderCaddyLogAcquisition());
}

/**
 * The Ghost admin preview exclusion, with no hostname list: every site this edge
 * serves is a tenant's Ghost (`render.md`, "Host scope of the Ghost files").
 */
export function renderTenantGhostAdminAppsecConfig(): string {
  return tenantBanner(renderGhostAdminAppsecConfig(EVERY_HOST));
}

/**
 * The post-overflow that silences the hub's admin-interface probing scenario, as the
 * estate's, which names no hostname: ours below is the one that bans.
 */
export function renderTenantHubAdminProbingPostoverflow(): string {
  return tenantBanner(renderHubAdminProbingPostoverflow());
}

/** See render.comments.md, block 4. */
export function renderTenantAdminProbingScenario(): string {
  return tenantBanner(renderAdminProbingScenario(EVERY_HOST));
}

/** The admin brute-force scenario, with no hostname list, for the same reason. */
export function renderTenantGhostBruteForceScenario(): string {
  return tenantBanner(renderGhostBruteForceScenario(EVERY_HOST));
}

/** The ban ladder, as the estate's, which names no hostname. */
export function renderTenantProfiles(): string {
  return tenantBanner(renderProfiles());
}

/** The watch-only list, as the estate's, which names no hostname. */
export function renderTenantSimulation(): string {
  return tenantBanner(renderSimulation());
}

/** See render.comments.md, block 5. */
export function renderTenantStack(
  posture: EdgePosture = TENANT_POSTURE,
  egressAddress: string = ''
): ReadonlyMap<string, string> {
  return new Map<string, string>([
    ['caddy/Caddyfile', renderTenantCaddyfile(posture, MEDIA_SHARDS, egressAddress)],
    ['crowdsec/acquis.d/appsec.yaml', renderTenantAppsecAcquisition(posture)],
    ['crowdsec/acquis.d/caddy.yaml', renderTenantCaddyLogAcquisition()],
    ['crowdsec/appsec-configs/ghost-admin-previews.yaml', renderTenantGhostAdminAppsecConfig()],
    [
      'crowdsec/postoverflows/ghost-admin-api-postoverflow.yaml',
      renderTenantHubAdminProbingPostoverflow(),
    ],
    ['crowdsec/scenarios/http-admin-interface-probing.yaml', renderTenantAdminProbingScenario()],
    ['crowdsec/scenarios/ghost-admin-login-bruteforce.yaml', renderTenantGhostBruteForceScenario()],
    ['crowdsec/scenarios/http-admin-interface-probing.yaml', renderTenantAdminProbingScenario()],
    ['crowdsec/remediation/profiles.yaml', renderTenantProfiles()],
    ['crowdsec/remediation/simulation.yaml', renderTenantSimulation()],
  ]);
}
