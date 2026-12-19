import * as hcloud from '@pulumi/hcloud';
import * as pulumi from '@pulumi/pulumi';

import { PROJECT_NAMES, PROJECTS, type ProjectName } from './projects';

/** See projectGuard.comments.md, block 1. */

export interface ProjectView {
  readonly servers: readonly string[];
  /** `undefined` when the caller did not read firewalls at all. */
  readonly firewalls?: readonly string[];
}

export interface Sighting {
  readonly project: ProjectName;
  readonly name: string;
}

/** See projectGuard.comments.md, block 2. */
export function foreignSightings(expected: ProjectName, view: ProjectView): Sighting[] {
  const servers = new Set(view.servers);
  const firewalls = new Set(view.firewalls ?? []);
  const found: Sighting[] = [];
  for (const name of PROJECT_NAMES) {
    if (name === expected) {
      continue;
    }
    const other = PROJECTS[name];
    for (const server of other.servers) {
      if (servers.has(server)) {
        found.push({ project: name, name: server });
      }
    }
    if (firewalls.has(other.marker)) {
      found.push({ project: name, name: other.marker });
    }
  }
  return found;
}

/** The mail-project servers visible to whichever token is in use. */
export function mailProjectServersIn(serverNames: readonly string[]): string[] {
  return foreignSightings('org', { servers: serverNames })
    .filter((sighting) => sighting.project === 'mail')
    .map((sighting) => sighting.name);
}

/** See projectGuard.comments.md, block 3. */
export function assertProject(
  expected: ProjectName,
  view: ProjectView,
  options: { requireOwnMarker: boolean; fix: string }
): void {
  const foreign = foreignSightings(expected, view);
  if (foreign.length > 0) {
    const owners = [...new Set(foreign.map((sighting) => sighting.project))].join(', ');
    throw new Error(
      `the hcloud token addresses the ${owners} project, not the ${expected} project — ` +
        `it can see ${foreign.map((sighting) => sighting.name).join(', ')}. ` +
        `Applying with it would create ${expected} resources in the wrong project. ` +
        `${options.fix} and re-run; see hetzner/README.md, "Seven projects, and why the boundary matters".`
    );
  }
  if (!options.requireOwnMarker) {
    return;
  }
  const marker = PROJECTS[expected].marker;
  if (view.firewalls === undefined) {
    throw new Error(`the ${expected} project guard needs the firewall list and was not given one`);
  }
  if (!view.firewalls.includes(marker)) {
    throw new Error(
      `the hcloud token cannot see the firewall ${marker}, so nothing shows it addresses the ` +
        `${expected} project. Either the token belongs to another project or the marker was never ` +
        `created — RUNBOOK-seven-projects.md creates it. ${options.fix} and re-run.`
    );
  }
}

/** The existing estate stacks' check: servers only, no marker required. */
export function assertEstateProject(serverNames: readonly string[]): void {
  assertProject(
    'org',
    { servers: serverNames },
    {
      requireOwnMarker: false,
      fix: "Set the estate project's token with `pulumi config set --secret hcloud:token`",
    }
  );
}

/** See projectGuard.comments.md, block 4. */
export function checkServersResult(result: { servers: { name: string }[] }): boolean {
  assertEstateProject(result.servers.map((server) => server.name));
  return true;
}

export function checkProjectResults(
  expected: ProjectName,
  servers: { servers: { name: string }[] },
  firewalls: { firewalls: { name: string }[] },
  fix: string
): boolean {
  assertProject(
    expected,
    {
      servers: servers.servers.map((server) => server.name),
      firewalls: firewalls.firewalls.map((firewall) => firewall.name),
    },
    { requireOwnMarker: true, fix }
  );
  return true;
}

/** See projectGuard.comments.md, block 5. */
export function verifyEstateProject(): pulumi.Output<boolean> {
  return pulumi.output(hcloud.getServers()).apply(checkServersResult);
}
