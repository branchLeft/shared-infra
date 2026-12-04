/** The estate's Hetzner projects, as data. See projects.comments.md, block 1. */

export type ProjectName = 'mail' | 'org' | 'tenants' | 'demos' | 'dns' | 'backup' | 'demo-dns';

export interface HetznerProject {
  readonly name: ProjectName;
  /** The name to give the project in the Hetzner Console. */
  readonly consoleName: string;
  readonly marker: string;
  readonly servers: readonly string[];
}

export const MARKER_PREFIX = 'project-marker-';

function project(
  name: ProjectName,
  consoleName: string,
  servers: readonly string[]
): HetznerProject {
  return { name, consoleName, marker: `${MARKER_PREFIX}${name}`, servers };
}

export const PROJECTS: Readonly<Record<ProjectName, HetznerProject>> = {
  mail: project('mail', 'branchLeft mail', ['mx1']),
  // `nextcloud1` and `ops1` are both listed across the rename, so the guard
  // holds on either side of it.
  org: project('org', 'branchLeft estate', ['edge1', 'nextcloud1', 'ops1', 'app1', 'db1']),
  tenants: project('tenants', 'branchLeft tenants', ['edge-t', 'app-t1', 'db-t1']),
  demos: project('demos', 'branchLeft demos', ['demo1']),
  // Holds the branchleft.co.uk DNS zone and no hosts. A stolen token here
  // reaches no data outside DNS, but a Read & Write one can still create
  // billable resources in this project and use up the account-wide server cap.
  dns: project('dns', 'branchLeft dns', []),
  // Backup-only: holds the Hetzner Object Storage backup bucket and no hosts,
  // ever. A bucket's S3 credential is a separate credential type from a Cloud
  // API token (RUNBOOK-new-stack.md "Before you start"), so this project's
  // marker is the only thing a Cloud API token ever proves about it.
  backup: project('backup', 'branchLeft backup', []),
  // The demo domain's own DNS zone, apart from branchleft.co.uk's. Holds no
  // hosts, ever, for the same reason `dns` does not: a stolen token here
  // reaches no data outside that one zone.
  'demo-dns': project('demo-dns', 'branchLeft demo dns', []),
};

export const PROJECT_NAMES = Object.keys(PROJECTS) as ProjectName[];
