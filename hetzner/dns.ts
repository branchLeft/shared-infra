import * as fs from 'node:fs';
import * as path from 'node:path';

import * as hcloud from '@pulumi/hcloud';
import * as pulumi from '@pulumi/pulumi';

import {
  demoDnsToken,
  rrsetImportId,
  rrsetResourceName,
  validateZone,
  verifyDemoDnsProject,
  verifyDnsOnlyProject,
  zoneImportId,
  ZONE_FILES,
} from './dnsZone';

/** See dns.comments.md, block 1. */

export const dnsOnlyProjectVerified = verifyDnsOnlyProject();

/** See dns.comments.md, block 6. */
const usesDemoProject = ZONE_FILES.some((zoneFile) => zoneFile.project === 'demo-dns');
const demoProvider = usesDemoProject
  ? new hcloud.Provider('demo-dns', { token: pulumi.secret(demoDnsToken(process.env)) })
  : undefined;
export const demoDnsProjectVerified = demoProvider ? verifyDemoDnsProject(demoProvider) : undefined;

/** See dns.comments.md, block 2. */
function buildZone(zoneFile: (typeof ZONE_FILES)[number]) {
  const spec = validateZone(
    JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', zoneFile.file), 'utf8'))
  );
  const demo = zoneFile.project === 'demo-dns';
  const verified = demo ? demoDnsProjectVerified : dnsOnlyProjectVerified;
  const provider = demo ? demoProvider : undefined;
  if (!verified) throw new Error(`${spec.zone}: no project guard is built for its project`);

  /** See dns.comments.md, block 3. */
  const verifiedZoneName = verified.apply(() => spec.zone);

  /** See dns.comments.md, block 4. */
  const zone = new hcloud.Zone(
    zoneFile.zoneResource,
    {
      name: verifiedZoneName,
      mode: 'primary',
      ttl: 3600,
      deleteProtection: zoneFile.deleteProtection ?? true,
      labels: zoneFile.adopt ? undefined : { managedBy: 'pulumi', repo: 'shared-infra' },
    },
    {
      protect: true,
      provider,
      import: zoneFile.adopt ? zoneImportId(spec.zone) : undefined,
    }
  );

  const rrsets = spec.rrsets.map(
    (rrset) =>
      new hcloud.ZoneRrset(
        rrsetResourceName(rrset, zoneFile.rrsetPrefix),
        {
          zone: zone.name,
          name: rrset.name,
          type: rrset.type,
          ttl: rrset.ttl,
          records: rrset.values.map((value) => ({ value })),
        },
        {
          provider,
          // Listed as new: created, and protected so it is never replaced or deleted. Otherwise imported
          // from the Console, where a record that does not exist stops the apply.
          import: zoneFile.adopt && !rrset.new ? rrsetImportId(spec.zone, rrset) : undefined,
          protect: rrset.new === true,
        }
      )
  );

  return { name: spec.zone, project: zoneFile.project ?? 'dns', zone, rrsets };
}

export const zones = ZONE_FILES.map(buildZone);

/** See dns.comments.md, block 5. */
export const authoritativeNameservers = zones[0].zone.authoritativeNameservers;
export const authoritativeNameserversByZone = Object.fromEntries(
  zones.map((built) => [built.name, built.zone.authoritativeNameservers])
);
