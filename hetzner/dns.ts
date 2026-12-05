import * as fs from 'node:fs';
import * as path from 'node:path';

import * as hcloud from '@pulumi/hcloud';

import { rrsetResourceName, validateZone, verifyDnsOnlyProject, ZONE_FILES } from './dnsZone';

/** See dns.comments.md, block 1. */

export const dnsOnlyProjectVerified = verifyDnsOnlyProject();

/** See dns.comments.md, block 2. */
function buildZone(zoneFile: (typeof ZONE_FILES)[number]) {
  const spec = validateZone(
    JSON.parse(fs.readFileSync(path.join(__dirname, 'dns', zoneFile.file), 'utf8'))
  );

  /** See dns.comments.md, block 3. */
  const verifiedZoneName = dnsOnlyProjectVerified.apply(() => spec.zone);

  /** See dns.comments.md, block 4. */
  const zone = new hcloud.Zone(
    zoneFile.zoneResource,
    {
      name: verifiedZoneName,
      mode: 'primary',
      ttl: 3600,
      deleteProtection: true,
      labels: { managedBy: 'pulumi', repo: 'shared-infra' },
    },
    { protect: true }
  );

  const rrsets = spec.rrsets.map(
    (rrset) =>
      new hcloud.ZoneRrset(rrsetResourceName(rrset, zoneFile.rrsetPrefix), {
        zone: zone.name,
        name: rrset.name,
        type: rrset.type,
        ttl: rrset.ttl,
        records: rrset.values.map((value) => ({ value })),
      })
  );

  return { name: spec.zone, zone, rrsets };
}

export const zones = ZONE_FILES.map(buildZone);

/** See dns.comments.md, block 5. */
export const authoritativeNameservers = zones[0].zone.authoritativeNameservers;
export const authoritativeNameserversByZone = Object.fromEntries(
  zones.map((built) => [built.name, built.zone.authoritativeNameservers])
);
