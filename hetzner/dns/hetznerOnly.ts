import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The zone files whose `hetzner_only` list may name a hostname the registrar does not serve yet. */
export const HETZNER_ONLY_ZONE_FILES: readonly string[] = [
  'zone.json',
  'publicpress.co.uk.json',
  'trypublicpress.co.uk.json',
];

interface HetznerOnlyEntry {
  name: string;
  type: string;
}

interface ZoneDocument {
  zone: string;
  hetzner_only?: HetznerOnlyEntry[];
}

/** The fully qualified names a zone document declares for Hetzner only, A records only. */
export function hetznerOnlyNames(doc: ZoneDocument): string[] {
  return (doc.hetzner_only ?? [])
    .filter((entry) => entry.type === 'A')
    .map((entry) => (entry.name === '@' ? doc.zone : `${entry.name}.${doc.zone}`));
}

/** Every hostname whose A record is declared for Hetzner only, so the registrar's name servers do not answer it. */
export function unservedHostnames(dnsDir: string = join(__dirname)): Set<string> {
  const names = HETZNER_ONLY_ZONE_FILES.flatMap((file) => {
    const doc = JSON.parse(readFileSync(join(dnsDir, file), 'utf8')) as ZoneDocument;
    return hetznerOnlyNames(doc);
  });
  return new Set(names);
}
