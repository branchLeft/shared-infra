# Comments moved from `dnsZone.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const BRANCHLEFT_RESOURCE_NAMES = [`)

```text
The resource name is part of each rrset's URN, in zone.json's order. The
names listed here are already applied for branchleft.co.uk: a change to any
one is a delete-and-create of a live record, mail included, so those are
literal and any drift fails. The three `_acme-challenge` CNAMEs and
`_domainconnect-cname` were removed from zone.json (workspace#1289), so they
are not listed.
`_smtp._tls-txt` is the TLS-RPT record added by a later change: it is a
create when the zone is applied, not a rename of anything live.
```

## Block 2 (above `const PUBLICPRESS_CARRIED: RrsetSpec[] = [`)

```text
Every record the IONOS zone holds, as the cutover must carry it: written out
here from the IONOS dig transcript (`captures/publicpress.co.uk.ionos-dig.txt`),
not read back from the zone file, so a record dropped from the file fails
here. The zone must hold these and nothing else.
```
