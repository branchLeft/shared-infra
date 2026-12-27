# Comments moved from `dnsZone.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface RrsetSpec {`)

```text
The checked-in zone file, validated into the rrsets the Hetzner zone is
built from. Everything here is pure so that it is covered by Vitest; the
program in `dns.ts` only constructs resources from what this returns.
```

## Block 2 (above `export function validateZone(input: unknown): ZoneSpec {`)

```text
Every rule here refuses a zone that would apply cleanly and serve something
other than what the registrar serves today, which is the one outcome the
cutover cannot survive: the API accepts all of these.

A wildcard address record (`*.<parent>`) answers only the names that do not
exist. A record at or below a name under it makes that name exist, so the
wildcard stops answering there, and the zone is refused unless the name holds
an address record of its own. Underscore labels and `*` are service names and
are not held to this.
```

## Block 3 (above `export function rrsetResourceName(`)

```text
One stable resource name per rrset. It is part of the URN, so it must not
change when anything but the owner and type does -- a value edit is then an
update in place, never a delete-and-create that briefly serves nothing.

`prefix` keeps a second zone's names apart from the first's. The first
zone passes none, because its names are already live: adding a prefix there
would rename every URN, which Pulumi reads as delete-and-create of every
live record, mail included.
```

## Block 4 (above `export interface ZoneFile {`)

```text
Every zone this stack manages, one checked-in zone file each, built by the
same code in `dns.ts`. `zoneResource` and `rrsetPrefix` are URN parts: the
first entry's are frozen at what is already applied, and a test pins them.
```

## Block 5 (above `const DNS_PROJECT_FIX =`)

```text
Fixed instructions for the `dns` project's own-marker check, below.
`projectGuard.ts` prints this after its own message rather than deriving a
per-project command, since only the caller knows the runbook to point at.
```

## Block 6 (above `export function assertDnsOnlyProject(`)

```text
Throws unless the token addresses the `dns` project, proven by its own
marker firewall (`project-marker-dns`) rather than only the absence of
servers.

The zone lives in a project of its own because a Hetzner token has full
power over its project: a DNS-only project bounds a leaked token to DNS.
A servers-only check rules in the *shape* dns is meant to have, but every
other zero-server project (tenants and demos before their first apply,
backup, demo-dns) has that same shape — a token minted for any of them
would pass a servers-only check identically to the dns project's own
token, and a preview run against the wrong empty project plans a clean
create of the whole zone *there*, every record succeeding. Requiring the
project's own marker (`projectGuard.ts`'s `assertProject` with
`requireOwnMarker: true`) is what tells two empty projects apart. The
message names no server: a preview's output gets pasted into issues, and
a project's inventory does not belong there.
```

## Block 7 (above `// See dnsZone.comments.md, block 7: false until the import has landed.`)

```text
The demo zone was made by hand in the Hetzner Console, so it is imported, not
created: Pulumi refuses an import whose declared inputs differ from what the
zone holds, which is what keeps the first plan to imports only and the live
records untouched. The Console leaves Hetzner's own delete protection off, so
the import must declare it off; turning it on is a second, ordinary update
once the import has landed. Pulumi's own `protect` is on from the start.
```
