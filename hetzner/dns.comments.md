# Comments moved from `dns.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const dnsOnlyProjectVerified = verifyDnsOnlyProject();`)

```text
The zones at Hetzner DNS -- branchleft.co.uk and publicpress.co.uk -- each
built record for record from its file in `dns/` (`ZONE_FILES`). The
registrar stays the registrar; which provider actually answers is decided
by the NS records there, which this program never touches. Until they are
switched, applying this changes what nothing asks.
```

## Block 2 (above `function buildZone(zoneFile: (typeof ZONE_FILES)[number]) {`)

```text
One zone and its rrsets from one zone file. Every zone goes through this
one function, with the one guard, so a second zone cannot be built any
differently from the first.
```

## Block 3 (above `const verifiedZoneName = dnsOnlyProjectVerified.apply(() => spec.zone);`)

```text
The zone's own name, threaded through the guard rather than passed as a
literal. A sibling output the program never reads is not a gate: nothing
stops the engine registering the zone while the guard's invokes are still
in flight, or after they have failed. Deriving an actual create-time input
from `dnsOnlyProjectVerified` means the SDK's own input serialisation --
which every resource registration waits on before it calls the engine --
is what refuses to register the zone at all once the guard rejects. Every
`ZoneRrset` below takes `zone: zone.name` as input, so the same rejection
reaches them without repeating it.
```

## Block 4 (above `const zone = new hcloud.Zone(`)

```text
`protect` and the provider's own delete protection both, because they
guard different hands: Pulumi's stops this program, Hetzner's stops the
console and every other token-holder. Deleting the zone deletes every
record in it at once. The rrsets are deliberately not children of it:
`protect` is inherited from a parent, and a protected rrset could never be
corrected by removing it from the zone file.
```

## Block 5 (above `export const authoritativeNameservers = zones[0].zone.authoritativeNa...`)

```text
What the registrar's NS records must name at each cutover, read from the
API rather than copied. `authoritativeNameservers` stays the first zone's,
as before; the map names every zone.
```

## Block 6 (above `const usesDemoProject = ZONE_FILES.some((zoneFile) => zoneFile.project === 'demo-dns');`)

```text
The demo domain's zone lives in the `demo-dns` Hetzner project, which a
token for the stack's own `dns` project cannot reach, so it is built through
an explicit provider holding that project's token (`HCLOUD_TOKEN_DEMO_DNS`).
The provider is built only when a zone file names the project, and a missing
token stops the whole program rather than falling back to the default
provider: a fallback would plan the zone's creation inside the wrong project.
The project guard for it reads the project through that same provider, so it
checks the token the zone will actually be built with.
```
