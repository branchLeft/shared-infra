# Comments moved from `dns.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const zoneFiles = ZONE_FILES.map((zoneFile) => ({`)

```text
`dns.ts` under Pulumi's mock runtime: the program as it resolves, which a
test of `dnsZone.ts` alone cannot see -- the resource options, and that
every rrset in each zone file becomes exactly one resource with its values
intact. The mock answers `hcloud:index/getServers:getServers` with an empty
project and `hcloud:index/getFirewalls:getFirewalls` with the dns
project's own marker, which is the only project the program accepts --
see `dnsZone.ts`'s `assertDnsOnlyProject`.
```
