# Comments moved from `webhookDns.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `function webhookDnsProblems(registry: EdgeSite[], all: ZoneData[]): s...`)

```text
Everything wrong with the hostnames of every inbound-webhook site: a name
that is not a real hostname, one outside the managed zones, no address
record for it, one that points anywhere but the edge, or one the zone
comparison would never probe. An unnamed entry has none and so has no
problem: it serves nothing.
```
