# Comment narrative for `acme_hijack.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-20)

```text
Find zone records that would hijack a DNS-01 challenge.

A certificate authority proves control of a name by reading a TXT record at
_acme-challenge.<name>. A record in the zone that redirects, delegates or
answers that name takes the lookup away from the zone owner. Three shapes do
it, and this checker reads the zone file for each:

- cname: a CNAME at _acme-challenge or _acme-challenge.<anything>. The CA
  follows the CNAME to a target the zone owner does not control.
- delegation: an NS record at any name below the apex. It hands that name
  and everything under it to another set of servers, challenge included.
- wildcard: a * or *.<name> record that answers _acme-challenge.<name> when
  the zone holds no record at that name, so the CA reads a value it did not
  write.

It reads zone.json only and makes no network call. A CNAME at a label other
than the first (foo._acme-challenge) is not a challenge name and is not
reported. A TXT at a challenge name is how DNS-01 works and is not reported.
```
