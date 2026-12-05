# Comment narrative for `test_mta_sts.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Checks that the MTA-STS policy and the TLS-RPT record agree with the zone.

The policy file is served byte for byte at
https://mta-sts.branchleft.co.uk/.well-known/mta-sts.txt. The records live in
hetzner/dns/zone.json, the file every DNS change is made in.

The _mta-sts TXT record is deliberately absent from the zone in this change.
It publishes the policy id, and must only land together with the host that
serves the policy: a declared id with no host is the unsafe state. The
follow-up that adds the record also adds the host record, and the gate test
below enforces that pairing.
```
