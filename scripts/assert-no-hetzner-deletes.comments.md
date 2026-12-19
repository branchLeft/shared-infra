# Comment narrative for `assert-no-hetzner-deletes.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-21)

```text
Fail if a `pulumi preview --json` plan would destroy a Hetzner resource.

Run as a preflight inside a CI deploy job, against the same stack state
`pulumi up` is about to act on. One script serves all four Hetzner stacks
(mail, hetzner-network, hetzner-estate, hetzner-dns).

Usage:
    assert-no-hetzner-deletes.py <preview-json-file>
    assert-no-hetzner-deletes.py --self-test
    assert-no-hetzner-deletes.py --verify-coverage <program-dir>

Exit status 0 if clean, 1 if a protected resource would be destroyed (or if
any input could not be read or understood), 2 on usage error.

Protection is by resource type, not by logical id, so a component's children
are covered too. NetworkRoute and ZoneRrset are deliberately unprotected.
Two limits: preview compares to Pulumi state, never to live Hetzner; and a
resource that migrates out of a program dir leaves the coverage map stale.
Narrative and reasons: scripts/assert-no-hetzner-deletes.md.
```

## Block 2 (above `"aws:s3/bucket:Bucket",`)

```text
The release-records bucket. Deleting or replacing
it drops every signed release record the ring controller reads, and a
versioning resource that is destroyed suspends versioning, so an overwritten
record would no longer keep its history. `forceDestroy` is false, which
protects a bucket that holds objects but not an empty one.
```
