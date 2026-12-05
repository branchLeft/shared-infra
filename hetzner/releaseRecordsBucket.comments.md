# Comments moved from `releaseRecordsBucket.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `import {`)

```text
The release-records bucket, as data and as pure policy. Nothing in this file
talks to Hetzner.

What lives here: one signed release record per accepted release, written by the
release workflow in `ghost-platform` (`release-record.yml`) and read by the ring
controller on ops1. The record format, the signature and the reader are
`ghost-platform/services/release-record/`. This bucket holds nothing else and
nothing secret: a record is signed, not sealed.

Three principals, each alone in a Hetzner project of its own (object ownership
is by project, and a bucket policy cannot tell two keys of one project apart;
see `mediaBuckets.ts` and page 21 of the design docs):
- the writer, the key GitHub holds: `PutObject` under `release-records/v1/` and
  nothing else. It cannot read, list, overwrite-by-delete or reconfigure.
- the reader, the key the ring controller will hold: read and list.
- the operator (the bucket-admin key): configuration and deletion.

`renderReleaseRecordsPolicy` runs `assertWriterWriteOnly` on what it renders, so a
statement that widens the writer's key fails at render time, not in production.
```

## Block 2 (above `export const RELEASE_RECORDS_PREFIX = 'release-records/v1/';`)

```text
The one folder the writer's key may write to. It must equal `RECORD_PREFIX` in
`ghost-platform/services/release-record/src/record.ts`, which names the records'
objects; the runbook's probe writes a record's name and then another name.
```

## Block 3 (above `export function assertWriterWriteOnly(`)

```text
Refuses a policy in which the writer's key can do anything but put objects under the
records folder, in which anyone anonymous is admitted, or in which the reader can
write or delete. Returns the policy so it can wrap a render.
```

## Block 4 (above `export function releaseRecordsLifecycleRules() {`)

```text
The lifecycle rules the bucket carries. Records are never expired and no version is
expired: an overwritten record stays in the version history. Only a stranded
multipart upload is cleaned up.
```
