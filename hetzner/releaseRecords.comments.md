# Comments moved from `releaseRecords.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const config = new pulumi.Config('releaseRecords');`)

```text
Entry point of the `branchleft-hetzner-release-records` project
(`release-records/Pulumi.yaml`).

Configuration, none of it committed (see `release-records/Pulumi.yaml`):
- `releaseRecords:accessKey`, `releaseRecords:secretKey` (secret): the bucket-admin
  key, from the password manager entry `hetzner object storage / branchleft-storage / bucket-admin`.
- `releaseRecords:writerKey`, `releaseRecords:readerKey`, `releaseRecords:adminKey`:
  each `PROJECT:ACCESS_KEY`, the project's numeric id and the key's access key id.
  Identifiers, not secrets, and the policy carries them.

Excluded from unit coverage like `media.ts`: it only reads config. The resources it
builds are tested in `releaseRecordsBucketResources.test.ts`.
```
