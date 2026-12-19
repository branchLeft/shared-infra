# Comments moved from `releaseRecordsBucketResources.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export function createReleaseRecordsBucket(`)

```text
The Pulumi resources for the release-records bucket. Pure policy lives in
`releaseRecordsBucket.ts`; this file only wires it to the S3-compatible provider,
which is the media stack's (`mediaProvider`: nbg1 Object Storage, path-style, no
AWS-only lookups).

The bucket is private, versioned, never force-destroyed, and expires nothing but a
stranded multipart upload.
```
