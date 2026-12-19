# Comments moved from `mediaBucketResources.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export function mediaProvider(`)

```text
The Pulumi resources for the three shared media buckets. Pure policy lives in
`mediaBuckets.ts`; this file only wires it to the S3-compatible provider.

Hetzner Object Storage is S3-compatible, not AWS, so the provider skips every
AWS-only lookup: credential validation, account id, region validation and the
instance metadata probe. Path-style addressing, because the endpoint's wildcard
certificate covers one label only.
```
