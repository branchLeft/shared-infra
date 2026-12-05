# Comments moved from `media.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const config = new pulumi.Config('mediaBuckets');`)

```text
Entry point of the `branchleft-hetzner-media` project (`media/Pulumi.yaml`).

Configuration, none of it committed (see `media/Pulumi.yaml`):
- `mediaBuckets:accessKey`, `mediaBuckets:secretKey` (secret): the bucket-admin
  key, from the password manager entry `hetzner object storage / branchleft-storage / bucket-admin`.
- `mediaBuckets:gatewayKey`, `mediaBuckets:readerKey`, `mediaBuckets:erasureKey`,
  `mediaBuckets:adminKey`: each `PROJECT:ACCESS_KEY`, the project's numeric id and
  the key's access key id. Identifiers, not secrets, and the policy carries them.

Excluded from unit coverage like `estate.ts`: it only reads config. The
resources it builds are tested in `mediaBucketResources.test.ts`.
```
