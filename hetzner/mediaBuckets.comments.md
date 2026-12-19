# Comments moved from `mediaBuckets.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const SHARED_BUCKET_NAMES = [`)

```text
The estate's three shared media buckets, as data and as pure policy.

The design is `ghost-platform-docs/21-storage-decision.md`, decision 1 ("Buckets")
and "One Hetzner project per storage key". The access policy here is the same
statement set as `ghost-platform/infra/provisioning/scripts/render-shared-media-buckets.py`,
the renderer that prints it today; this module is its Pulumi-side twin and must
stay statement-for-statement equal to it. Nothing in this file talks to Hetzner.

Why there is no `Principal: *` write or delete anywhere: the buckets are public
for reads only (`GetObject`, `GetObjectVersion`, by unsigned URL). Every other
right is named to one key, and the key is alone in its own Hetzner project,
because object ownership is by project and a bucket policy cannot tell two keys
of one project apart.
```

## Block 2 (above `export const CONFIGURATION_ACTIONS = [`)

```text
Bucket configuration actions the parser accepts, minus the listing reads
(`LISTING_ACTIONS` handles those). Mirrors `BUCKET_CONFIGURATION_ACTIONS` in
`ghost-platform/infra/provisioning/scripts/bucketpolicy.py`. Every name here is
one the engine's parser knows: one unknown name rejects the whole document.
```
