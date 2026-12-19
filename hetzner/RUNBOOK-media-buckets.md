# RUNBOOK: the three shared media buckets

Stack `branchleft-hetzner-media` (`hetzner/media/Pulumi.yaml`, program `hetzner/media.ts`).
Creates `branchleft-shared-media-1`, `-2` and `-3` in `nbg1` with versioning, the
lifecycle rule, a private ACL and the access policy from `hetzner/mediaBuckets.ts`.
Design: `ghost-platform-docs/21-storage-decision.md`, decision 1. Issue: branchLeft/workspace#1772.

## Who runs `pulumi up`

CI does, from the `hetzner-media-plan` and `hetzner-media-apply` jobs in
`.github/workflows/ci.yml`, a copy of the release-records pair. A merge that touches the
stack's inputs plans it; the apply waits in `production` for the owner's approval, and
the plan's preview is read before that approval. Nobody runs `pulumi up` by hand.

Until the owner's values below are set, the `hetzner-media-values` job skips the plan
and the apply with a notice in the job summary, and main stays green.

Hetzner has no API for projects or S3 keys, so the owner makes those in the Console.
Do not set the values before the keys exist.

## Before the first apply

1. The owner has made the six Console projects and keys (ghost-platform-docs page 21,
   "One Hetzner project per storage key"). Only `branchLeft storage` (`bucket-admin`) and
   the three keys this stack names are needed here: the gateway, the reader and the erasure
   key. The tenant-state and estate-state keys are not part of this stack.
2. Each key's Hetzner project id and access key id are known to the operator.
3. Stack init follows `RUNBOOK-new-stack.md`. Pulumi's passphrase provider and the salt
   come from there, not from this file.

## Config (set by CI from the owner's values, never committed)

The workflow writes these with `pulumi config set` on the runner. Nobody sets them by hand.

    mediaBuckets:accessKey    # secret; the bucket-admin access key id, the part of MEDIA_BUCKET_ADMIN_KEY after its colon
    mediaBuckets:secretKey    # secret; the bucket-admin secret, from the secret MEDIA_BUCKET_ADMIN_SECRET_ACCESS_KEY
    mediaBuckets:adminKey     # 'PROJECT:ACCESS_KEY' from the variable MEDIA_BUCKET_ADMIN_KEY (bucket-admin principal)
    mediaBuckets:gatewayKey   # 'PROJECT:ACCESS_KEY' from the variable MEDIA_GATEWAY_KEY (gateway-upstream)
    mediaBuckets:readerKey    # 'PROJECT:ACCESS_KEY' from the variable MEDIA_READER_KEY (media-reader)
    mediaBuckets:erasureKey   # 'PROJECT:ACCESS_KEY' from the variable MEDIA_ERASURE_KEY (media-erasure)

The owner's values, by name: the secrets `PULUMI_PASSPHRASE_HETZNER_MEDIA` and
`MEDIA_BUCKET_ADMIN_SECRET_ACCESS_KEY`; the variables above; and the environment
`media-plan` (main only, no reviewer). The state backend's `HETZNER_S3_ACCESS_KEY_ID` and
`HETZNER_S3_SECRET_ACCESS_KEY` are the repository's existing secrets.

The bucket-admin secret and access key id come from the password manager entry
`hetzner object storage / branchleft-storage / bucket-admin`. Each `PROJECT:ACCESS_KEY`
is the numeric project id and the key's access key id, with one colon between.

The four `PROJECT:ACCESS_KEY` values are identifiers, not secrets; they still stay out of
the repository because they name every principal the policy admits.

## Apply

    # Not run by hand: CI runs this (see "Who runs pulumi up" above).
    pulumi preview
    pulumi up

Read the preview first. Three buckets, three versioning, three lifecycle, three policy
and three ACL resources, and no delete. `forceDestroy` is false on every bucket, so a
bucket that holds objects is never removed by an apply.

## Read-back proof

The apply is not proof. Read each bucket back from Hetzner, with the bucket-admin key, and
check it against the stack:

    aws --endpoint-url https://nbg1.your-objectstorage.com s3api get-bucket-versioning --bucket BUCKET
    aws --endpoint-url https://nbg1.your-objectstorage.com s3api get-bucket-lifecycle-configuration --bucket BUCKET
    aws --endpoint-url https://nbg1.your-objectstorage.com s3api get-bucket-policy --bucket BUCKET --output text

Versioning reads `Enabled`; the lifecycle reads 30 noncurrent days and 7 days for an
incomplete upload; the policy equals `renderMediaPolicy(BUCKET, keys)`. Hetzner can store
something other than what was sent, so the comparison is against the read-back, not the
request.

Then, unauthenticated, an anonymous list of each bucket must be refused. The gateway key
must write and must not delete. The reader key must list and read, and must not write.
These probes are the `Done when` of workspace#1772 and are recorded on that issue.

## If the read-back differs

Stop. Do not re-apply over it. Record the read-back on the issue, and fix the program
through a pull request, not by hand in the Console.
