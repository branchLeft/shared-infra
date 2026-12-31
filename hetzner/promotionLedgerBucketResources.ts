import * as aws from '@pulumi/aws';
import {
  PROMOTION_LEDGER_BUCKET,
  PROMOTION_LEDGER_PREFIX,
  PROMOTION_LEDGER_READ_CHECK_BODY,
  PROMOTION_LEDGER_READ_CHECK_NAME,
  PromotionLedgerKeys,
  promotionLedgerLifecycleRules,
  renderPromotionLedgerPolicy,
} from './promotionLedgerBucket';

/**
 * The Pulumi resources for the promotion-ledger bucket. Pure policy lives in
 * `promotionLedgerBucket.ts`; this file only wires it to the S3-compatible provider,
 * which is the media stack's (`mediaProvider`: nbg1 Object Storage, path-style, no
 * AWS-only lookups).
 *
 * The ACL is private: anonymous reads come from the policy's one folder-scoped Allow,
 * as the shared media buckets' do, and not from a public ACL, which would also expose
 * a listing. The bucket is versioned, never force-destroyed, and expires nothing but a
 * stranded multipart upload.
 */
export function createPromotionLedgerBucket(
  provider: aws.Provider,
  keys: PromotionLedgerKeys
): aws.s3.Bucket {
  const name = PROMOTION_LEDGER_BUCKET;
  // The rule rides on the bucket, not a separate aws.s3.BucketLifecycleConfiguration: that
  // resource waits for the store to echo x-amz-transition-default-minimum-object-size, which
  // Hetzner does not return, so it never completes and the apply times out (run 52888077747).
  // The bucket's own lifecycle_rule path sends the same rule with no such wait, as the media,
  // release-records and backup-spare buckets already do.
  const bucket = new aws.s3.Bucket(
    name,
    { bucket: name, forceDestroy: false, lifecycleRules: promotionLedgerLifecycleRules() },
    { provider }
  );
  new aws.s3.BucketAcl(`${name}-acl`, { bucket: bucket.id, acl: 'private' }, { provider });

  const versioning = new aws.s3.BucketVersioning(
    `${name}-versioning`,
    { bucket: bucket.id, versioningConfiguration: { status: 'Enabled' } },
    { provider }
  );

  new aws.s3.BucketPolicy(
    `${name}-policy`,
    { bucket: bucket.id, policy: JSON.stringify(renderPromotionLedgerPolicy(name, keys)) },
    { provider, dependsOn: [versioning] }
  );

  // The anonymous probe's 200. Written by this stack's admin key, which the policy lets
  // write; it is the only object the stack puts in the folder.
  new aws.s3.BucketObjectv2(
    `${name}-read-check`,
    {
      bucket: bucket.id,
      key: `${PROMOTION_LEDGER_PREFIX}${PROMOTION_LEDGER_READ_CHECK_NAME}`,
      content: PROMOTION_LEDGER_READ_CHECK_BODY,
      contentType: 'text/plain',
    },
    { provider, dependsOn: [versioning] }
  );

  return bucket;
}
