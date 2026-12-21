import * as aws from '@pulumi/aws';
import {
  RELEASE_RECORDS_BUCKET,
  ReleaseRecordKeys,
  releaseRecordsLifecycleRules,
  renderReleaseRecordsPolicy,
} from './releaseRecordsBucket';

/** See releaseRecordsBucketResources.comments.md, block 1. */
export function createReleaseRecordsBucket(
  provider: aws.Provider,
  keys: ReleaseRecordKeys
): aws.s3.Bucket {
  const name = RELEASE_RECORDS_BUCKET;
  // The rule rides on the bucket: the separate aws.s3.BucketLifecycleConfiguration waits until
  // the store echoes the x-amz-transition-default-minimum-object-size header back, which Hetzner
  // does not do, so it never completes (@pulumi/aws 7.55.0, terraform-provider-aws v6.73.0,
  // bucket_lifecycle_configuration.go waitLifecycleConfigEquals). The bucket's own lifecycle_rule
  // path (bucket.go, resourceBucketUpdate) sends the same rules with no such wait. Deprecated
  // upstream in favour of the separate resource: revisit when the pinned provider drops it.
  const bucket = new aws.s3.Bucket(
    name,
    { bucket: name, forceDestroy: false, lifecycleRules: releaseRecordsLifecycleRules() },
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
    { bucket: bucket.id, policy: JSON.stringify(renderReleaseRecordsPolicy(name, keys)) },
    { provider, dependsOn: [versioning] }
  );

  return bucket;
}
