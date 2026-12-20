import * as aws from '@pulumi/aws';
import * as pulumi from '@pulumi/pulumi';
import {
  MEDIA_ENDPOINT,
  MEDIA_LOCATION,
  MediaKeys,
  SCRATCH_PROBE_BUCKET_NAME,
  SHARED_BUCKET_NAMES,
  mediaLifecycleRules,
  renderMediaPolicy,
} from './mediaBuckets';

/** See mediaBucketResources.comments.md, block 1. */
export function mediaProvider(
  name: string,
  credentials: { accessKey: pulumi.Input<string>; secretKey: pulumi.Input<string> }
): aws.Provider {
  return new aws.Provider(name, {
    region: MEDIA_LOCATION,
    accessKey: credentials.accessKey,
    secretKey: credentials.secretKey,
    endpoints: [{ s3: MEDIA_ENDPOINT }],
    skipCredentialsValidation: true,
    skipRequestingAccountId: true,
    skipRegionValidation: true,
    skipMetadataApiCheck: true,
    s3UsePathStyle: true,
  });
}

/**
 * One bucket per name, each with versioning, lifecycle, private ACL and the policy.
 * `forceDestroy` stays false: a bucket with objects in it is never deleted by an apply.
 */
export function createMediaBuckets(provider: aws.Provider, keys: MediaKeys): aws.s3.Bucket[] {
  return SHARED_BUCKET_NAMES.map((bucketName) => {
    const bucket = new aws.s3.Bucket(
      bucketName,
      { bucket: bucketName, forceDestroy: false },
      { provider }
    );
    new aws.s3.BucketAcl(`${bucketName}-acl`, { bucket: bucket.id, acl: 'private' }, { provider });

    const versioning = new aws.s3.BucketVersioning(
      `${bucketName}-versioning`,
      { bucket: bucket.id, versioningConfiguration: { status: 'Enabled' } },
      { provider }
    );

    // Lifecycle noncurrent-version expiry needs versioning to be on first.
    new aws.s3.BucketLifecycleConfiguration(
      `${bucketName}-lifecycle`,
      { bucket: bucket.id, rules: mediaLifecycleRules() },
      { provider, dependsOn: [versioning] }
    );

    new aws.s3.BucketPolicy(
      `${bucketName}-policy`,
      { bucket: bucket.id, policy: JSON.stringify(renderMediaPolicy(bucketName, keys)) },
      { provider, dependsOn: [versioning] }
    );

    return bucket;
  });
}

/** The throwaway probe bucket. See mediaBuckets.ts, SCRATCH_PROBE_BUCKET_NAME. */
export function createScratchProbeBucket(provider: aws.Provider): aws.s3.Bucket {
  return new aws.s3.Bucket(
    'scratch-probe-throwaway',
    { bucket: SCRATCH_PROBE_BUCKET_NAME, forceDestroy: false },
    { provider }
  );
}
