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
  const bucket = new aws.s3.Bucket(name, { bucket: name, forceDestroy: false }, { provider });
  new aws.s3.BucketAcl(`${name}-acl`, { bucket: bucket.id, acl: 'private' }, { provider });

  const versioning = new aws.s3.BucketVersioning(
    `${name}-versioning`,
    { bucket: bucket.id, versioningConfiguration: { status: 'Enabled' } },
    { provider }
  );

  new aws.s3.BucketLifecycleConfiguration(
    `${name}-lifecycle`,
    { bucket: bucket.id, rules: releaseRecordsLifecycleRules() },
    { provider, dependsOn: [versioning] }
  );

  new aws.s3.BucketPolicy(
    `${name}-policy`,
    { bucket: bucket.id, policy: JSON.stringify(renderReleaseRecordsPolicy(name, keys)) },
    { provider, dependsOn: [versioning] }
  );

  return bucket;
}
