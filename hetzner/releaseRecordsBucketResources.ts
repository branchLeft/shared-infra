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

// ---- The backup enrolment's spare store (branchLeft/workspace#1803). It is made by this stack, from
// this file, so the stack's change filter already covers it and no further file joins its import graph.
/**
 * The spare store for the backup enrolment (branchLeft/workspace#1803): one bucket that holds each
 * tenant's identity, encrypted to the estate's wrapping key. It is ours, declared here, and its
 * name is committed in ansible/roles/tenant_backup_enrol/defaults/main.yml.
 *
 * Versioned, private, and never expired by age: a noncurrent version is a tenant's only copy of
 * its spare key until the enrolment says otherwise, so no rule here removes one. The one rule is
 * the clean-up of multipart uploads that were never finished.
 *
 * The rule is on the bucket itself, through the bucket's own lifecycle argument, not in a separate
 * lifecycle resource (branchLeft/shared-infra#1665: the separate resource waits for a header the
 * store never returns, so the apply can hang).
 */
export const BACKUP_SPARE_BUCKET = 'branchleft-backup-spare';
export const BACKUP_SPARE_LIFECYCLE_RULE_ID = 'multipart-cleanup';
export const BACKUP_SPARE_INCOMPLETE_UPLOAD_DAYS = 7;

/** The bucket's lifecycle rules. Only the clean-up of unfinished uploads: no expiry, no noncurrent-version removal. */
export function backupSpareLifecycleRules() {
  return [
    {
      id: BACKUP_SPARE_LIFECYCLE_RULE_ID,
      enabled: true,
      abortIncompleteMultipartUpload: { daysAfterInitiation: BACKUP_SPARE_INCOMPLETE_UPLOAD_DAYS },
    },
  ];
}

/**
 * Creates the spare bucket: private, versioned, protected from deletion by Pulumi, with its
 * lifecycle rule on the bucket. Versioning and the ACL stay separate resources, as the other buckets
 * in this repository do it.
 */
export function createBackupSpareBucket(provider: aws.Provider): aws.s3.Bucket {
  const name = BACKUP_SPARE_BUCKET;
  const bucket = new aws.s3.Bucket(
    name,
    {
      bucket: name,
      forceDestroy: false,
      lifecycleRules: backupSpareLifecycleRules(),
    },
    { provider, protect: true }
  );
  new aws.s3.BucketAcl(`${name}-acl`, { bucket: bucket.id, acl: 'private' }, { provider });
  new aws.s3.BucketVersioning(
    `${name}-versioning`,
    { bucket: bucket.id, versioningConfiguration: { status: 'Enabled' } },
    { provider }
  );
  return bucket;
}
