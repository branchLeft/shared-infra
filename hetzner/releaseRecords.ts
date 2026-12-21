import * as pulumi from '@pulumi/pulumi';
import { mediaProvider } from './mediaBucketResources';
import { RELEASE_RECORDS_PREFIX, makeReleaseRecordKeys } from './releaseRecordsBucket';
import { createReleaseRecordsBucket } from './releaseRecordsBucketResources';
import { createBackupSpareBucket } from './backupSpareBucket';

/** See releaseRecords.comments.md, block 1. */
const config = new pulumi.Config('releaseRecords');

const provider = mediaProvider('hetzner-object-storage', {
  accessKey: config.requireSecret('accessKey'),
  secretKey: config.requireSecret('secretKey'),
});

const keys = makeReleaseRecordKeys({
  writer: config.require('writerKey'),
  reader: config.require('readerKey'),
  admin: config.require('adminKey'),
});

const bucket = createReleaseRecordsBucket(provider, keys);
// The backup enrolment's spare store (branchLeft/workspace#1803), on the same provider.
const spare = createBackupSpareBucket(provider);

export const bucketName = bucket.bucket;
export const spareBucketName = spare.bucket;
export const writerPrefix = RELEASE_RECORDS_PREFIX;
