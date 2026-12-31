import * as pulumi from '@pulumi/pulumi';
import { mediaProvider } from './mediaBucketResources';
import { RELEASE_RECORDS_PREFIX, makeReleaseRecordKeys } from './releaseRecordsBucket';
import { createWeddingWebsiteBucket, makeWeddingWebsiteKeys } from './weddingWebsiteBucket';
import {
  createBackupSpareBucket,
  createReleaseRecordsBucket,
} from './releaseRecordsBucketResources';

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
// The backup enrolment's spare store, on the same provider.
const spare = createBackupSpareBucket(provider);
// The wedding website's private bucket, once its login gate has a key (RUNBOOK-wedding-website.md).
// Its policy must name that key, so with none there is no bucket rather than an unguarded one.
const weddingGateKey = config.get('weddingGateKey');
const wedding = weddingGateKey
  ? createWeddingWebsiteBucket(
      provider,
      makeWeddingWebsiteKeys({ gate: weddingGateKey, admin: config.require('adminKey') })
    )
  : undefined;

export const bucketName = bucket.bucket;
export const spareBucketName = spare.bucket;
export const weddingWebsiteBucketName = wedding?.bucket;
export const writerPrefix = RELEASE_RECORDS_PREFIX;
