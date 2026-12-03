import * as pulumi from '@pulumi/pulumi';
import { mediaProvider } from './mediaBucketResources';
import { makeReleaseRecordKeys } from './releaseRecordsBucket';
import { createReleaseRecordsBucket } from './releaseRecordsBucketResources';

/**
 * Entry point of the `branchleft-hetzner-release-records` project
 * (`release-records/Pulumi.yaml`).
 *
 * Configuration, none of it committed (see `release-records/Pulumi.yaml`):
 * - `releaseRecords:accessKey`, `releaseRecords:secretKey` (secret): the bucket-admin
 *   key, from the password manager entry `hetzner object storage / branchleft-storage / bucket-admin`.
 * - `releaseRecords:writerKey`, `releaseRecords:readerKey`, `releaseRecords:adminKey`:
 *   each `PROJECT:ACCESS_KEY`, the project's numeric id and the key's access key id.
 *   Identifiers, not secrets, and the policy carries them.
 *
 * Excluded from unit coverage like `media.ts`: it only reads config. The resources it
 * builds are tested in `releaseRecordsBucketResources.test.ts`.
 */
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

export const bucketName = bucket.bucket;
