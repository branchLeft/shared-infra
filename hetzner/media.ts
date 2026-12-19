import * as pulumi from '@pulumi/pulumi';
import { makeMediaKeys } from './mediaBuckets';
import {
  createMediaBuckets,
  createScratchProbeBucket,
  mediaProvider,
} from './mediaBucketResources';

/** See media.comments.md, block 1. */
const config = new pulumi.Config('mediaBuckets');

const provider = mediaProvider('hetzner-object-storage', {
  accessKey: config.requireSecret('accessKey'),
  secretKey: config.requireSecret('secretKey'),
});

const keys = makeMediaKeys({
  gateway: config.require('gatewayKey'),
  reader: config.require('readerKey'),
  erasure: config.require('erasureKey'),
  admin: config.require('adminKey'),
});

const buckets = createMediaBuckets(provider, keys);

/** Throwaway; nothing depends on it. See mediaBuckets.ts. */
export const scratchProbeBucket = createScratchProbeBucket(provider);

export const bucketNames = buckets.map((b) => b.bucket);
