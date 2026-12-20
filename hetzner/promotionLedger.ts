import * as pulumi from '@pulumi/pulumi';
import { mediaProvider } from './mediaBucketResources';
import { makePromotionLedgerKeys } from './promotionLedgerBucket';
import { createPromotionLedgerBucket } from './promotionLedgerBucketResources';

/**
 * Entry point of the `branchleft-hetzner-promotion-ledger` project
 * (`promotion-ledger/Pulumi.yaml`).
 *
 * Configuration, none of it committed (see `promotion-ledger/Pulumi.yaml`):
 * - `promotionLedger:accessKey`, `promotionLedger:secretKey` (secret): the bucket-admin
 *   key, from the password manager entry `hetzner object storage / branchleft-storage / bucket-admin`.
 * - `promotionLedger:writerKey`, `promotionLedger:adminKey`: each `PROJECT:ACCESS_KEY`,
 *   the project's numeric id and the key's access key id. Identifiers, not secrets, and
 *   the policy carries them.
 *
 * Excluded from unit coverage like `media.ts`: it only reads config. The resources it
 * builds are tested in `promotionLedgerBucketResources.test.ts`.
 */
const config = new pulumi.Config('promotionLedger');

const provider = mediaProvider('hetzner-object-storage', {
  accessKey: config.requireSecret('accessKey'),
  secretKey: config.requireSecret('secretKey'),
});

const keys = makePromotionLedgerKeys({
  writer: config.require('writerKey'),
  admin: config.require('adminKey'),
});

const bucket = createPromotionLedgerBucket(provider, keys);

export const bucketName = bucket.bucket;
