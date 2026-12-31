import * as pulumi from '@pulumi/pulumi';
import { beforeAll, describe, expect, it } from 'vitest';
import { mediaProvider } from './mediaBucketResources';
import { makePromotionLedgerKeys } from './promotionLedgerBucket';
import { createPromotionLedgerBucket } from './promotionLedgerBucketResources';

/**
 * Pulumi mocks, as in releaseRecordsBucketResources.test.ts. Each resource's inputs are
 * recorded, so the assertions read what the program would send to the provider.
 */
type Created = { type: string; name: string; inputs: Record<string, any> };

const created: Created[] = [];

const keys = makePromotionLedgerKeys({
  writer: '111111:WRITERKEY00000001',
  admin: '333333:ADMINKEY000000003',
});

beforeAll(() => {
  pulumi.runtime.setMocks(
    {
      newResource(args: pulumi.runtime.MockResourceArgs) {
        created.push({ type: args.type, name: args.name, inputs: args.inputs });
        return { id: `${args.name}-id`, state: { ...args.inputs } };
      },
      call() {
        return {};
      },
    },
    'promotion-ledger-test',
    'test',
    false
  );
  // Resources are built after the mocks are installed, never at module load.
  const provider = mediaProvider('hetzner-object-storage', {
    accessKey: 'ADMINACCESSKEYTEST0001',
    secretKey: 'test-secret',
  });
  createPromotionLedgerBucket(provider, keys);
});

async function ofType(type: string, count: number) {
  for (let i = 0; i < 200 && created.filter((r) => r.type === type).length < count; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return created.filter((r) => r.type === type);
}

describe('the promotion-ledger bucket, as the provider is asked to create it', () => {
  it('creates exactly one bucket, named as the design sets, never force-destroyed', async () => {
    const buckets = await ofType('aws:s3/bucket:Bucket', 1);
    expect(buckets.map((b) => b.inputs.bucket)).toEqual(['branchleft-promotion-ledger']);
    expect(buckets[0]?.inputs.forceDestroy).toBe(false);
  });

  it('keeps the ACL private (the read is the policy) and turns versioning on', async () => {
    const [acl] = await ofType('aws:s3/bucketAcl:BucketAcl', 1);
    expect(acl?.inputs.acl).toBe('private');
    const [versioning] = await ofType('aws:s3/bucketVersioning:BucketVersioning', 1);
    expect(versioning?.inputs.versioningConfiguration).toEqual({ status: 'Enabled' });
  });

  it('sets only the multipart clean-up on the bucket, expiring no object and no version', async () => {
    const [bucket] = await ofType('aws:s3/bucket:Bucket', 1);
    expect(bucket?.inputs.lifecycleRules).toEqual([
      {
        id: 'promotion-ledger-housekeeping',
        enabled: true,
        prefix: '',
        abortIncompleteMultipartUploadDays: 7,
      },
    ]);
  });

  it('refuses the separate lifecycle resource, which never completes against Hetzner', () => {
    expect(
      created.filter((r) => r.type.startsWith('aws:s3/bucketLifecycleConfiguration:'))
    ).toEqual([]);
  });

  it('puts one fixed read-check object under the folder, never a ledger', async () => {
    const objects = await ofType('aws:s3/bucketObjectv2:BucketObjectv2', 1);
    expect(objects.map((o) => o.inputs.key)).toEqual(['promotion-ledger/v1/read-check.txt']);
    expect(objects[0]?.inputs.content).toBe(
      'branchLeft promotion ledger: public read check, not a ledger\n'
    );
  });

  it('attaches the policy: anonymous read of the folder, the writer put into it', async () => {
    const [policy] = await ofType('aws:s3/bucketPolicy:BucketPolicy', 1);
    const doc = JSON.parse(policy?.inputs.policy);
    const folder = 'arn:aws:s3:::branchleft-promotion-ledger/promotion-ledger/v1/*';
    const reader = doc.Statement.find((s: any) => s.Sid === 'PublicReadLedgerAndVersions');
    expect(reader.Principal).toEqual({ AWS: '*' });
    expect(reader.Action).toEqual(['s3:GetObject', 's3:GetObjectVersion']);
    expect(reader.Resource).toBe(folder);
    const writer = doc.Statement.find((s: any) => s.Sid === 'WriterPutsLedgerInTheFolder');
    expect(writer.Principal.AWS).toEqual([keys.writer]);
    expect(writer.Action).toEqual(['s3:PutObject']);
    expect(writer.Resource).toBe(folder);
  });
});
