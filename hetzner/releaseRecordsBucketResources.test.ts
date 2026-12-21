import * as pulumi from '@pulumi/pulumi';
import { beforeAll, describe, expect, it } from 'vitest';
import { mediaProvider } from './mediaBucketResources';
import { makeReleaseRecordKeys } from './releaseRecordsBucket';
import { createReleaseRecordsBucket } from './releaseRecordsBucketResources';

/**
 * Pulumi mocks, as in mediaBucketResources.test.ts. Each resource's inputs are recorded,
 * so the assertions read what the program would send to the provider.
 */
type Created = { type: string; name: string; inputs: Record<string, any> };

const created: Created[] = [];

const keys = makeReleaseRecordKeys({
  writer: '111111:WRITERKEY00000001',
  reader: '222222:READERKEY00000002',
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
    'release-records-test',
    'test',
    false
  );
  // Resources are built after the mocks are installed, never at module load.
  const provider = mediaProvider('hetzner-object-storage', {
    accessKey: 'ADMINACCESSKEYTEST0001',
    secretKey: 'test-secret',
  });
  createReleaseRecordsBucket(provider, keys);
});

async function ofType(type: string, count: number) {
  for (let i = 0; i < 200 && created.filter((r) => r.type === type).length < count; i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  return created.filter((r) => r.type === type);
}

describe('the release-records bucket, as the provider is asked to create it', () => {
  it('creates exactly one bucket, named as the design sets, never force-destroyed', async () => {
    const buckets = await ofType('aws:s3/bucket:Bucket', 1);
    expect(buckets.map((b) => b.inputs.bucket)).toEqual(['branchleft-release-records']);
    expect(buckets[0]?.inputs.forceDestroy).toBe(false);
  });

  it('makes it private and turns versioning on', async () => {
    const [acl] = await ofType('aws:s3/bucketAcl:BucketAcl', 1);
    expect(acl?.inputs.acl).toBe('private');
    const [versioning] = await ofType('aws:s3/bucketVersioning:BucketVersioning', 1);
    expect(versioning?.inputs.versioningConfiguration).toEqual({ status: 'Enabled' });
  });

  it('sets only the multipart clean-up on the bucket itself, expiring no record and no version', async () => {
    const [bucket] = await ofType('aws:s3/bucket:Bucket', 1);
    expect(bucket?.inputs.lifecycleRules).toEqual([
      {
        id: 'release-records-housekeeping',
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

  it('attaches the policy, carrying the writer Allow for put under the folder alone', async () => {
    const [policy] = await ofType('aws:s3/bucketPolicy:BucketPolicy', 1);
    const doc = JSON.parse(policy?.inputs.policy);
    const writer = doc.Statement.find((s: any) => s.Sid === 'WriterPutsRecordsInTheFolder');
    expect(writer.Principal.AWS).toEqual([keys.writer]);
    expect(writer.Action).toEqual(['s3:PutObject']);
    expect(writer.Resource).toBe('arn:aws:s3:::branchleft-release-records/release-records/v1/*');
  });
});
