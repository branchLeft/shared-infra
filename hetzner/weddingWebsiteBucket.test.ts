import * as pulumi from '@pulumi/pulumi';
import { beforeAll, describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { mediaProvider } from './mediaBucketResources';
import {
  WEDDING_WEBSITE_BUCKET,
  createWeddingWebsiteBucket,
  makeWeddingWebsiteKeys,
  renderWeddingWebsitePolicy,
} from './weddingWebsiteBucket';

type Created = { type: string; name: string; inputs: Record<string, any> };

const created: Created[] = [];
const keys = makeWeddingWebsiteKeys({
  gate: '222222:GATEKEY000000002',
  admin: '333333:ADMINKEY000000003',
});
const policy = renderWeddingWebsitePolicy(WEDDING_WEBSITE_BUCKET, keys);

/** What a principal may do, as the policy says it: an Allow names it and no Deny leaves it out. */
function may(principal: string, action: string): boolean {
  let allowed = false;
  for (const statement of policy.Statement) {
    if (!statement.Action.includes(action)) continue;
    const named = (list: { AWS: string | string[] } | undefined) =>
      list !== undefined && [list.AWS].flat().includes(principal);
    if (statement.Effect === 'Deny' && !named(statement.NotPrincipal)) return false;
    if (statement.Effect === 'Allow' && named(statement.Principal)) allowed = true;
  }
  return allowed;
}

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
    'wedding-website-test',
    'test',
    false
  );
  const provider = mediaProvider('hetzner-object-storage', {
    accessKey: 'ADMINACCESSKEYTEST0001',
    secretKey: 'test-secret',
  });
  createWeddingWebsiteBucket(provider, keys);
});

async function one(type: string): Promise<Created> {
  for (let i = 0; i < 200 && !created.some((r) => r.type === type); i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  const found = created.filter((r) => r.type === type);
  expect(found).toHaveLength(1);
  return found[0];
}

describe("the wedding website's bucket policy", () => {
  it('lets the gate read and list, and nothing else', () => {
    expect(may(keys.gate, 's3:GetObject')).toBe(true);
    expect(may(keys.gate, 's3:ListBucket')).toBe(true);
    for (const action of [
      's3:PutObject',
      's3:DeleteObject',
      's3:DeleteObjectVersion',
      's3:GetObjectVersion',
      's3:PutBucketPolicy',
      's3:PutBucketAcl',
    ]) {
      expect(may(keys.gate, action), action).toBe(false);
    }
  });

  it('refuses every other key and every visitor, whatever an ACL says', () => {
    for (const statement of policy.Statement.filter((s) => s.Effect === 'Allow')) {
      expect(statement.Principal).toEqual({ AWS: [keys.gate] });
    }
    for (const action of ['s3:GetObject', 's3:ListBucket', 's3:PutObject', 's3:DeleteObject']) {
      const denials = policy.Statement.filter(
        (s) => s.Effect === 'Deny' && s.Action.includes(action)
      );
      expect(denials, action).toHaveLength(1);
      expect(denials[0].NotPrincipal, action).toBeDefined();
    }
  });

  it("refuses a gate key that sits in the bucket-admin key's project", () => {
    expect(() =>
      makeWeddingWebsiteKeys({ gate: '333333:GATEKEY000000002', admin: '333333:ADMINKEY000000003' })
    ).toThrow(/a project of its own/);
  });
});

describe('the bucket, as the provider is asked to create it', () => {
  it('has the name the role on app1 reads from', () => {
    const defaults = fs.readFileSync(
      path.join(__dirname, '../ansible/roles/wedding_website_app1/defaults/main.yml'),
      'utf8'
    );
    expect(defaults).toContain(`wedding_website_app1_s3_bucket: ${WEDDING_WEBSITE_BUCKET}\n`);
  });

  it('is private and versioned, and an apply never empties it', async () => {
    const bucket = await one('aws:s3/bucket:Bucket');
    expect(bucket.inputs).toMatchObject({ bucket: WEDDING_WEBSITE_BUCKET, forceDestroy: false });
    expect((await one('aws:s3/bucketAcl:BucketAcl')).inputs.acl).toBe('private');
    expect(
      (await one('aws:s3/bucketVersioning:BucketVersioning')).inputs.versioningConfiguration
    ).toEqual({ status: 'Enabled' });
    expect(JSON.parse((await one('aws:s3/bucketPolicy:BucketPolicy')).inputs.policy)).toEqual(
      policy
    );
  });

  it('expires only removed photos, never a current object', async () => {
    const { lifecycleRules } = (await one('aws:s3/bucket:Bucket')).inputs;
    expect(lifecycleRules).toHaveLength(1);
    expect(lifecycleRules[0].noncurrentVersionExpiration).toEqual({ days: 30 });
    expect(lifecycleRules[0]).not.toHaveProperty('expiration');
  });
});
