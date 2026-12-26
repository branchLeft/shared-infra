import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { load } from 'js-yaml';
import { describe, expect, it } from 'vitest';

import type { Settings } from './configGuard';

/**
 * Copied from "List of supported actions" (page dated 2026-11-05), which has no `*Version` object
 * action although AWS does: https://docs.ovhcloud.com/en/guides/storage-and-backup/object-storage/s3-identity-and-access-management
 */
const SUPPORTED_ACTIONS: readonly string[] = [
  's3:AbortMultipartUpload',
  's3:BypassGovernanceRetention',
  's3:CreateBucket',
  's3:DeleteBucket',
  's3:DeleteBucketTagging',
  's3:DeleteBucketWebsite',
  's3:DeleteObject',
  's3:DeleteObjectTagging',
  's3:GetBucketAcl',
  's3:GetBucketCORS',
  's3:GetBucketLocation',
  's3:GetBucketLogging',
  's3:GetBucketObjectLockConfiguration',
  's3:GetBucketTagging',
  's3:GetBucketVersioning',
  's3:GetBucketWebsite',
  's3:GetEncryptionConfiguration',
  's3:GetIntelligentTieringConfiguration',
  's3:GetLifecycleConfiguration',
  's3:GetObject',
  's3:GetObjectAcl',
  's3:GetObjectAttributes',
  's3:GetObjectLegalHold',
  's3:GetObjectRetention',
  's3:GetObjectTagging',
  's3:GetReplicationConfiguration',
  's3:ListAllMyBuckets',
  's3:ListBucket',
  's3:ListBucketMultipartUploads',
  's3:ListBucketVersions',
  's3:ListMultipartUploadParts',
  's3:PutBucketAcl',
  's3:PutBucketCORS',
  's3:PutBucketLogging',
  's3:PutBucketObjectLockConfiguration',
  's3:PutBucketTagging',
  's3:PutBucketVersioning',
  's3:PutBucketWebsite',
  's3:PutEncryptionConfiguration',
  's3:PutIntelligentTieringConfiguration',
  's3:PutLifecycleConfiguration',
  's3:PutObject',
  's3:PutObjectAcl',
  's3:PutObjectLegalHold',
  's3:PutObjectRetention',
  's3:PutObjectTagging',
  's3:PutReplicationConfiguration',
];

const usersOf = (file: string): Settings['users'] => {
  const stack = load(readFileSync(join(__dirname, file), 'utf8')) as {
    config: Record<string, unknown>;
  };
  return stack.config['branchleft-ovh-copy2:users'] as Settings['users'];
};

/** OVHcloud documents `s3:*` too. Only the throwaway bucket the probe must empty may use it. */
const EVERY_ACTION = 's3:*';

describe.each(['Pulumi.probe.yaml', 'Pulumi.copy2.yaml'])('the policies in %s', (file) => {
  it('ask only for actions OVHcloud lists as supported', () => {
    const actions = usersOf(file).flatMap((user) =>
      (user.statements ?? []).flatMap((statement) => statement.actions)
    );
    expect(actions.length).toBeGreaterThan(0);
    const named = actions.filter((action) => action !== EVERY_ACTION);
    expect(named.filter((action) => !SUPPORTED_ACTIONS.includes(action))).toEqual([]);
  });
});

it('gives every action to the probe user on bucket A, and to nothing else', () => {
  const holders = ['Pulumi.probe.yaml', 'Pulumi.copy2.yaml'].flatMap((file) =>
    usersOf(file).flatMap((user) =>
      (user.statements ?? [])
        .filter((statement) => statement.actions.includes(EVERY_ACTION))
        .map((statement) => ({ user: user.name, buckets: statement.buckets }))
    )
  );
  expect(holders).toEqual([{ user: 'zz-probe-rw', buckets: ['zz-probe-a'] }]);
});
