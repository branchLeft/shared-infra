import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { load } from 'js-yaml';
import { describe, expect, it } from 'vitest';

import {
  assertBuckets,
  COPY2_BUCKET,
  COPY2_RETENTION_DAYS,
  type BucketConfig,
  type UserConfig,
} from './configGuard';

/** The production copy-two stack config. Declares the bucket, its lock and its users; it is never applied by CI. */

const NS = 'branchleft-ovh-copy2';
const FILE = join(__dirname, 'Pulumi.copy2.yaml');
const raw = readFileSync(FILE, 'utf8');

type StackFile = { config: Record<string, unknown> };
const file = load(raw) as StackFile;
const own = (key: string): unknown => file.config[`${NS}:${key}`];
const buckets = own('buckets') as BucketConfig[];
const users = own('users') as UserConfig[];
const writeActions = ['s3:DeleteObject', 's3:DeleteObjectVersion', 's3:BypassGovernanceRetention'];

describe('Pulumi.copy2.yaml', () => {
  it('declares exactly the copy-two bucket, with its 14-day Compliance lock and protection', () => {
    expect(buckets.map((b) => b.name)).toEqual([COPY2_BUCKET]);
    const [bucket] = buckets;
    expect(bucket!.versioning).toBe('ENABLED');
    expect(bucket!.objectLock).toEqual({ mode: 'COMPLIANCE', retentionDays: COPY2_RETENTION_DAYS });
    expect(bucket!.protect).toBe(true);
    expect(bucket!.ownerUser).toBe('backup-copy2-owner');
  });

  it('is refused by the config guard until a passing lock probe is on record', () => {
    expect(() => assertBuckets(buckets)).toThrow(/no passing lock probe is on record/);
    expect(() => assertBuckets(buckets, true)).not.toThrow();
  });

  it('gives the writer put and list only, never delete', () => {
    const writer = users.find((u) => u.name === 'backup-copy2-writer');
    expect(writer?.s3Credential).toBe(true);
    const actions = (writer?.statements ?? []).flatMap((s) => s.actions);
    expect(actions).toEqual(expect.arrayContaining(['s3:PutObject', 's3:ListBucket']));
    for (const denied of writeActions) {
      expect(actions).not.toContain(denied);
    }
    expect(actions.some((a) => a.startsWith('s3:Get'))).toBe(false);
  });

  it('gives the drill user read only, with no put or delete', () => {
    const drill = users.find((u) => u.name === 'backup-copy2-drill');
    expect(drill?.s3Credential).toBe(true);
    const actions = (drill?.statements ?? []).flatMap((s) => s.actions);
    expect(actions).toEqual(expect.arrayContaining(['s3:GetObject', 's3:ListBucket']));
    expect(actions.some((a) => a.startsWith('s3:Put') || a.startsWith('s3:Delete'))).toBe(false);
  });

  it('carries no encryption salt and no secret', () => {
    expect(raw).not.toMatch(/encryptionsalt/);
    expect(raw).not.toMatch(/secret/i);
  });
});
