import { describe, expect, it } from 'vitest';
import {
  BACKUP_SPARE_BUCKET,
  BACKUP_SPARE_INCOMPLETE_UPLOAD_DAYS,
  backupSpareLifecycleRules,
} from './releaseRecordsBucketResources';

/**
 * The spare store must never expire what it holds: a noncurrent version or an object is a tenant's
 * only spare key. These tests read the rules the bucket is created with, so a rule that removes a
 * version fails here before any apply.
 */
describe('the backup spare bucket', () => {
  it('is named as the committed role settings name it', () => {
    expect(BACKUP_SPARE_BUCKET).toBe('branchleft-backup-spare');
  });

  it('has one lifecycle rule, and it only ends unfinished uploads', () => {
    const rules = backupSpareLifecycleRules();
    expect(rules).toHaveLength(1);
    const [rule] = rules;
    expect(rule).toEqual({
      id: 'multipart-cleanup',
      enabled: true,
      abortIncompleteMultipartUpload: { daysAfterInitiation: BACKUP_SPARE_INCOMPLETE_UPLOAD_DAYS },
    });
    expect(JSON.stringify(rules)).not.toMatch(/expiration|noncurrentVersion|transition/i);
  });
});
