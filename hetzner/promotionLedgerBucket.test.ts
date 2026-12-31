import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  CONFIGURATION_ACTIONS,
  DELETE_ACTIONS,
  LISTING_ACTIONS,
  MEDIA_ENDPOINT,
  PARSER_REJECTS,
} from './mediaBuckets';
import type { BucketPolicy, PolicyStatement } from './mediaBuckets';
import {
  PROMOTION_LEDGER_BUCKET,
  PROMOTION_LEDGER_PREFIX,
  WRITER_OBJECT_ACTIONS,
  assertAnonymousReadOnly,
  makePromotionLedgerKeys,
  promotionLedgerLifecycleRules,
  promotionLedgerUrl,
  renderPromotionLedgerPolicy,
} from './promotionLedgerBucket';

const texts = {
  writer: '111111:WRITERKEY00000001',
  admin: '333333:ADMINKEY000000003',
};
const keys = makePromotionLedgerKeys(texts);
const bucket = PROMOTION_LEDGER_BUCKET;
const folder = `arn:aws:s3:::${bucket}/promotion-ledger/v1/*`;

const policy = () => renderPromotionLedgerPolicy(bucket, keys);
const statement = (sid: string): PolicyStatement => {
  const found = policy().Statement.find((s) => s.Sid === sid);
  if (!found) throw new Error(`no statement ${sid}`);
  return found;
};

/** The real policy with one statement replaced or added: the sabotage the invariant must refuse. */
function sabotaged(change: (statements: PolicyStatement[]) => PolicyStatement[]): BucketPolicy {
  const real = policy();
  return { ...real, Statement: change(real.Statement.map((s) => ({ ...s }))) };
}

const named = (statements: PolicyStatement[], sid: string): PolicyStatement => {
  const found = statements.find((s) => s.Sid === sid);
  if (!found) throw new Error(`no statement ${sid}`);
  return found;
};

describe('the bucket', () => {
  it('has one fixed name that says nothing about a tenant', () => {
    expect(bucket).toBe('branchleft-promotion-ledger');
    expect(bucket).toMatch(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/);
    expect(bucket).not.toMatch(/tenant|blog|ghost/);
  });

  it('keeps every version and expires only a stranded multipart upload', () => {
    const [rule, ...rest] = promotionLedgerLifecycleRules();
    expect(rest).toEqual([]);
    expect(rule).toEqual({
      id: 'promotion-ledger-housekeeping',
      enabled: true,
      prefix: '',
      abortIncompleteMultipartUploadDays: 7,
    });
    expect(rule).not.toHaveProperty('noncurrentVersionExpiration');
    expect(rule).not.toHaveProperty('expiration');
  });
});

describe('the address the app hosts fetch', () => {
  it('is the bucket on the endpoint, path-style, ending in the folder and the body name', () => {
    expect(promotionLedgerUrl()).toBe(
      'https://nbg1.your-objectstorage.com/branchleft-promotion-ledger/promotion-ledger/v1/ledger.json'
    );
    expect(promotionLedgerUrl().startsWith(`${MEDIA_ENDPOINT}/`)).toBe(true);
  });

  it("passes promote_host's own URL pattern, read from the role", () => {
    const vars = readFileSync(
      join(__dirname, '..', 'ansible', 'roles', 'promote_host', 'vars', 'main.yml'),
      'utf8'
    );
    const found = /^promote_host_url_pattern: '(.*)'$/m.exec(vars);
    expect(found).not.toBeNull();
    const pattern = new RegExp((found as RegExpExecArray)[1].replace('\\Z', '$'));
    expect(pattern.test(promotionLedgerUrl())).toBe(true);
    expect(pattern.test(`${promotionLedgerUrl()}.sig`)).toBe(true);
  });
});

describe('anyone', () => {
  it('may read the folder and its versions, and nothing else', () => {
    const open = statement('PublicReadLedgerAndVersions');
    expect(open.Effect).toBe('Allow');
    expect(open.Principal).toEqual({ AWS: '*' });
    expect(open.Action).toEqual(['s3:GetObject', 's3:GetObjectVersion']);
    expect(open.Resource).toBe(folder);
    expect(PROMOTION_LEDGER_PREFIX).toBe('promotion-ledger/v1/');
  });

  it('is the only anonymous Allow, and is denied every listing', () => {
    const anonymous = policy().Statement.filter(
      (s) => s.Effect === 'Allow' && JSON.stringify(s.Principal ?? {}).includes('"*"')
    );
    expect(anonymous.map((s) => s.Sid)).toEqual(['PublicReadLedgerAndVersions']);
    const deny = statement('DenyListingExceptOperator');
    expect(deny.Effect).toBe('Deny');
    expect(deny.NotPrincipal).toEqual({ AWS: [keys.admin] });
    expect([...deny.Action].sort()).toEqual([...LISTING_ACTIONS].sort());
  });
});

describe('the writer key, the one the ring controller holds', () => {
  it('may put objects under the ledger folder and do nothing else', () => {
    const writer = statement('WriterPutsLedgerInTheFolder');
    expect(writer.Effect).toBe('Allow');
    expect(writer.Principal).toEqual({ AWS: [keys.writer] });
    expect(writer.Action).toEqual(['s3:PutObject']);
    expect(writer.Resource).toBe(folder);
  });

  it('is named in no other Allow, so it cannot list, delete or reconfigure', () => {
    const allows = policy().Statement.filter((s) => s.Effect === 'Allow');
    const naming = allows.filter((s) => JSON.stringify(s.Principal ?? {}).includes(keys.writer));
    expect(naming.map((s) => s.Sid)).toEqual(['WriterPutsLedgerInTheFolder']);
  });

  it('is denied every listing, delete and configuration by a Deny that does not exempt it', () => {
    for (const [sid, actions] of [
      ['DenyListingExceptOperator', [...LISTING_ACTIONS]],
      ['DenyDeleteExceptOperator', [...DELETE_ACTIONS]],
      ['DenyBucketConfigurationExceptOperator', [...CONFIGURATION_ACTIONS]],
    ] as const) {
      const deny = statement(sid);
      expect(deny.Effect).toBe('Deny');
      expect(deny.NotPrincipal?.AWS).not.toContain(keys.writer);
      expect([...deny.Action].sort()).toEqual([...actions].sort());
    }
  });

  it('is the only key besides the operator that may write', () => {
    const deny = statement('DenyWriteExceptWriterAndOperator');
    expect(deny.NotPrincipal).toEqual({ AWS: [keys.writer, keys.admin] });
    expect(deny.Action).toContain('s3:PutObject');
  });
});

describe('the whole policy', () => {
  it('names no parser-rejected action', () => {
    for (const s of policy().Statement) {
      for (const action of s.Action) expect(PARSER_REJECTS.has(action)).toBe(false);
    }
  });

  it('scopes every statement to this bucket, with no trailing wildcard on the bucket name', () => {
    expect(policy().Id).toBe(bucket);
    for (const s of policy().Statement) {
      expect(
        [`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`, folder].includes(s.Resource)
      ).toBe(true);
    }
  });
});

describe('the read-only and put-only invariant, proven by sabotage', () => {
  it('holds on the real policy (green)', () => {
    expect(() => assertAnonymousReadOnly(policy(), bucket, keys)).not.toThrow();
    expect(WRITER_OBJECT_ACTIONS).toEqual(['s3:PutObject']);
  });

  it.each([
    [
      'the writer is given GetObject',
      (w: PolicyStatement) => {
        w.Action = ['s3:PutObject', 's3:GetObject'];
      },
      /may only put/,
    ],
    [
      'the writer is given ListBucket',
      (w: PolicyStatement) => {
        w.Action = ['s3:PutObject', 's3:ListBucket'];
      },
      /may only put/,
    ],
    [
      'the writer is given DeleteObject',
      (w: PolicyStatement) => {
        w.Action = ['s3:PutObject', 's3:DeleteObject'];
      },
      /may only put/,
    ],
    [
      'the writer is given multipart',
      (w: PolicyStatement) => {
        w.Action = ['s3:PutObject', 's3:AbortMultipartUpload'];
      },
      /may only put/,
    ],
    [
      'the writer may write the whole bucket',
      (w: PolicyStatement) => {
        w.Resource = `arn:aws:s3:::${bucket}/*`;
      },
      /only write under/,
    ],
    [
      'the writer may write a sibling bucket',
      (w: PolicyStatement) => {
        w.Resource = 'arn:aws:s3:::other-bucket/promotion-ledger/v1/*';
      },
      /only write under/,
    ],
    [
      'the writer shares its right with another key',
      (w: PolicyStatement) => {
        w.Principal = { AWS: [keys.writer, keys.admin] };
      },
      /does not name/,
    ],
    [
      'the writer is anyone',
      (w: PolicyStatement) => {
        w.Principal = { AWS: '*' };
      },
      /anyone/,
    ],
  ])('refuses a policy where %s (red)', (_name, change, expected) => {
    const bad = sabotaged((statements) => {
      change(named(statements, 'WriterPutsLedgerInTheFolder'));
      return statements;
    });
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(expected);
  });

  it.each([
    [
      'anyone may list',
      (a: PolicyStatement) => {
        a.Action = ['s3:GetObject', 's3:GetObjectVersion', 's3:ListBucket'];
      },
      /anonymous may only read/,
    ],
    [
      'anyone may write',
      (a: PolicyStatement) => {
        a.Action = ['s3:PutObject'];
      },
      /anonymous may only read/,
    ],
    [
      'anyone may read the whole bucket',
      (a: PolicyStatement) => {
        a.Resource = `arn:aws:s3:::${bucket}/*`;
      },
      /only promotion-ledger\/v1\/ is public/,
    ],
    [
      'anyone may read another bucket',
      (a: PolicyStatement) => {
        a.Resource = 'arn:aws:s3:::branchleft-release-records/promotion-ledger/v1/*';
      },
      /only promotion-ledger\/v1\/ is public/,
    ],
    [
      'anyone shares the right with the writer',
      (a: PolicyStatement) => {
        a.Principal = { AWS: ['*', keys.writer] };
      },
      /mixes anyone/,
    ],
  ])('refuses a policy where %s (red)', (_name, change, expected) => {
    const bad = sabotaged((statements) => {
      change(named(statements, 'PublicReadLedgerAndVersions'));
      return statements;
    });
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(expected);
  });

  it('refuses a policy that adds an Allow for any other principal', () => {
    const bad = sabotaged((statements) => [
      ...statements,
      {
        Sid: 'SomeoneElseReads',
        Effect: 'Allow',
        Principal: { AWS: ['arn:aws:iam:::user/p999999:SOMEONEELSE0000001'] },
        Action: ['s3:ListBucket'],
        Resource: `arn:aws:s3:::${bucket}`,
      },
    ]);
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(/does not name/);
  });

  it('refuses a policy that allows everyone but a named key', () => {
    const bad = sabotaged((statements) => [
      ...statements,
      {
        Sid: 'EveryoneButTheOperatorLists',
        Effect: 'Allow',
        NotPrincipal: { AWS: [keys.admin] },
        Action: ['s3:ListBucket'],
        Resource: `arn:aws:s3:::${bucket}`,
      },
    ]);
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(/everyone but/);
  });

  it('refuses a policy that gives the writer a second Allow of its own', () => {
    const bad = sabotaged((statements) => [
      ...statements,
      {
        Sid: 'WriterReadsBack',
        Effect: 'Allow',
        Principal: { AWS: [keys.writer] },
        Action: ['s3:GetObject'],
        Resource: folder,
      },
    ]);
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(/may only put/);
  });

  it('refuses a policy that no longer admits the writer', () => {
    const bad = sabotaged((statements) =>
      statements.filter((s) => s.Sid !== 'WriterPutsLedgerInTheFolder')
    );
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(/could not publish/);
  });

  it('refuses a policy that no longer lets anyone read', () => {
    const bad = sabotaged((statements) =>
      statements.filter((s) => s.Sid !== 'PublicReadLedgerAndVersions')
    );
    expect(() => assertAnonymousReadOnly(bad, bucket, keys)).toThrow(/could not fetch/);
  });
});

describe('keys', () => {
  it('refuses a key whose text could change the principal it names', () => {
    expect(() =>
      makePromotionLedgerKeys({ ...texts, writer: '111111:WRITER/0000001XX' })
    ).toThrow();
    expect(() => makePromotionLedgerKeys({ ...texts, writer: 'no-colon-here' })).toThrow();
  });

  it('refuses two keys in one Hetzner project, since object ownership is by project', () => {
    expect(() => makePromotionLedgerKeys({ ...texts, admin: '111111:ADMINKEY000000003' })).toThrow(
      /project/
    );
  });

  it('refuses the same key twice', () => {
    expect(() => makePromotionLedgerKeys({ ...texts, admin: texts.writer })).toThrow();
  });
});
