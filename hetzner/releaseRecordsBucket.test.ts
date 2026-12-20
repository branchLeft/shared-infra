import { describe, expect, it } from 'vitest';
import {
  CONFIGURATION_ACTIONS,
  DELETE_ACTIONS,
  LISTING_ACTIONS,
  PARSER_REJECTS,
} from './mediaBuckets';
import type { BucketPolicy, PolicyStatement } from './mediaBuckets';
import {
  RELEASE_RECORDS_BUCKET,
  RELEASE_RECORDS_PREFIX,
  WRITER_OBJECT_ACTIONS,
  assertWriterWriteOnly,
  makeReleaseRecordKeys,
  releaseRecordsLifecycleRules,
  renderReleaseRecordsPolicy,
} from './releaseRecordsBucket';

const texts = {
  writer: '111111:WRITERKEY00000001',
  reader: '222222:READERKEY00000002',
  admin: '333333:ADMINKEY000000003',
};
const keys = makeReleaseRecordKeys(texts);
const bucket = RELEASE_RECORDS_BUCKET;
const folder = `arn:aws:s3:::${bucket}/release-records/v1/*`;

const policy = () => renderReleaseRecordsPolicy(bucket, keys);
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

const writerStatement = (statements: PolicyStatement[]): PolicyStatement => {
  const found = statements.find((s) => s.Sid === 'WriterPutsRecordsInTheFolder');
  if (!found) throw new Error('no writer statement');
  return found;
};

describe('the bucket', () => {
  it('has one fixed name that says nothing about a tenant', () => {
    expect(bucket).toBe('branchleft-release-records');
    expect(bucket).toMatch(/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/);
    expect(bucket).not.toMatch(/tenant|blog|ghost/);
  });

  it('keeps every version and expires only a stranded multipart upload', () => {
    const [rule, ...rest] = releaseRecordsLifecycleRules();
    expect(rest).toEqual([]);
    expect(rule).toEqual({
      id: 'release-records-housekeeping',
      enabled: true,
      prefix: '',
      abortIncompleteMultipartUploadDays: 7,
    });
    expect(rule).not.toHaveProperty('noncurrentVersionExpiration');
    expect(rule).not.toHaveProperty('expiration');
  });
});

describe('the writer key, the one GitHub holds', () => {
  it('may put objects under the records folder and do nothing else', () => {
    const writer = statement('WriterPutsRecordsInTheFolder');
    expect(writer.Effect).toBe('Allow');
    expect(writer.Principal).toEqual({ AWS: [keys.writer] });
    expect(writer.Action).toEqual(['s3:PutObject']);
    expect(writer.Resource).toBe(folder);
    expect(RELEASE_RECORDS_PREFIX).toBe('release-records/v1/');
  });

  it('is named in no other Allow, so it cannot read, list, delete or reconfigure', () => {
    const allows = policy().Statement.filter((s) => s.Effect === 'Allow');
    const naming = allows.filter((s) => s.Principal?.AWS.includes(keys.writer));
    expect(naming.map((s) => s.Sid)).toEqual(['WriterPutsRecordsInTheFolder']);
  });

  it('is denied every read, list, delete and configuration by a Deny that does not exempt it', () => {
    for (const [sid, actions] of [
      ['DenyReadExceptReaderAndOperator', ['s3:GetObject', 's3:GetObjectVersion']],
      ['DenyListingExceptReaderAndOperator', [...LISTING_ACTIONS]],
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

describe('the reader and everyone else', () => {
  it('lets the reader read and list, and not write or delete', () => {
    expect(statement('ReaderReadsRecords').Action).toEqual(['s3:GetObject', 's3:GetObjectVersion']);
    expect(statement('ReaderListsBucket').Action).toEqual([
      's3:ListBucket',
      's3:ListBucketVersions',
    ]);
    for (const sid of ['ReaderReadsRecords', 'ReaderListsBucket']) {
      for (const action of statement(sid).Action) {
        expect(action).not.toMatch(/Put|Delete|Abort/);
      }
    }
  });

  it('admits no one anonymously, and no statement names a parser-rejected action', () => {
    for (const s of policy().Statement) {
      expect(JSON.stringify(s.Principal ?? {})).not.toContain('"*"');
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

describe('the write-only invariant, proven by sabotage', () => {
  it('holds on the real policy (green)', () => {
    expect(() => assertWriterWriteOnly(policy(), bucket, keys)).not.toThrow();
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
      'the writer may write another folder',
      (w: PolicyStatement) => {
        w.Resource = `arn:aws:s3:::${bucket}/other/*`;
      },
      /only write under/,
    ],
    [
      'the writer may write a sibling bucket',
      (w: PolicyStatement) => {
        w.Resource = 'arn:aws:s3:::other-bucket/release-records/v1/*';
      },
      /only write under/,
    ],
    [
      'the writer shares its right with the reader',
      (w: PolicyStatement) => {
        w.Principal = { AWS: [keys.writer, keys.reader] };
      },
      /shares the writer/,
    ],
    [
      'the writer is anyone',
      (w: PolicyStatement) => {
        w.Principal = { AWS: '*' };
      },
      /admits anyone/,
    ],
  ])('refuses a policy where %s (red)', (_name, change, expected) => {
    const bad = sabotaged((statements) => {
      change(writerStatement(statements));
      return statements;
    });
    expect(() => assertWriterWriteOnly(bad, bucket, keys)).toThrow(expected);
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
    expect(() => assertWriterWriteOnly(bad, bucket, keys)).toThrow(/may only put/);
  });

  it('refuses a policy that lets the reader write', () => {
    const bad = sabotaged((statements) => {
      const reader = statements.find((s) => s.Sid === 'ReaderReadsRecords');
      if (reader) reader.Action = ['s3:GetObject', 's3:PutObject'];
      return statements;
    });
    expect(() => assertWriterWriteOnly(bad, bucket, keys)).toThrow(/reader/);
  });

  it('refuses a policy that no longer admits the writer', () => {
    const bad = sabotaged((statements) =>
      statements.filter((s) => s.Sid !== 'WriterPutsRecordsInTheFolder')
    );
    expect(() => assertWriterWriteOnly(bad, bucket, keys)).toThrow(/could not write/);
  });

  it('refuses a policy that admits anyone to read', () => {
    const bad = sabotaged((statements) => [
      ...statements,
      {
        Sid: 'PublicRead',
        Effect: 'Allow',
        Principal: { AWS: '*' },
        Action: ['s3:GetObject'],
        Resource: `arn:aws:s3:::${bucket}/*`,
      },
    ]);
    expect(() => assertWriterWriteOnly(bad, bucket, keys)).toThrow(/admits anyone/);
  });
});

describe('keys', () => {
  it('refuses a key whose text could change the principal it names', () => {
    expect(() => makeReleaseRecordKeys({ ...texts, writer: '111111:WRITER/0000001XX' })).toThrow();
    expect(() => makeReleaseRecordKeys({ ...texts, writer: 'no-colon-here' })).toThrow();
  });

  it('refuses two keys in one Hetzner project, since object ownership is by project', () => {
    expect(() => makeReleaseRecordKeys({ ...texts, reader: '111111:READERKEY00000002' })).toThrow(
      /project/
    );
  });

  it('refuses the same key twice', () => {
    expect(() => makeReleaseRecordKeys({ ...texts, reader: texts.writer })).toThrow();
  });
});
