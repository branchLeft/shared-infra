/**
 * The release-records bucket, as data and as pure policy. Nothing in this file
 * talks to Hetzner.
 *
 * What lives here: one signed release record per accepted release, written by the
 * release workflow in `ghost-platform` (`release-record.yml`) and read by the ring
 * controller on ops1. The record format, the signature and the reader are
 * `ghost-platform/services/release-record/`. This bucket holds nothing else and
 * nothing secret: a record is signed, not sealed.
 *
 * Three principals, each alone in a Hetzner project of its own (object ownership
 * is by project, and a bucket policy cannot tell two keys of one project apart;
 * see `mediaBuckets.ts` and page 21 of the design docs):
 * - the writer, the key GitHub holds: `PutObject` under `release-records/v1/` and
 *   nothing else. It cannot read, list, overwrite-by-delete or reconfigure.
 * - the reader, the key the ring controller will hold: read and list.
 * - the operator (the bucket-admin key): configuration and deletion.
 *
 * `renderReleaseRecordsPolicy` runs `assertWriterWriteOnly` on what it renders, so a
 * statement that widens the writer's key fails at render time, not in production.
 */
import {
  CONFIGURATION_ACTIONS,
  DELETE_ACTIONS,
  LISTING_ACTIONS,
  assertEnforceable,
  parseKey,
} from './mediaBuckets';
import type { BucketPolicy } from './mediaBuckets';

export const RELEASE_RECORDS_BUCKET = 'branchleft-release-records';

/**
 * The one folder the writer's key may write to. It must equal `RECORD_PREFIX` in
 * `ghost-platform/services/release-record/src/record.ts`, which names the records'
 * objects; the runbook's probe writes a record's name and then another name.
 */
export const RELEASE_RECORDS_PREFIX = 'release-records/v1/';

/** The writer's whole right: put one object. No multipart, no ACL, no read. */
export const WRITER_OBJECT_ACTIONS = ['s3:PutObject'] as const;

/** The reader: read and list, never write. */
export const READER_OBJECT_ACTIONS = ['s3:GetObject', 's3:GetObjectVersion'] as const;
export const READER_BUCKET_ACTIONS = ['s3:ListBucket', 's3:ListBucketVersions'] as const;

/** Reads, denied to everyone but the reader and the operator. */
export const READ_ACTIONS = ['s3:GetObject', 's3:GetObjectVersion'] as const;

/** Every write the policy knows a name for, denied to everyone but the writer and the operator. */
export const WRITE_ACTIONS = ['s3:PutObject', 's3:AbortMultipartUpload'] as const;

export const INCOMPLETE_UPLOAD_DAYS = 7;
export const LIFECYCLE_RULE_ID = 'release-records-housekeeping';

/** The three principals, each a Hetzner IAM-style ARN naming one key in one project. */
export interface ReleaseRecordKeys {
  readonly writer: string;
  readonly reader: string;
  readonly admin: string;
}

/** Three distinct keys, each alone in its own project: a shared project would let one key act as another. */
export function makeReleaseRecordKeys(texts: {
  writer: string;
  reader: string;
  admin: string;
}): ReleaseRecordKeys {
  const keys: ReleaseRecordKeys = {
    writer: parseKey(texts.writer),
    reader: parseKey(texts.reader),
    admin: parseKey(texts.admin),
  };
  const principals = Object.values(keys);
  if (new Set(principals).size !== principals.length) {
    throw new Error('two of the three keys are the same credential; each must be its own key');
  }
  const projects = principals.map((p) => p.split('/')[1].split(':')[0]);
  if (new Set(projects).size !== projects.length) {
    throw new Error(
      'two of the three keys sit in one Hetzner project; each key needs a project of its own'
    );
  }
  return keys;
}

function principalsOf(statement: BucketPolicy['Statement'][number]): string[] {
  const aws = statement.Principal?.AWS;
  if (aws === undefined) return [];
  return Array.isArray(aws) ? aws : [aws];
}

/**
 * Refuses a policy in which the writer's key can do anything but put objects under the
 * records folder, in which anyone anonymous is admitted, or in which the reader can
 * write or delete. Returns the policy so it can wrap a render.
 */
export function assertWriterWriteOnly(
  policy: BucketPolicy,
  bucket: string,
  keys: ReleaseRecordKeys
): BucketPolicy {
  const folder = `arn:aws:s3:::${bucket}/${RELEASE_RECORDS_PREFIX}*`;
  let writerAllowed = false;
  for (const statement of policy.Statement) {
    if (statement.Effect !== 'Allow') continue;
    const principals = principalsOf(statement);
    if (principals.includes('*')) {
      throw new Error(`statement ${statement.Sid} admits anyone; the bucket is private`);
    }
    if (principals.includes(keys.writer)) {
      writerAllowed = true;
      if (principals.length !== 1) {
        throw new Error(`statement ${statement.Sid} shares the writer's right with another key`);
      }
      if (
        statement.Action.length !== WRITER_OBJECT_ACTIONS.length ||
        statement.Action.some((action, i) => action !== WRITER_OBJECT_ACTIONS[i])
      ) {
        throw new Error(
          `statement ${statement.Sid} gives the writer ${statement.Action.join(', ')}; it may only put`
        );
      }
      if (statement.Resource !== folder) {
        throw new Error(
          `statement ${statement.Sid} lets the writer reach ${statement.Resource}; it may only write under ${RELEASE_RECORDS_PREFIX}`
        );
      }
    }
    if (principals.includes(keys.reader)) {
      const allowed: readonly string[] = [...READER_OBJECT_ACTIONS, ...READER_BUCKET_ACTIONS];
      const extra = statement.Action.filter((action) => !allowed.includes(action));
      if (extra.length > 0) {
        throw new Error(
          `statement ${statement.Sid} gives the reader ${extra.join(', ')}; it may only read`
        );
      }
    }
  }
  if (!writerAllowed)
    throw new Error('no statement admits the writer; it could not write a record');
  return policy;
}

/** The whole access policy for the bucket. */
export function renderReleaseRecordsPolicy(bucket: string, keys: ReleaseRecordKeys): BucketPolicy {
  // Object actions match `<bucket>/...`; bucket actions match the bare bucket ARN.
  const bucketArn = `arn:aws:s3:::${bucket}`;
  const objectsArn = `arn:aws:s3:::${bucket}/*`;
  const folderArn = `arn:aws:s3:::${bucket}/${RELEASE_RECORDS_PREFIX}*`;
  return assertWriterWriteOnly(
    assertEnforceable({
      Version: '2012-10-17',
      Id: bucket,
      Statement: [
        {
          Sid: 'WriterPutsRecordsInTheFolder',
          Effect: 'Allow',
          Principal: { AWS: [keys.writer] },
          Action: [...WRITER_OBJECT_ACTIONS],
          Resource: folderArn,
        },
        {
          Sid: 'ReaderReadsRecords',
          Effect: 'Allow',
          Principal: { AWS: [keys.reader] },
          Action: [...READER_OBJECT_ACTIONS],
          Resource: folderArn,
        },
        {
          Sid: 'ReaderListsBucket',
          Effect: 'Allow',
          Principal: { AWS: [keys.reader] },
          Action: [...READER_BUCKET_ACTIONS],
          Resource: bucketArn,
        },
        {
          // An explicit Deny is not overcome by a bucket ACL: the writer cannot read back
          // what it wrote, and no one else can read at all.
          Sid: 'DenyReadExceptReaderAndOperator',
          Effect: 'Deny',
          NotPrincipal: { AWS: [keys.reader, keys.admin] },
          Action: [...READ_ACTIONS],
          Resource: objectsArn,
        },
        {
          Sid: 'DenyListingExceptReaderAndOperator',
          Effect: 'Deny',
          NotPrincipal: { AWS: [keys.reader, keys.admin] },
          Action: [...LISTING_ACTIONS],
          Resource: bucketArn,
        },
        {
          Sid: 'DenyWriteExceptWriterAndOperator',
          Effect: 'Deny',
          NotPrincipal: { AWS: [keys.writer, keys.admin] },
          Action: [...WRITE_ACTIONS],
          Resource: objectsArn,
        },
        {
          Sid: 'DenyDeleteExceptOperator',
          Effect: 'Deny',
          NotPrincipal: { AWS: [keys.admin] },
          Action: [...DELETE_ACTIONS],
          Resource: objectsArn,
        },
        {
          Sid: 'DenyBucketConfigurationExceptOperator',
          Effect: 'Deny',
          NotPrincipal: { AWS: [keys.admin] },
          Action: [...CONFIGURATION_ACTIONS],
          Resource: bucketArn,
        },
      ],
    }),
    bucket,
    keys
  );
}

/**
 * The lifecycle rules the bucket carries. Records are never expired and no version is
 * expired: an overwritten record stays in the version history. Only a stranded
 * multipart upload is cleaned up.
 */
export function releaseRecordsLifecycleRules() {
  return [
    {
      id: LIFECYCLE_RULE_ID,
      status: 'Enabled' as const,
      filter: { prefix: '' },
      abortIncompleteMultipartUpload: { daysAfterInitiation: INCOMPLETE_UPLOAD_DAYS },
    },
  ];
}
