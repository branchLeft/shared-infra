/**
 * The promotion-ledger bucket, as data and as pure policy. Nothing in this file
 * talks to Hetzner.
 *
 * What lives here: the signed promotion ledger the ring controller on ops1 publishes
 * and `promote_host` on an app host fetches: two objects, `ledger.json` and
 * `ledger.json.sig`, under one folder. The design is
 * `ghost-platform-docs/31-promotion-ledger-publication.md`. The writer is
 * `ghost-platform/services/ring-controller/src/ledgerS3Sink.ts`; the reader is
 * `branchleft_promote.py` (`hetzner/provision/`), which fetches the address
 * `promotionLedgerUrl` builds and trusts the signature, never the address.
 *
 * Public for reads, the way the shared media buckets are (`mediaBuckets.ts`): an
 * anonymous `GetObject` and `GetObjectVersion` on the folder, and no listing for
 * anyone but the operator. Two named principals, each alone in a Hetzner project of
 * its own (object ownership is by project, and a bucket policy cannot tell two keys
 * of one project apart; page 21 of the design docs):
 * - the writer, the key the ring controller holds: `PutObject` under the folder and
 *   nothing else. It cannot read, list, delete or reconfigure.
 * - the operator (the bucket-admin key): configuration and deletion.
 *
 * `renderPromotionLedgerPolicy` runs `assertAnonymousReadOnly` on what it renders, so
 * a statement that lets anyone anonymous do more than read the folder, or lets the
 * writer do more than put into it, fails at render time and not in production.
 */
import {
  CONFIGURATION_ACTIONS,
  DELETE_ACTIONS,
  LISTING_ACTIONS,
  MEDIA_ENDPOINT,
  PUBLIC_OBJECT_ACTIONS,
  assertEnforceable,
  parseKey,
} from './mediaBuckets';
import type { BucketPolicy, PolicyStatement } from './mediaBuckets';

export const PROMOTION_LEDGER_BUCKET = 'branchleft-promotion-ledger';

/**
 * The one folder the writer's key may write to and anyone may read. It must equal
 * the folder the controller writes (`LEDGER_FOLDER` in
 * `ghost-platform/services/ring-controller/src/ledgerS3Sink.ts`).
 */
export const PROMOTION_LEDGER_PREFIX = 'promotion-ledger/v1/';

/** The two objects in the folder. Equal to `LEDGER_BODY_NAME` and `LEDGER_SIGNATURE_NAME` in the controller. */
export const PROMOTION_LEDGER_BODY_NAME = 'ledger.json';
export const PROMOTION_LEDGER_SIGNATURE_NAME = 'ledger.json.sig';

/** The writer's whole right: put one object. No multipart, no ACL, no read. */
export const WRITER_OBJECT_ACTIONS = ['s3:PutObject'] as const;

/** Every write the policy knows a name for, denied to everyone but the writer and the operator. */
export const WRITE_ACTIONS = ['s3:PutObject', 's3:AbortMultipartUpload'] as const;

export const INCOMPLETE_UPLOAD_DAYS = 7;
export const LIFECYCLE_RULE_ID = 'promotion-ledger-housekeeping';

/**
 * The address `promote_host_ledger_url` is set to: the bucket on the endpoint,
 * path-style (the endpoint's wildcard certificate covers one label only), then the
 * folder and the body's name. The signature is at the same address with `.sig` added.
 */
export function promotionLedgerUrl(): string {
  return `${MEDIA_ENDPOINT}/${PROMOTION_LEDGER_BUCKET}/${PROMOTION_LEDGER_PREFIX}${PROMOTION_LEDGER_BODY_NAME}`;
}

/** The two principals, each a Hetzner IAM-style ARN naming one key in one project. */
export interface PromotionLedgerKeys {
  readonly writer: string;
  readonly admin: string;
}

/** Two distinct keys, each alone in its own project: a shared project would let one key act as the other. */
export function makePromotionLedgerKeys(texts: {
  writer: string;
  admin: string;
}): PromotionLedgerKeys {
  const keys: PromotionLedgerKeys = {
    writer: parseKey(texts.writer),
    admin: parseKey(texts.admin),
  };
  if (keys.writer === keys.admin) {
    throw new Error(
      'the writer and the operator are the same credential; each must be its own key'
    );
  }
  const projects = [keys.writer, keys.admin].map((p) => p.split('/')[1].split(':')[0]);
  if (projects[0] === projects[1]) {
    throw new Error(
      'the writer and the operator sit in one Hetzner project; each key needs a project of its own'
    );
  }
  return keys;
}

function principalsOf(statement: PolicyStatement): string[] {
  const aws = statement.Principal?.AWS;
  if (aws === undefined) return [];
  return Array.isArray(aws) ? aws : [aws];
}

function sameActions(actual: readonly string[], expected: readonly string[]): boolean {
  return actual.length === expected.length && actual.every((action, i) => action === expected[i]);
}

/**
 * Refuses a policy in which anyone anonymous can do anything but read the folder,
 * in which the writer's key can do anything but put objects under it, or in which
 * any other Allow exists. The test is on what is allowed and is closed: an Allow
 * that is not one of the two the bucket needs is refused, whatever it grants.
 * Returns the policy so it can wrap a render.
 */
export function assertAnonymousReadOnly(
  policy: BucketPolicy,
  bucket: string,
  keys: PromotionLedgerKeys
): BucketPolicy {
  const folder = `arn:aws:s3:::${bucket}/${PROMOTION_LEDGER_PREFIX}*`;
  let anonymousAllowed = false;
  let writerAllowed = false;
  for (const statement of policy.Statement) {
    if (statement.Effect !== 'Allow') continue;
    if (statement.NotPrincipal !== undefined) {
      throw new Error(`statement ${statement.Sid} allows everyone but a named key`);
    }
    const principals = principalsOf(statement);
    if (principals.includes('*')) {
      if (principals.length !== 1) {
        throw new Error(`statement ${statement.Sid} mixes anyone with a named key`);
      }
      if (!sameActions(statement.Action, PUBLIC_OBJECT_ACTIONS)) {
        throw new Error(
          `statement ${statement.Sid} gives anyone ${statement.Action.join(', ')}; anonymous may only read`
        );
      }
      if (statement.Resource !== folder) {
        throw new Error(
          `statement ${statement.Sid} lets anyone read ${statement.Resource}; only ${PROMOTION_LEDGER_PREFIX} is public`
        );
      }
      anonymousAllowed = true;
    } else if (principals.length === 1 && principals[0] === keys.writer) {
      if (!sameActions(statement.Action, WRITER_OBJECT_ACTIONS)) {
        throw new Error(
          `statement ${statement.Sid} gives the writer ${statement.Action.join(', ')}; it may only put`
        );
      }
      if (statement.Resource !== folder) {
        throw new Error(
          `statement ${statement.Sid} lets the writer reach ${statement.Resource}; it may only write under ${PROMOTION_LEDGER_PREFIX}`
        );
      }
      writerAllowed = true;
    } else {
      throw new Error(
        `statement ${statement.Sid} allows a principal the bucket does not name; only anyone (read) and the writer (put) are allowed`
      );
    }
  }
  if (!anonymousAllowed) {
    throw new Error('no statement lets anyone read the ledger; the app hosts could not fetch it');
  }
  if (!writerAllowed) {
    throw new Error('no statement admits the writer; the controller could not publish');
  }
  return policy;
}

/** The whole access policy for the bucket. */
export function renderPromotionLedgerPolicy(
  bucket: string,
  keys: PromotionLedgerKeys
): BucketPolicy {
  // Object actions match `<bucket>/...`; bucket actions match the bare bucket ARN.
  const bucketArn = `arn:aws:s3:::${bucket}`;
  const objectsArn = `arn:aws:s3:::${bucket}/*`;
  const folderArn = `arn:aws:s3:::${bucket}/${PROMOTION_LEDGER_PREFIX}*`;
  return assertAnonymousReadOnly(
    assertEnforceable({
      Version: '2012-10-17',
      Id: bucket,
      Statement: [
        {
          Sid: 'PublicReadLedgerAndVersions',
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: [...PUBLIC_OBJECT_ACTIONS],
          Resource: folderArn,
        },
        {
          Sid: 'WriterPutsLedgerInTheFolder',
          Effect: 'Allow',
          Principal: { AWS: [keys.writer] },
          Action: [...WRITER_OBJECT_ACTIONS],
          Resource: folderArn,
        },
        {
          // An explicit Deny is not overcome by a public bucket ACL: no key lists the
          // bucket, so the folder's names are known only to those who were told them.
          Sid: 'DenyListingExceptOperator',
          Effect: 'Deny',
          NotPrincipal: { AWS: [keys.admin] },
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
 * The lifecycle rules the bucket carries. No object and no version is expired: an
 * overwritten ledger stays in the version history, which is the bucket's record of
 * what was published. Only a stranded multipart upload is cleaned up.
 */
export function promotionLedgerLifecycleRules() {
  return [
    {
      id: LIFECYCLE_RULE_ID,
      status: 'Enabled' as const,
      filter: { prefix: '' },
      abortIncompleteMultipartUpload: { daysAfterInitiation: INCOMPLETE_UPLOAD_DAYS },
    },
  ];
}
