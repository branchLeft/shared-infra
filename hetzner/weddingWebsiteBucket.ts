import * as aws from '@pulumi/aws';
import {
  CONFIGURATION_ACTIONS,
  DELETE_ACTIONS,
  INCOMPLETE_UPLOAD_DAYS,
  LISTING_ACTIONS,
  NONCURRENT_VERSION_DAYS,
  assertEnforceable,
  parseKey,
} from './mediaBuckets';
import type { BucketPolicy } from './mediaBuckets';
import { READ_ACTIONS, WRITE_ACTIONS } from './releaseRecordsBucket';

/**
 * The wedding website's private bucket: the site's pages, its photos and its guest list. Only the
 * login gate on app1 reads it (ansible/roles/wedding_website_app1), and it reads and nothing else.
 * The site's name for the bucket is that role's `wedding_website_app1_s3_bucket`.
 */
export const WEDDING_WEBSITE_BUCKET = 'branchleft-wedding-website';

/** The gate reads objects. Without listing, the store answers a missing one as a refusal, not a 404. */
export const GATE_OBJECT_ACTIONS = ['s3:GetObject'] as const;
export const GATE_BUCKET_ACTIONS = ['s3:ListBucket'] as const;

export interface WeddingWebsiteKeys {
  /** The gate's key, alone in a Hetzner project of its own. */
  readonly gate: string;
  /** The bucket-admin key: it uploads the site and removes a photo on request. */
  readonly admin: string;
}

/** Two keys in two projects: a key that shares the bucket's own project is not held by the policy. */
export function makeWeddingWebsiteKeys(texts: { gate: string; admin: string }): WeddingWebsiteKeys {
  const keys = { gate: parseKey(texts.gate), admin: parseKey(texts.admin) };
  const [gateProject, adminProject] = [keys.gate, keys.admin].map(
    (principal) => principal.split('/')[1].split(':')[0]
  );
  if (gateProject === adminProject) {
    throw new Error(
      "the gate's key sits in the bucket-admin key's Hetzner project; it needs a project of its own"
    );
  }
  return keys;
}

/** The whole access policy: the gate reads and lists, and everything else is the operator's. */
export function renderWeddingWebsitePolicy(bucket: string, keys: WeddingWebsiteKeys): BucketPolicy {
  const bucketArn = `arn:aws:s3:::${bucket}`;
  const objectsArn = `arn:aws:s3:::${bucket}/*`;
  return assertEnforceable({
    Version: '2012-10-17',
    Id: bucket,
    Statement: [
      {
        Sid: 'GateReadsObjects',
        Effect: 'Allow',
        Principal: { AWS: [keys.gate] },
        Action: [...GATE_OBJECT_ACTIONS],
        Resource: objectsArn,
      },
      {
        Sid: 'GateListsBucket',
        Effect: 'Allow',
        Principal: { AWS: [keys.gate] },
        Action: [...GATE_BUCKET_ACTIONS],
        Resource: bucketArn,
      },
      {
        // An explicit Deny is not overcome by an object ACL, so a photo cannot be made public.
        Sid: 'DenyReadExceptGateAndOperator',
        Effect: 'Deny',
        NotPrincipal: { AWS: [keys.gate, keys.admin] },
        Action: [...READ_ACTIONS],
        Resource: objectsArn,
      },
      {
        Sid: 'DenyListingExceptGateAndOperator',
        Effect: 'Deny',
        NotPrincipal: { AWS: [keys.gate, keys.admin] },
        Action: [...LISTING_ACTIONS],
        Resource: bucketArn,
      },
      {
        Sid: 'DenyWriteAndDeleteExceptOperator',
        Effect: 'Deny',
        NotPrincipal: { AWS: [keys.admin] },
        Action: [...WRITE_ACTIONS, ...DELETE_ACTIONS],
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
  });
}

/** A photo removed at a guest's request is gone for good after the recovery window. */
export function weddingWebsiteLifecycleRules() {
  return [
    {
      id: 'wedding-website-retention',
      enabled: true,
      prefix: '',
      noncurrentVersionExpiration: { days: NONCURRENT_VERSION_DAYS },
      abortIncompleteMultipartUploadDays: INCOMPLETE_UPLOAD_DAYS,
    },
  ];
}

/** Private, versioned, never force-destroyed; the rule is on the bucket itself, as the others'. */
export function createWeddingWebsiteBucket(
  provider: aws.Provider,
  keys: WeddingWebsiteKeys
): aws.s3.Bucket {
  const name = WEDDING_WEBSITE_BUCKET;
  const bucket = new aws.s3.Bucket(
    name,
    { bucket: name, forceDestroy: false, lifecycleRules: weddingWebsiteLifecycleRules() },
    { provider }
  );
  new aws.s3.BucketAcl(`${name}-acl`, { bucket: bucket.id, acl: 'private' }, { provider });
  const versioning = new aws.s3.BucketVersioning(
    `${name}-versioning`,
    { bucket: bucket.id, versioningConfiguration: { status: 'Enabled' } },
    { provider }
  );
  new aws.s3.BucketPolicy(
    `${name}-policy`,
    { bucket: bucket.id, policy: JSON.stringify(renderWeddingWebsitePolicy(name, keys)) },
    { provider, dependsOn: [versioning] }
  );
  return bucket;
}
