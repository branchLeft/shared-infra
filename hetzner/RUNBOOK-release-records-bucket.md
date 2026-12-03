# RUNBOOK: the release-records bucket

Stack `branchleft-hetzner-release-records` (`hetzner/release-records/Pulumi.yaml`, program `hetzner/releaseRecords.ts`).
Creates `branchleft-release-records` in `nbg1`: private, versioned, never force-destroyed, with the access policy from
`hetzner/releaseRecordsBucket.ts`. Issue: branchLeft/workspace#4493.

What it is for. The release workflow in `ghost-platform` (`.github/workflows/release-record.yml`) writes one signed
release record per accepted release into the folder `release-records/v1/`, and the ring controller on ops1 reads it.
The record, its signature and the reader are `ghost-platform/services/release-record/`. GitHub's part ends at the write.

Three keys, each alone in a Hetzner project of its own, because object ownership is by project:

| Key      | Held by                    | May                                                   |
| -------- | -------------------------- | ----------------------------------------------------- |
| writer   | the GitHub environment     | `PutObject` under `release-records/v1/`, nothing else |
| reader   | the ring controller (ops1) | read and list; never write or delete                  |
| operator | the bucket-admin key       | configure and delete                                  |

Everything here is the owner's: a bucket and keys in production object storage, and secrets in GitHub. An agent
never creates, rotates or reads them. Do not run this before the keys exist, and do not dispatch the workflow before
Part 4.

## Part 1. Make the two keys (Hetzner Console, owner)

Hetzner has no API for projects or S3 keys. The bucket-admin key already exists (`branchLeft storage`).

1. Console, new project `branchLeft release-records writer`. Object Storage, Security, generate credentials. Save the
   secret key in Proton Pass as the entry `hetzner object storage / release-records-writer`, fields `access key id`
   and `secret key`. Note the project's numeric id.
2. The same for a second project, `branchLeft release-records reader`, entry
   `hetzner object storage / release-records-reader`.

Each key lives alone in its project. The program refuses two keys in one project, or the same key twice.

## Part 2. Apply the stack (owner, or an operator holding the bucket-admin key)

Stack init follows `RUNBOOK-new-stack.md`; Pulumi's passphrase provider and its salt come from there, not from this file.
From `hetzner/release-records/`, with `pulumi stack select production`. Each `PROJECT:ACCESS_KEY` is the numeric
project id, one colon, and the key's access key id; they are identifiers, not secrets, and they stay out of the
repository. Read each into the shell, then set:

    read -r WRITER_KEY; read -r READER_KEY; read -r ADMIN_KEY
    read -rs ACCESS_KEY; read -rs SECRET_KEY
    pulumi config set --secret releaseRecords:accessKey "$ACCESS_KEY"
    pulumi config set --secret releaseRecords:secretKey "$SECRET_KEY"
    pulumi config set releaseRecords:adminKey "$ADMIN_KEY"
    pulumi config set releaseRecords:writerKey "$WRITER_KEY"
    pulumi config set releaseRecords:readerKey "$READER_KEY"
    unset ACCESS_KEY SECRET_KEY WRITER_KEY READER_KEY ADMIN_KEY

`ACCESS_KEY` and `SECRET_KEY` are the bucket-admin key, from the entry
`hetzner object storage / branchleft-storage / bucket-admin`.

Then read the preview first. It must show one bucket, one ACL, one versioning, one lifecycle and one policy resource,
and no delete. `forceDestroy` is false, so a bucket that holds records is never removed by an apply.

    pulumi preview
    pulumi up

This is first-time provisioning, applied by hand once. CI does not run this stack, as with the media stack; a CI job is
a follow-up, to be added only after this first apply has been read back.

## Part 3. Read it back (the apply is not proof)

Hetzner can store something other than what was sent, so compare against the read-back, with the bucket-admin key
(`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` set to it, `AWS_DEFAULT_REGION=nbg1`):

    aws --endpoint-url https://nbg1.your-objectstorage.com s3api get-bucket-versioning --bucket branchleft-release-records
    aws --endpoint-url https://nbg1.your-objectstorage.com s3api get-bucket-policy --bucket branchleft-release-records --output text

Versioning reads `Enabled`; the policy equals `renderReleaseRecordsPolicy('branchleft-release-records', keys)`.

Then the key probes. Each is run with that key's credentials in the environment, against a throwaway object
`release-records/v1/probe-<today>.json` that holds the text `probe`. Record the results on branchLeft/workspace#4493.

| Key (credentials in the environment) | Command                                                                 | Must                      |
| ------------------------------------ | ----------------------------------------------------------------------- | ------------------------- |
| writer                               | `s3api put-object` of the throwaway object                              | succeed                   |
| writer                               | `s3api put-object` of `elsewhere/probe.json`                            | be refused (AccessDenied) |
| writer                               | `s3api get-object`, `list-objects-v2`, `delete-object` of the throwaway | each be refused           |
| reader                               | `s3api get-object` and `list-objects-v2`                                | succeed                   |
| reader                               | `s3api put-object`, `delete-object`                                     | each be refused           |
| none (no credentials)                | `--no-sign-request s3api list-objects-v2`                               | be refused                |

Remove the throwaway object last, with the bucket-admin key (`s3api delete-object --version-id` for each version;
versioning keeps a delete marker otherwise).

If a probe differs, stop. Do not re-apply over it. Record the read-back on the issue and fix the program through a pull
request, not by hand in the Console.

## Part 4. The GitHub side (owner), before the first dispatch of `release-record.yml`

A job that names an environment that does not exist makes GitHub create it with no protection, so the two environments
are made first, limited to `main`. In `branchLeft/ghost-platform`:

    gh api --method PUT repos/branchLeft/ghost-platform/environments/release-record-signing -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method PUT repos/branchLeft/ghost-platform/environments/release-record-publish -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method POST repos/branchLeft/ghost-platform/environments/release-record-signing/deployment-branch-policies -f name=main -f type=branch
    gh api --method POST repos/branchLeft/ghost-platform/environments/release-record-publish/deployment-branch-policies -f name=main -f type=branch

The bucket key goes to `release-record-publish` only. Read each value into the shell and pass it on standard input, so
it never sits in a process list:

    read -rs V; printf '%s' "$V" | gh secret set RELEASE_RECORD_S3_ACCESS_KEY_ID --env release-record-publish --repo branchLeft/ghost-platform; unset V
    read -rs V; printf '%s' "$V" | gh secret set RELEASE_RECORD_S3_SECRET_ACCESS_KEY --env release-record-publish --repo branchLeft/ghost-platform; unset V

(`V` is the writer key's `access key id`, then its `secret key`, from the Proton Pass entry
`hetzner object storage / release-records-writer`.) The variables are not secret:

    gh variable set RELEASE_RECORD_S3_ENDPOINT --env release-record-publish --repo branchLeft/ghost-platform --body https://nbg1.your-objectstorage.com
    gh variable set RELEASE_RECORD_S3_REGION --env release-record-publish --repo branchLeft/ghost-platform --body nbg1
    gh variable set RELEASE_RECORD_S3_BUCKET --env release-record-publish --repo branchLeft/ghost-platform --body branchleft-release-records

## Part 5. The signing key (owner)

An Ed25519 key pair. The private half is a secret that only the signing job may read; the public half is not a secret,
and is what the publish job and, later, the ring controller trust.

    openssl genpkey -algorithm ed25519 -out release-record-signing.pem
    openssl pkey -in release-record-signing.pem -pubout -out release-record-signing.pub

Save `release-record-signing.pem` in Proton Pass as the entry `release-record / signing-key (ed25519)`. Then:

    gh secret set RELEASE_RECORD_SIGNING_KEY --env release-record-signing --repo branchLeft/ghost-platform < release-record-signing.pem
    gh variable set RELEASE_RECORD_PUBLIC_KEYS --env release-record-publish --repo branchLeft/ghost-platform < release-record-signing.pub
    rm -P release-record-signing.pem

`rm -P` overwrites and removes the local private key, so Proton Pass holds the only copy; do not run it before the entry
is saved. To rotate, make a new pair, add the new public key beside the old in `RELEASE_RECORD_PUBLIC_KEYS` (one PEM
after another), replace the secret, and drop the old public key once no record signed with it is still needed.

## What this does not do

- It does not give the ring controller its key or its trusted public key: that is the controller's own issue.
- Nothing dispatches the workflow yet.
- The bucket holds no record until the first dispatch. The writer key cannot read, so GitHub never sees the record
  again after the write; the reader key is how it is first seen.
