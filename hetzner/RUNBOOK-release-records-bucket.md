# RUNBOOK: the release-records bucket

Stack `branchleft-hetzner-release-records` (`hetzner/release-records/Pulumi.yaml`, program `hetzner/releaseRecords.ts`).
Creates `branchleft-release-records` in `nbg1`: private, versioned, never force-destroyed, with the access policy from
`hetzner/releaseRecordsBucket.ts`. Issue: branchLeft/workspace#4493.

What it is for. One writer puts one signed release record per accepted release into the folder `release-records/v1/`,
and the ring controller on ops1 reads it. The writer is the `publish` job of the Release record workflow in
`branchLeft/ghost-platform`, which holds the write-only key as secrets of the GitHub environment
`release-record-publish`: GitHub pushes the record to our storage, and nothing on our servers asks GitHub for it (the
owner's decision of 4 December 2026, [comment](https://github.com/branchLeft/workspace/issues/4285#issuecomment-7422664632),
which keeps the route of 28 November, [comment](https://github.com/branchLeft/workspace/issues/4285#issuecomment-7246322380)).
The bucket and its policy name a writer key, not a holder. The record, its signature and the reader are
`ghost-platform/services/release-record/`.

Three keys, each alone in a Hetzner project of its own, because object ownership is by project:

| Key      | Held by                                                                   | May                                                   |
| -------- | ------------------------------------------------------------------------- | ----------------------------------------------------- |
| writer   | GitHub environment `release-record-publish` (`branchLeft/ghost-platform`) | `PutObject` under `release-records/v1/`, nothing else |
| reader   | the ring controller (ops1)                                                | read and list; never write or delete                  |
| operator | the bucket-admin key                                                      | configure and delete                                  |

## What the gated apply does, and what it cannot

CI applies this stack like the others (`.github/workflows/ci.yml`, `.github/workflows/ci.md`): a merge to `main` that
touches the stack's inputs starts `hetzner-release-records-plan`, which makes the stack on its first run, sets its
configuration from the secrets of Part 2, and writes the real plan to its job summary. `hetzner-release-records-apply`
then waits in `production` for the owner, applies, and ends by reading the bucket back from Hetzner. Nobody runs
`pulumi` against this stack by hand, and the stack's passphrase, bucket-admin key and key identifiers reach no
workstation.

The gated apply does the apply, the stack init, the plan reading and the read-back of versioning, ACL, lifecycle and
policy (the old Parts 2 and 3). It cannot do the rest, each for a reason:

- Hetzner has no API for projects or S3 keys, so the keys are made in the Console (Part 1), and Hetzner shows a secret
  key once. No Pulumi resource can make a key.
- A repository secret, an environment and a protection rule are GitHub settings: the owner's (Parts 2 and 5).
- The writer's secret key is held by the `release-record-publish` GitHub environment and the reader's by the ring
  controller, never by the apply, so the key probes (Part 4) cannot run in it.
- The apply is paused in `production` for the owner, and its first run is the owner's by rule: a bucket's settings and
  a stack's first deploy are on the never-list in `AUTHORISATIONS.md`, and the spend gate does not class an object
  storage resource as free, so the reviewer App never answers this stack.

Cost. None added. Hetzner bills Object Storage once per account whatever the number of buckets or projects
(`ghost-platform-docs/21-storage-decision.md`, Decision 1, "Cost"), and an empty project holds nothing billable. The
bucket holds a few kilobytes a release, far inside the included terabyte. The two key projects count towards the
account's limit of 20 projects, and the keys towards its 200 credentials.

## Part 1. Make the two keys (Hetzner Console, owner)

The bucket-admin key already exists (`branchLeft storage`).

1. Console, new project `branchLeft release-records writer`. Object Storage, Security, generate credentials. Save the
   secret key in Proton Pass as the entry `hetzner object storage / release-records-writer / writer-key`, fields `access key id`
   and `secret key`. Note the project's numeric id.
2. The same for a second project, `branchLeft release-records reader`, entry
   `hetzner object storage / release-records-reader / reader-key`.

Each key lives alone in its project. The program refuses two keys in one project, or the same key twice.

## Part 2. Give the gated apply its credentials (owner, once, before the PR that adds the jobs merges)

In `branchLeft/shared-infra`, make the environment `release-records-plan`: deployments from `main` only, no required
reviewer (the plan runs unattended after a merge). The apply uses the existing `production` environment.

    gh api --method PUT repos/branchLeft/shared-infra/environments/release-records-plan -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method POST repos/branchLeft/shared-infra/environments/release-records-plan/deployment-branch-policies -f name=main -f type=branch

Then six repository secrets. Read each value into the shell and pass it on standard input, so it never sits in a
process list or in history:

| Secret                                           | Value                                                                                                                                      |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `PULUMI_PASSPHRASE_HETZNER_RELEASE_RECORDS`      | A new high-entropy passphrase, kept per `RUNBOOK-new-stack.md` ("Before you start", item 3, and step 3: password manager first, read back) |
| `RELEASE_RECORDS_BUCKET_ADMIN_ACCESS_KEY_ID`     | Entry `hetzner object storage / branchleft-storage / bucket-admin`, field `access key id`                                                  |
| `RELEASE_RECORDS_BUCKET_ADMIN_SECRET_ACCESS_KEY` | The same entry, field `secret key`                                                                                                         |
| `RELEASE_RECORDS_ADMIN_KEY`                      | `PROJECT:ACCESS_KEY` of the bucket-admin key: the project's numeric id, one colon, the access key id                                       |
| `RELEASE_RECORDS_WRITER_KEY`                     | `PROJECT:ACCESS_KEY` of the writer key from Part 1                                                                                         |
| `RELEASE_RECORDS_READER_KEY`                     | `PROJECT:ACCESS_KEY` of the reader key from Part 1                                                                                         |

    read -rs V; printf '%s' "$V" | gh secret set RELEASE_RECORDS_WRITER_KEY --repo branchLeft/shared-infra; unset V

(one such line per secret, with its own name). The three `PROJECT:ACCESS_KEY` values are identifiers, not secrets; they
are secrets here only because they name every principal the policy admits and stay out of the repository.

Only `hetzner-release-records-plan` and `hetzner-release-records-apply` may name these secrets, and
`scripts/test_ci_apply_environments.py` fails any other job that does. Merging the PR that adds the jobs before these
exist makes the plan job fail at "Verify the deploy secrets are present", which changes nothing; after they exist,
re-run that failed job.

## Part 3. The apply (the gated apply; the owner reads and approves)

On the first merge after Part 2, the plan job makes the stack (empty), previews, and writes the plan to its summary. The
owner reads it before approving the apply in `production`. It must show one bucket, one ACL, one versioning, one
lifecycle and one policy resource, and no delete or replace. The delete guard (`scripts/assert-no-hetzner-deletes.py`)
refuses a delete or replace of the bucket or its versioning, and `forceDestroy` is false, so a bucket that holds
records is never removed by an apply.

The apply's last step, `Read the bucket back from Hetzner and compare it with the program`, refreshes every resource
from the live bucket and fails on any difference from the program. Hetzner can store something other than what was
sent, so a red there is the signal to stop: do not re-apply over it. Record it on branchLeft/workspace#4493 and fix the
program through a pull request, not by hand in the Console.

## Part 4. Probe the keys (owner, after the first apply; kept by hand)

Kept by hand because it needs the writer's and the reader's secret keys, which the apply never holds. Each probe is run
with that key's credentials in the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION=nbg1`,
`--endpoint-url https://nbg1.your-objectstorage.com`), against a throwaway object `release-records/v1/probe-<today>.json`
that holds the text `probe`. Record the results on branchLeft/workspace#4493.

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

## Part 5. Where the writer key goes (owner)

The writer is a GitHub environment: the owner's decision of 4 December 2026 on [ISSUE branchLeft/workspace#4285](https://github.com/branchLeft/workspace/issues/4285)
([comment](https://github.com/branchLeft/workspace/issues/4285#issuecomment-7422664632)) keeps the 28 November route, in which GitHub hands a
signed record to our storage. The steps below put the writer key in the `release-record-publish` environment of
`branchLeft/ghost-platform`, where only the `publish` job of its Release record workflow reads it. The key can only
write under `release-records/v1/` (it is the writer key of this bucket's policy), so a leak of it cannot read or delete
a record.

A job that names an environment that does not exist makes GitHub create it with no protection, so the two environments
are made first, limited to `main`, with no required reviewer. In `branchLeft/ghost-platform`:

    gh api --method PUT repos/branchLeft/ghost-platform/environments/release-record-signing -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method PUT repos/branchLeft/ghost-platform/environments/release-record-publish -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method POST repos/branchLeft/ghost-platform/environments/release-record-signing/deployment-branch-policies -f name=main -f type=branch
    gh api --method POST repos/branchLeft/ghost-platform/environments/release-record-publish/deployment-branch-policies -f name=main -f type=branch

The bucket key goes to `release-record-publish` only. Read each value into the shell and pass it on standard input, so
it never sits in a process list:

    read -rs V; printf '%s' "$V" | gh secret set RELEASE_RECORD_S3_ACCESS_KEY_ID --env release-record-publish --repo branchLeft/ghost-platform; unset V
    read -rs V; printf '%s' "$V" | gh secret set RELEASE_RECORD_S3_SECRET_ACCESS_KEY --env release-record-publish --repo branchLeft/ghost-platform; unset V

(`V` is the writer key's `access key id`, then its `secret key`, from the Proton Pass entry
`hetzner object storage / release-records-writer / writer-key`.) The variables are not secret:

    gh variable set RELEASE_RECORD_S3_ENDPOINT --env release-record-publish --repo branchLeft/ghost-platform --body https://nbg1.your-objectstorage.com
    gh variable set RELEASE_RECORD_S3_REGION --env release-record-publish --repo branchLeft/ghost-platform --body nbg1
    gh variable set RELEASE_RECORD_S3_BUCKET --env release-record-publish --repo branchLeft/ghost-platform --body branchleft-release-records

Kept by hand: the writer's secret key is shown once, in the Console, so it is placed by the owner, once, in
`release-record-publish`.

## Part 6. The signing key (owner)

An Ed25519 key pair. The private half is a secret that only the signing job may read; the public half is not a secret,
and is what the publish job and, later, the ring controller trust.

    openssl genpkey -algorithm ed25519 -out release-record-signing.pem
    openssl pkey -in release-record-signing.pem -pubout -out release-record-signing.pub

Save `release-record-signing.pem` in Proton Pass as the entry `openssl / release-record / signing-key`. Then:

    gh secret set RELEASE_RECORD_SIGNING_KEY --env release-record-signing --repo branchLeft/ghost-platform < release-record-signing.pem
    gh variable set RELEASE_RECORD_PUBLIC_KEYS --env release-record-publish --repo branchLeft/ghost-platform < release-record-signing.pub
    rm -P release-record-signing.pem

`rm -P` overwrites and removes the local private key, so Proton Pass holds the only copy; do not run it before the entry
is saved. To rotate, make a new pair, add the new public key beside the old in `RELEASE_RECORD_PUBLIC_KEYS` (one PEM
after another), replace the secret, and drop the old public key once no record signed with it is still needed. Kept by
hand: the private key is generated and held where only the owner can see it.

## What this does not do

- It does not give the ring controller its key or its trusted public key: that is the controller's own issue.
- Nothing dispatches the workflow yet.
- The bucket holds no record until the first dispatch. The writer key cannot read, so the writer never sees the record
  again after the write; the reader key is how it is first seen.
