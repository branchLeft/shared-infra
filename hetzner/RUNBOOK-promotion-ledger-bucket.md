# RUNBOOK: the promotion-ledger bucket

Stack `branchleft-hetzner-promotion-ledger` (`hetzner/promotion-ledger/Pulumi.yaml`, program `hetzner/promotionLedger.ts`).
Creates `branchleft-promotion-ledger` in `nbg1`: public for reads, never listable, versioned, never force-destroyed,
with the access policy from `hetzner/promotionLedgerBucket.ts`. Issue: the promotion ledger bucket (part of
the wider promotion ledger work). Design: the private promotion ledger publication note.

What it is for. The ring controller on ops1 signs a promotion ledger and writes two objects into the folder
`promotion-ledger/v1/`: `ledger.json` and `ledger.json.sig`. `promote_host` on an app host fetches both over https,
checks the signature with `ssh-keygen -Y verify` against the one key its role placed, and only then acts. The address is
the bucket's path-style address on the Object Storage endpoint, which `promotionLedgerUrl()` in the program's policy
module builds:

    https://nbg1.your-objectstorage.com/branchleft-promotion-ledger/promotion-ledger/v1/ledger.json

GitHub is not in the path. The signature, not the address, is what makes the ledger trusted: if the policy were widened
to let anyone write, the host would still refuse every file the controller's key did not sign. The controller's code
is `ghost-platform/services/ring-controller/` (`ledgerS3Sink.ts`).

Two named keys, each alone in a Hetzner project of its own, because object ownership is by project:

| Key      | Held by                    | May                                                                           |
| -------- | -------------------------- | ----------------------------------------------------------------------------- |
| anyone   | no key at all              | `GetObject` and `GetObjectVersion` under `promotion-ledger/v1/`, never a list |
| writer   | the ring controller (ops1) | `PutObject` under `promotion-ledger/v1/`, nothing else                        |
| operator | the bucket-admin key       | configure and delete                                                          |

## What the gated apply does, and what it cannot

CI applies this stack like the others (`.github/workflows/ci.yml`, `.github/workflows/ci.md`): a merge to `main` that
touches the stack's inputs starts `hetzner-promotion-ledger-plan`, which makes the stack on its first run, sets its
configuration from the secrets of Part 2, and writes the real plan to its job summary. `hetzner-promotion-ledger-apply`
then waits in `production` for the owner, applies, and ends by reading the bucket back from Hetzner and probing the public folder anonymously (Part 4). Nobody runs
`pulumi` against this stack by hand, and the stack's passphrase, bucket-admin key and key identifiers reach no
workstation. It runs after the release-records apply, because both applies wait in `production` and one approval
releases every job waiting in an environment for a run.

It cannot do the rest, each for a reason:

- Hetzner has no API for projects or S3 keys, so the writer key is made in the Console (Part 1), and Hetzner shows a
  secret key once. No Pulumi resource can make a key.
- A repository secret, an environment and a protection rule are GitHub settings: the owner's (Part 2).
- The writer's secret key is held by the ring controller on ops1 alone, never by the apply, so the key probes (Part 4)
  cannot run in it.
- The apply is paused in `production` for the owner, and its first run is the owner's by rule: a bucket's settings and
  a stack's first deploy are on the never-list in `AUTHORISATIONS.md`, and the spend gate does not class an object
  storage resource as free, so the reviewer App never answers this stack.

Cost. None added. Hetzner bills Object Storage once per account whatever the number of buckets or projects
(the private storage decision record, Decision 1, "Cost"). The ledger is two objects of a few kilobytes, and
the version history grows by two small objects a day at most. The writer's project counts towards the account's limit
of 20 projects, and its key towards the 200 credentials.

## Part 1. Make the writer key (Hetzner Console, owner)

The bucket-admin key already exists (`branchLeft storage`).

1. Console, new project `branchLeft promotion-ledger writer`. Object Storage, Security, generate credentials. Save the
   secret key in Proton Pass as the entry `hetzner object storage / promotion-ledger-writer`, fields `access key id`
   and `secret key`. Note the project's numeric id.

The key lives alone in its project. The program refuses the writer and the operator in one project, or the same key
twice. Good looks like: Console shows one new project holding one Object Storage credential, and the Proton Pass entry
holds both fields.

## Part 2. Give the gated apply its credentials (owner, once, before the PR that adds the jobs merges)

In `branchLeft/shared-infra`, make the environment `promotion-ledger-plan`: deployments from `main` only, no required
reviewer (the plan runs unattended after a merge). The apply uses the existing `production` environment.

    gh api --method PUT repos/branchLeft/shared-infra/environments/promotion-ledger-plan -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
    gh api --method POST repos/branchLeft/shared-infra/environments/promotion-ledger-plan/deployment-branch-policies -f name=main -f type=branch

Then five repository secrets. Read each value into the shell and pass it on standard input, so it never sits in a
process list or in history:

| Secret                                            | Value                                                                                                                                      |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `PULUMI_PASSPHRASE_HETZNER_PROMOTION_LEDGER`      | A new high-entropy passphrase, kept per `RUNBOOK-new-stack.md` ("Before you start", item 3, and step 3: password manager first, read back) |
| `PROMOTION_LEDGER_BUCKET_ADMIN_ACCESS_KEY_ID`     | Entry `hetzner object storage / branchleft-storage / bucket-admin`, field `access key id`                                                  |
| `PROMOTION_LEDGER_BUCKET_ADMIN_SECRET_ACCESS_KEY` | The same entry, field `secret key`                                                                                                         |
| `PROMOTION_LEDGER_ADMIN_KEY`                      | `PROJECT:ACCESS_KEY` of the bucket-admin key: the project's numeric id, one colon, the access key id                                       |
| `PROMOTION_LEDGER_WRITER_KEY`                     | `PROJECT:ACCESS_KEY` of the writer key from Part 1                                                                                         |

    read -rs V; printf '%s' "$V" | gh secret set PROMOTION_LEDGER_WRITER_KEY --repo branchLeft/shared-infra; unset V

(one such line per secret, with its own name). The two `PROJECT:ACCESS_KEY` values are identifiers, not secrets; they
are secrets here only because they name every principal the policy admits and stay out of the repository.

Only `hetzner-promotion-ledger-plan` and `hetzner-promotion-ledger-apply` may name these secrets, and
`scripts/test_ci_apply_environments.py` fails any other job that does. Merging the PR that adds the jobs before these
exist makes the plan job fail at "Verify the deploy secrets are present", which changes nothing; after they exist,
re-run that failed job. Good looks like: `gh secret list --repo branchLeft/shared-infra` shows the five names, and the
environment `promotion-ledger-plan` lists one branch policy, `main`.

## Part 3. The apply (the gated apply; the owner reads and approves)

On the first merge after Part 2, the plan job makes the stack (empty), previews, and writes the plan to its summary. The
owner reads it before approving the apply in `production`. It must show one bucket (its lifecycle rule is on the bucket), one ACL, one versioning
and one policy resource, and no delete or replace. The delete guard (`scripts/assert-no-hetzner-deletes.py`)
refuses a delete or replace of the bucket or its versioning, and `forceDestroy` is false, so a bucket that holds a
ledger is never removed by an apply.

The apply's last step, `Read the bucket back from Hetzner and compare it with the program`, refreshes every resource
from the live bucket and fails on any difference from the program. Hetzner can store something other than what was
sent, so a red there is the signal to stop: do not re-apply over it. Record it on the tracking issue for this bucket and fix the
program through a pull request, not by hand in the Console.

## Part 4. Anonymous probes (automatic, in the apply)

The apply reads the bucket back (its read-back step), then runs `scripts/promotion_ledger_probe.py` with no
credential at all. Three probes, each one line in the job log:

| Probe                                  | Must answer |
| -------------------------------------- | ----------- |
| anonymous get of the read-check object | 200         |
| anonymous list of the folder           | 403         |
| anonymous list of the bucket           | 403         |

The read-check object is `promotion-ledger/v1/read-check.txt`: a small fixed text the stack itself puts under the folder
in the same apply, so it exists before the first publish. It is not a ledger, no host reads it, and the controller never
writes it. Why not the ledger object: before the first publish that object is missing, and Ceph answers 403 for a missing
key when anonymous listing is denied, so a 404 or 403 would not tell a working read grant from a broken one. The read
check's 200 proves the grant applies; a 403 there means it does not.

Good looks like: the apply's job log shows three `PASS` lines. A `FAIL` means the public policy differs from the
program. Do not re-apply over it; record it on the tracking issue for this bucket and fix the program through a pull request,
as in Part 3.

Writer behaviour is not probed live. The first publish by the ring controller proves that the writer can put under
the folder, and the policy tests (`hetzner/promotionLedgerBucket.test.ts`) hold the rules the program writes: the
writer may put under the folder and nothing else. No owner step is needed for this part.

## Part 5. The writer key (owner, once, on ops1)

The writer key reaches ops1 as a host input, the way every ops1 secret does (`ansible/tools/README.md`). The owner
types it once; the pull then writes the controller's key file, owned by `ring-controller`, mode `0400`, from
`ring_controller_host` (`ansible/roles/ring_controller_host/README.md`, "The ledger's host side"). The endpoint is
the role's default, so no owner file changes.

1. After the ops1 apply that delivers the seed tool and the host input row (the host_inputs row PR, owner-merged),
   run as root on ops1:

   ```text
   sudo python3 -I /var/lib/pull-trigger/current/ansible/tools/seed_host_inputs.py --host ops1 --set ring_controller_host_ledger_writer_key
   ```

2. At the hidden prompt, type one line: the Proton Pass entry `hetzner object storage / promotion-ledger-writer`,
   field `access key id`, one space, then field `secret key`. The tool prints the key name and nothing else, and it
   writes nothing if the line is not two tokens split by one space.
3. The next ops1 apply writes the file. Good looks like: `sudo ls -l /etc/branchleft/ring-controller/ledger-writer.key`
   shows `-r-------- 1 ring-controller ring-controller`, and `sudo wc -l` on it prints `2`.

Until step 2, the key is unset: the role writes no file, the controller refuses its tick and publishes nothing, and
ops1's run goes on.

## Part 6. Turn on the app host (not on this ledger's owner list)

Not needed for the ledger to publish. When the app host should read the ledger, the owner sets
`promote_host_ledger_url` in `ansible/owner_vars/app1.yml` to the address at the top of this runbook, and
`promote_host_signer_key` to the `ssh-ed25519` line derived from the public half the `ring_controller_host` role
printed on ops1 (`ghost-platform/services/ring-controller`, `sshPublicKeyLine`). That is what turns the app host's
timer on (its own tracking issue). Taken as its own step, later, once the first ledger is published.

## What this does not do

- It does not decide what the ledger says. That is adapter 4 (its own tracking issue).
- It does not make the key or place it: Hetzner has no API for projects or keys, and the secret key is shown once.
- The bucket holds no ledger until the controller first publishes. An anonymous GET of the address before then is
  refused or not found (the bucket is not listable, and an object store may answer a missing object with the same
  refusal as a forbidden one). The host treats either as no ledger and changes nothing.
