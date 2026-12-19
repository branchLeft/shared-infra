# shared-infra

Two live pieces of shared branchLeft infrastructure, plus the hostname
registry they share:

- **`mail/`** — the self-hosted mail delivery host (`mx1`), its own Pulumi
  project.
- **`hetzner/`** — the estate's network and host modules, and the edge VM
  (`edge1`) running Caddy and CrowdSec. See
  [`hetzner/README.md`](hetzner/README.md).
- **`sites.ts`** / **`siteTypes.ts`** at the repository root — the hostname
  registry `hetzner/edge/render.ts` and `hetzner/monitoring/render.ts` read.
  Adding a site is one entry here; see that file's own docstring.

> **What this repo does not carry.** `sites.ts` lists hostnames and where
> each is served from — nothing more. No member counts, no commercial terms,
> no personal data, and nothing identifying a tenant who has not agreed to
> appear. No secrets, no key material, no credentials, and no stack
> `encryptionsalt`: an operator supplies each of those out of band. A tenant
> who prefers not to be named is served from a hostname that does not name
> them, in their own infrastructure repository, and never appears here.

## Mail delivery host (`mail/`)

A second, separate Pulumi project lives at [`mail/`](mail/) —
`branchleft-mail`, its own `Pulumi.yaml`, own `package.json`, own stack. It
declares the Hetzner delivery host (`mx1`) and its firewall — a delivery host
needs outbound port 25 open, which the cloud this estate used to run on (since
destroyed) blocked unconditionally. It is a
separate project rather than a stack of the Hetzner network/estate program,
or resources added there, for three reasons: a different credential shape
(Hetzner API bearer token, scoped to its own hcloud project) with nothing
shared; a stack whose only two resources must never be perturbed by an
unrelated change; and both resources are hand-created and imported rather
than created by Pulumi, so keeping them isolated keeps a mistake here from
ever being able to propose replacing them.

See [`mail/RUNBOOK-import-mail-host.md`](mail/RUNBOOK-import-mail-host.md)
for the first-time import procedure, gated on the platform owner. Steady-state
applies happen in CI on merge to `main` — the `mail-plan`/`mail-apply` jobs
in `.github/workflows/ci.yml` preview, gate on the Hetzner delete guard,
pause for a human to read the plan, and apply. Hetzner's API is a plain
bearer token with no Workload Identity Federation equivalent, so the jobs
hold a long-lived token scoped to the mail hcloud project alone
(`HCLOUD_TOKEN_MAIL`) rather than a federated credential — the trade doc 14
§3.5 records.

## Operating the stacks in this repo

**CI applies each stack on merge to `main` that touches that stack's own
inputs. Do not hand-apply any of them** — general rule and rationale:
`standards/docs/infrastructure.md` IAC-1. A `changes` job in
`.github/workflows/ci.yml` traces each program's actual import graph to a
per-stack `paths:` filter, so an unrelated merge plans and applies nothing.
Each apply is a plan job whose `pulumi preview` output lands in the job
summary, then an apply job paused by its environment's approval rule
(`production`, `production-mail` for the mail stack alone, or `production-dns`
for the DNS stack alone, whose gate accepts a required-reviewer rule only and
is never routed; a Hetzner network or estate plan whose every change the spend
gate reads as free runs in `production-free`, which only the reviewer App
answers, and any plan the gate cannot read stays in `production`) until the plan has been read and approved —
`scripts/assert-no-hetzner-deletes.py` catches the destruction class
mechanically, the reviewer catches the plan that is green and still wrong.
The mail and DNS plan jobs read their credentials from an environment of
their own, `mail-plan` and `dns-plan`: main-only, no reviewer. The DNS token
can repoint the zone for the website, the edge and mail, so the DNS secrets
(`HCLOUD_TOKEN_DNS`, `HCLOUD_TOKEN_DEMO_DNS`, the demo domain's zone token,
`PULUMI_PASSPHRASE_HETZNER_DNS`, `PULUMI_SALT_HETZNER_DNS`) are set in
`dns-plan` and in `production-dns`, not at repository level. Both plan jobs
start on a push to `main` only, so a pull request or merge-queue run skips them
and no branch can read those secrets. The nightly drift check's dns job reads
the same secrets from `dns-plan` on `main` alone, and runs no apply.

The tenants stack (`hetzner/tenants/`, `hetzner-tenants-plan` and
`hetzner-tenants-apply`) is planned after the estate, whose outputs it reads, and
its apply always waits in `production`: it is never routed to `production-free`,
so the owner reads every tenants plan. Its credential scope is the tenants
project's own token and this stack's own passphrase, two repository
secrets (`HCLOUD_TOKEN_TENANTS`, `PULUMI_PASSPHRASE_HETZNER_TENANTS`)
that no other job reads (the stack's salt is read from its state at run
time), plus the state bucket's Object Storage key it shares with the estate.

The release-records stack (`hetzner/release-records/`, `hetzner-release-records-plan`
and `hetzner-release-records-apply`) makes the bucket that holds one signed release
record per accepted release. It is planned after the tenants apply, which shares its
`production` environment, and its apply always waits there for the owner: it is never
routed to `production-free`. The plan makes the stack on its first run. Its credential
scope is six repository secrets that no other job reads (its own passphrase, the
bucket-admin key's id and secret, and the three `PROJECT:ACCESS_KEY` identifiers of the
writer, the reader and the operator), plus the state bucket's Object Storage key it
shares with the estate and no Hetzner Cloud token. The apply ends by reading the bucket
back from Hetzner and failing on any difference from the program. The keys themselves
are made in the Hetzner Console, which has no API for them
(`hetzner/RUNBOOK-release-records-bucket.md`).

The promotion-ledger stack (`hetzner/promotion-ledger/`, `hetzner-promotion-ledger-plan`
and `hetzner-promotion-ledger-apply`) makes the public-read, non-listable bucket the ring
controller publishes its signed promotion ledger to, and the app hosts fetch it from. It is
planned after the release-records apply, which shares its `production` environment, and its
apply always waits there for the owner. Its credential scope is five repository secrets that
no other job reads (its own passphrase, the bucket-admin key's id and secret, and the two
`PROJECT:ACCESS_KEY` identifiers of the writer and the operator), plus the state bucket's
Object Storage key it shares with the estate and no Hetzner Cloud token. The writer's own
secret key is made in the Hetzner Console and held by the controller on ops1, never by CI
(`hetzner/RUNBOOK-promotion-ledger-bucket.md`).

```bash
pnpm install --frozen-lockfile
pnpm exec tsc --noEmit                        # what CI type-checks with
```

## Merging

Merge with **Merge when ready** (the merge queue), never **Merge pull
request**. A merge that bypasses the queue starts an `Ansible delivery` run
whose actor is the merger, and the `ansible-hosts` environment's
`prevent_self_review` rule stops that merger approving it, which also blocks
every later apply. A merge through the queue runs as `github-merge-queue[bot]`,
and its apply can be approved.

Base every pull request on `main`, never on another pull request's branch.
`ci.yml` runs on pull requests that target `main` only, so a pull request
based on another pull request's branch gets every check except `ci.yml`'s jobs
(type-check, test, validate). Those have not run until it is retargeted to
`main`.

## Related documents

- [`RUNBOOK-edge-state-move.md`](RUNBOOK-edge-state-move.md) — history: one
  past Pulumi state move and its policy drift incident (appendix A). Nothing
  in it is actionable any more.
- [`hetzner/RUNBOOK-existing-stack-migration.md`](hetzner/RUNBOOK-existing-stack-migration.md)
  — history: the one-way move of every stack in the estate off the retired
  shared KMS secrets provider and off `gs://` state. Every stack in
  `scripts/pulumi-stack-inventory.json` is on the passphrase provider now.
- `PULUMI-BACKEND-INVENTORY.md` — the state-backend enumeration across the
  repos that still have Pulumi programs.

## License

Source-available under the PolyForm Shield License 1.0.0. See [LICENSE](LICENSE).
