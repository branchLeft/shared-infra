# provisioning_controller_host

This role makes the host side of the tenant provisioning controller on `ops1`: a service account of
its own, an SSH key made on the host that never leaves it, the approval trigger (a path unit and a
timer that run the controller's executor for every recorded approval that has not completed), the
controller's configuration, and the demo tenant's register entry. It prints the key's public half so
the people who must trust it can be told which key to trust.

**The units are inert until the bundle digest input is set.** With the digest empty the role installs
all three unit files, holds them disabled and stopped, and installs no bundle. Setting the digest
(and the route inputs it needs, below) is the one step that turns the trigger on. Nothing here
depends on the controller's bundle being published: the role installs, and the service waits for its
inputs.

This README follows the order the standard sets for a role README (ANS-14).

## What the role does, and what it does not

The provisioning controller (ghost-platform `services/provisioning-controller`) takes one approval
from a ledger and runs the steps that make a tenant: it reaches the tenant host over SSH through two
jump hosts, and calls three small programs for the steps that have no product code of their own.
This role puts `ops1` in the state the controller needs. It does not build the controller, does not
run it by hand, and has no agent in the loop. It does not give the key any network reach: the
per-key jump lists are separate work. It does not make the ledger (the approvals relay copies the
provisioning API's approvals into it, see "The approval relay"), and it does not rotate the key.

The role:

1. Checks, and never makes or changes, `/etc/branchleft`, `/opt/branchleft` and
   `/var/lib/branchleft`: each must be a real directory that is root's and that group and others
   cannot write.
2. Makes the system account and group `provisioning-controller` (no login shell, no home).
3. Makes the directories it owns: the config directory (root's), the release directories, and the
   state, inputs and escrow directories (the account's, mode `0700`).
4. Calls one module, `provisioning_controller_host_ssh_key`, which generates the SSH key if it is
   absent and leaves an existing one exactly as it is (see "How the key is made").
5. Writes the key's public half, which the module returns, to `ssh.pub` (root's, `0444`) and prints
   it in a `debug` task, which is the recorded, non-secret output of the first apply.
6. When a digest is set: downloads the bundle held to that digest, unpacks it into a release
   directory named by the digest, requires `bin/provisioning-controller` to be a root-owned
   executable, and only then points `current` at the release.
7. Installs the pass program and the steps program, `config.json`, `register.json`, `ssh_config`
   and `known_hosts`, the controller's two input files (see "The controller's input files"), then the
   three units, and holds the path and timer on or off by the digest.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares eleven inputs, and eight for the customer stack (see [the database switch](#the-database-switch)). Eight of the eleven are public values
that the owner sets in `ansible/owner_vars/ops1.yml`, a file only the owner merges: the bundle
digest and URL, the four pinned host keys, and the storage gateway's URL and CA certificate. All
eight default to empty.

The other three, the jump account names (`edge1_jump_user`, `edget_jump_user`) and the demo tenant's owner address (`demo_tenant_owner_email`, see "The controller's input files"), are **host inputs**:
the account names are held out of this repository and every log, so they reach the role only through
ops1's private inputs file, read by the `host_inputs` loader before this role runs (the same way
`ci_jump_user` reaches edge1 and edge-t). They have no default and are not required. The loader sets
each only when the owner has seeded it; until then the role reads it as unset (empty). All three are
listed in `host_inputs_optional_by_host` for ops1 in `roles/host_inputs/vars/main.yml`, and the
owner seeds them with `seed_host_inputs.py` (see `ansible/tools/README.md`).

| Variable (prefix `provisioning_controller_host_`)                               | Where it comes from                                | Meaning                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bundle_sha256`                                                                 | `owner_vars/ops1.yml`                              | SHA-256 of the controller bundle, 64 lowercase hex. Empty = off                                                                                                                                                                               |
| `bundle_url`                                                                    | `owner_vars/ops1.yml`                              | The https URL the bundle is fetched from, with no credential                                                                                                                                                                                  |
| `edge1_jump_user`, `edget_jump_user`                                            | host input of ops1 (private inputs file, optional) | The user to log in as on the two jump hosts; never shown                                                                                                                                                                                      |
| `demo_tenant_owner_email`                                                       | host input of ops1 (private inputs file, optional) | The address of the demo tenant's Ghost owner; never shown                                                                                                                                                                                     |
| `edge1_host_key`, `edget_host_key`                                              | `owner_vars/ops1.yml`                              | Pinned ssh-ed25519 host key of each jump host                                                                                                                                                                                                 |
| `app_t1_host_key`, `db_t1_host_key`                                             | `owner_vars/ops1.yml`                              | Pinned ssh-ed25519 host key of the tenant app and database hosts                                                                                                                                                                              |
| `storage_gateway_url`, `storage_gateway_ca_certificate`                         | `owner_vars/ops1.yml`                              | Gateway admin origin and its public CA certificate. Both or neither                                                                                                                                                                           |
| `customer_size`                                                                 | `defaults/main.yml`                                | Customer stack size: `small`, `standard` or `large`. Switch on only                                                                                                                                                                           |
| `customer_database_host`, `customer_database_port`                              | `defaults/main.yml`                                | Tenants' database host (db-t1's address) and port (3306). Switch on only                                                                                                                                                                      |
| `customer_s3_region`, `customer_s3_endpoint`                                    | `defaults/main.yml`                                | The media buckets' region and https endpoint (`hetzner/mediaBuckets.ts`), no trailing slash. Required with the switch on. Set in the role's defaults, not in `owner_vars/`: `check_enrolment.py` refuses any other key in a host's owner file |
| `customer_gateway_address`, `customer_gateway_region`, `customer_media_address` | `defaults/main.yml` (empty)                        | Optional. Written to the configuration only when set                                                                                                                                                                                          |

The six route inputs (the four host keys and the two names) are all set or all empty: some but not
all stops the run, naming the input and never its value. A digest needs all six (a bundle that could
not reach the tenant host would have nothing to run for). A digest set while any of the six is unset
is refused, and the refusal names the two host inputs and the owner_vars keys without showing a value.
The route is ops1 to edge1 (`10.20.1.10`), then edge-t at its public address `94.130.108.53` (the
address edge1's controller key permits; edge-t's private `10.20.1.210` is not reachable from edge1),
then app-t1 (`10.20.1.201`) or db-t1 (`10.20.1.200`), which edge-t's controller key permits.
`checks/test_ci_jump_hosts.py` fails if any hop is not in the previous hop's permitted destinations.
Each input has its own check, and the patterns are in `vars/main.yml`. The paths, names, modes and
route addresses (edge1, edge-t, app-t1 and db-t1) are constants in `vars/main.yml`, not inputs.
The customer stack's own addresses are defaults, which a caller can override: its database host,
`customer_database_host`, takes db-t1's constant, the storage region and endpoint are the media buckets', and the three
optional ones are empty until set.

## The storage gateway's admin key

Made on every apply, whether or not `storage_gateway_url` and `storage_gateway_ca_certificate` are set. The
role makes the controller's Ed25519 admin key on the host (`library/provisioning_controller_host_gateway_key.py`,
a copy of the ring controller's key module with the owner changed: the key is the controller's account's,
mode 0400, in `/etc/branchleft/provisioning-controller/storage-gateway`, which root owns and the account
cannot write). It never leaves the host, and nothing in the role removes it. The public half is the base64
of its 32 raw bytes, written to `/etc/branchleft/provisioning-controller/storage-gateway.pub` (0444) and
printed by a debug task. The key waits for the account it names: on a fresh host in check mode, where the
account does not exist yet, the key, its folder and the public half are skipped and made on the next apply.

Only the configuration waits for the gateway. Set both inputs, and the role writes the CA certificate as the
account's file (0444) and adds a `storageGateway` section to the controller's configuration
(`uploadCeilingMib` is 128, a role variable). The section needs the route, so the role refuses it while the
route inputs are unset. With the inputs empty, the rendered configuration is byte-for-byte what it was
(`tests/unit/test_provisioning_controller_host_gateway.py` pins it).

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; no collection beyond `ansible.builtin`.
- Debian 13 with Python 3.13 and systemd 247 or later (`LoadCredential=`). The key module derives the
  public half itself and needs no cryptography library and no OpenSSH.
- `/etc/branchleft` made by `host_inputs`, and the other two parents by the roles before this one.
- Only `ops1` may apply it, by the owner's host-role list (rule R9).

## What it changes on a host

| Path                                                               | Owner                                 | Mode   | What                                                  |
| ------------------------------------------------------------------ | ------------------------------------- | ------ | ----------------------------------------------------- |
| `provisioning-controller` (account and group)                      | system                                |        | No login, no home                                     |
| `/etc/branchleft/provisioning-controller`                          | root                                  | `0755` | Config directory                                      |
| `.../ssh`                                                          | root                                  | `0700` | Holds the key and nothing else                        |
| `.../ssh/id_ed25519`                                               | root                                  | `0400` | The private key (Ed25519, OpenSSH)                    |
| `.../ssh.pub`                                                      | root                                  | `0444` | The public half, one `authorized_keys` line           |
| `.../config.json`                                                  | `provisioning-controller`             | `0600` | The run configuration                                 |
| `.../register.json`                                                | `provisioning-controller`             | `0644` | The demo tenant's register entry                      |
| `.../ssh_config`, `.../known_hosts`                                | root                                  | `0644` | Only with the route inputs set                        |
| `/etc/branchleft/provisioning-controller/stack.json`               | root, group `provisioning-controller` | `0640` | Public: the slot's size, mail flag, environment       |
| `/etc/branchleft/provisioning-controller/secrets.json`             | root, group `provisioning-controller` | `0640` | Template and owner address; only with the address set |
| `/var/lib/branchleft/provisioning-controller`, `inputs`, `escrow`  | `provisioning-controller`             | `0700` | State, the controller's inputs, escrow                |
| `/opt/branchleft/provisioning-controller`, `releases`              | root                                  | `0755` | Base and releases directories                         |
| `/var/lib/branchleft/provisioning-controller-exporter`             | `provisioning-controller`             | `0755` | The stopped-run sample, read by node_exporter         |
| `.../provisioning-controller-pass`, `-steps`                       | root                                  | `0755` | The two programs this role ships                      |
| `.../releases/<sha256>`, `.../current`                             | root                                  | link   | Only when a digest is set                             |
| `/etc/systemd/system/provisioning-controller.{service,path,timer}` | root                                  | `0644` | The three units                                       |

Nothing else. A canary test holds that no path outside these changes.

## The controller's input files

The controller reads two files from the configuration folder before it sends the app host's `secrets`
and `stack` verbs (`sshEntry.inputs` in `config.json`), and stops the run, as `step-failed` at
`render-host-secrets`, when either is missing or refused. It writes neither. This role delivers them
for the one slot the register names, so no person touches a tenant to give the controller its inputs.

- `stack.json` is `files/stack.json`, public: `{ SLOT: { size, mail, environment, owner } }`.
  `environment` is the Ghost environment the render core renders for the slot, with each reference
  to a secret written as `{ "secret": NAME }`, which the host turns back into a reference to a key
  of the tenant's secrets file. `owner` is a display name and a site title, no address. The values
  are read from `render-core/test/golden/demo-tenant.compose.yml` in branchLeft/ghost-platform
  (commit 8c7f410a); a change there is a deliberate edit of this file.
- `secrets.json` is `{ "template": TEXT, "literals": { SLOT: { "GHOST_OWNER_EMAIL": ADDRESS } } }`.
  The template is the render core's secrets template for the slot (key names, no value, held to its
  sha256 by a test). The controller makes every value itself (the database password from db-t1,
  placeholders for the object-store keys, random text for the rest) except the owner's address, which
  no program can make. That address is the host input `provisioning_controller_host_demo_tenant_owner_email`
  of ops1, seeded once for the estate with `seed_host_inputs.py --host ops1 --set KEY`. It is in no file
  of the repository and in no log: the task that writes the file is `no_log` with its diff off, and
  while the input is unset the role writes no secrets file and says so (a stated skip, not a pass).
- A second tenant needs its own entry in both files and its own address. That is a change to this
  role, so it is not the path for tenants beyond the demo slot: for them the controller is to derive
  the same inputs from the approval and the register, which is separate work.

## The approval relay

The provisioning API writes its recorded approvals into its own state directory
(`/var/lib/branchleft/control-plane/provisioning/approvals.json`), which only its container can enter.
`provisioning-controller-relay.path` starts `provisioning-controller-relay.service` when that file
changes, and the service also runs once at boot. The service runs the relay program as root, which
reads the API's file without following a link, refuses a file another uid owns or a malformed entry,
and adds the entries the controller's ledger does not yet hold. The ledger is replaced by a temporary
file renamed into place, owned by `provisioning-controller` with mode 0644. The ledger follows
the API's file: an approval the file no longer lists is removed from the ledger (the API clears an
approval when its run fails), and an approval the file lists that the ledger lacks is added. An id
held with different content is refused and nothing is written. An absent file removes nothing,
because only a file the API wrote can remove an approval. When no entry is added or removed, nothing
is written at all, so the controller's own path unit does not fire for nothing. The API records a
departure approval (the one scope `departure`, alone) in the same file. The ledger is the onboarding
queue, so the relay checks a departure as it checks every entry, counts it in its log line
(`N departure(s) left out of the ledger`, never which), and does not copy it: the other approvals
still relay, and a departure alone writes nothing. Departures have their own route, which is not this
program. A departure found in the ledger itself is refused as an entry of the wrong shape. The relay is on whatever
the controller's digest says, because it only keeps the ledger in step with the API's file; the controller's pass stays held until the digest
is set. Its tests are `tests/unit/test_provisioning_controller_relay.py` and
`test_provisioning_controller_relay_units.py`.

### The owners file

The provisioning API also writes `owners.json` beside its ledger: each approved Essentials tenant's
Ghost owner address, mode 0600, written before the ledger on every approval. The same relay program,
run with `--owners`, copies it whole into `inputs/owners.json` (the controller's inputs directory),
owned by `provisioning-controller`, mode 0600. It is the first `ExecStart` of the relay service, and
its failure is ignored (`ExecStart=-`), so a refused owners file leaves the approvals relay running; the
controller then stops at the secrets step for a paying tenant with no entry, naming it.

- **Held to the controller's own rules.** The API's source must be owned by the API's uid and carry no
  group or other bit (`E-OWNER`, `E-MODE`); each entry has exactly `tenantId` and one plain `address`,
  a tenant appears once. An absent source writes nothing and leaves the copy alone. A copy with the
  wrong mode or owner is rewritten on the next run.
- **No value in a log.** The program prints a count, never an address, and the role's one task that
  runs the copy is `no_log` with its diff off. The role itself never reads, copies or templates the
  file. `test_provisioning_controller_relay.py` runs the program's output through a scan for the
  address on the success path and on each refusal.
- **Idempotent.** A run with the same file leaves the copy's inode and bytes alone.

**The `ownersFile` key is on.** `sshEntry.inputs.ownersFile` is written to `config.json` only when
`provisioning_controller_host_owners_key_enabled` is true (`vars/main.yml`, true). The controller
refuses the whole run configuration on an unknown key in `sshEntry.inputs` (its parser names
`sshEntry.inputs has unknown keys: ownersFile`), so the key goes on only with a bundle that reads it. The
bundle pinned in `owner_vars/ops1.yml` is `provisioning-controller-v0.4.0` (sha256 `fc46c271…`, its
parser reads `ownersFile`, as v0.1.4's did); v0.1.2 predates the key and would refuse every run. The
flag and the digest move in one change. The role runs the relay service once before the controller is
pointed at the file, because the path unit copies only when the API changes its file (`no_log`, so the
one run prints nothing of it). With the key off, the relay still copies the file, which the controller ignores.

**Turning it back off.** Set `provisioning_controller_host_owners_key_enabled` to false in `vars/main.yml`
in one change. No re-pin: `ownersFile` is optional in later bundles, and v0.1.2 would drop every release since.
The config drops the key on the next apply; the copy stays on disk, mode 0600, and nothing reads it.

## The approval trigger

The controller's executor takes one approval id per run. The ledger of approvals is
`approvals.json` in the state directory (the approvals relay writes it, from the provisioning API's own
ledger); the executor writes `run-state.jsonl`
beside it and records `run-complete` for an approval that has finished.

`provisioning-controller.service` is a oneshot that runs the pass program
(`provisioning-controller-pass`). The pass reads the ledger and the state file, and runs the executor
once for every approval id that has no `run-complete` record. It runs nothing for a complete
approval, and refuses (naming a code and a path, never content) a ledger or state file that is a
link, not a regular file, too big, writable by others or damaged. The path unit
`provisioning-controller.path` starts the service when `approvals.json` changes, and the timer
(two minutes after boot, then ten minutes after each run ends) picks up a run that stopped part way
or an approval written while the unit was off. The executor exits 1 both when a step failed for good
and when a step is only waiting for something (the first backup of a new tenant). The pass reads the
state file again after a run that exits 1: a last record of `attempt-failed` for a step that has
waited no more than 36 hours is waiting, and the pass ends 0; any other outcome, including a step
that has waited longer, a `step-failed`, `run-halted` or `digest-mismatch` record, no new record, or
a state file refused after the run, is stopped, and the pass ends 1. The journal line for a waiting
or stopped run gives the word and the step key (`TENANT/STEP`, printed only when it has that shape),
and never the record's reason. The pass also rewrites `provisioning_controller_run_stopped.prom` in the node_exporter textfile directory on every run: one sample per stopped run, each carrying its tenant and step (`TENANT/STEP`), so a shared cause that stops two customers names both; a distinct tenant and step is written once, and a stop with no step key is written only when no stop names a tenant. An empty file when none stopped. `ProvisioningRunStopped` joins every sample to the controller's failed unit, so each alert names its customer and step. A service run is the account's, never root's, with
`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` and `PrivateTmp`; the one writable path is
the state directory, and `PATH` is fixed.

A missing bundle is not an error: the service has `ConditionPathExists` on the bundle program, so
before the first digest a trigger does nothing.

## The three controller steps

Three steps the controller dispatches to command hosts have no program in the controller. The controller's
builder asked this role to decide how `ops1` provides each, in no-touch form:

- `confirm-register-assignment`: provided by `provisioning-controller-steps`, a small typed program
  the role installs. It reads the delivered register and answers the step's inputs: exit 0 when the
  slot's entry exists once with the same bucket and folder (and the same port and uid, when the
  controller sends them: the app host allocates both, and a controller that plans without them is not
  refused); exit 3 (permanent) otherwise, and also when another entry holds the same bucket, folder or
  state folder, or the same port or uid that this entry holds. A refused
  register is a bad assignment and is never retried.
- `escrow-stack-passphrase`: provided by the same program. It makes one 43-character random
  passphrase per `STACK_PASSPHRASE_<slot>` name, writes it to a `0600` file in the escrow directory
  (the account's, `0700`), prints nothing, and never makes it again when the file exists (a file
  that is not fit, wide, empty or a link, is refused and left alone). The passphrase never leaves
  the host and no person sees it. Taking it from the escrow into the tenant's stack is a later
  step of the controller.
- `create-owner-account`: **needs product code in ghost-platform**, since the account is made inside
  the tenant's Ghost, and no host program can do it. Until it
  lands the step has no program and a run stops there; this role leaves it unconfigured on purpose
  rather than wiring a stand-in that would report success.

## How the key is made

The module generates 32 random bytes and writes them as an OpenSSH `ssh-ed25519` private key in the
format `ssh` reads. It writes into a temporary name in the `0700` directory, created `O_EXCL` and
`O_NOFOLLOW` with mode `0400` at once through a directory file descriptor, so no moment exists at
which the file is readable by anyone but root, whatever the umask. It syncs the file and publishes
it by a hard link to the final name. A link fails if the name exists, so an existing key is never
replaced, and a crash leaves at worst an orphan temporary file or a whole key with a second name
(mended by the next run), never part of a key at the final name.

The public half is derived inside the module (RFC 8032, section 5.1.5, in pure Python) and returned
as one `ssh-ed25519` line. The module never writes it: the role writes it from the result, so the
role never reads the private file. The unit tests check the derivation against the RFC's vectors and
against the pinned `cryptography` package, and `ssh-keygen -y` of a generated key matches the line.

An existing key is accepted only if it is a regular file with one link (or one more for its own
leftover temporary name), of modest size, owned by root, with no group or other permission bit and
holding exactly the key the module would write. A key another account owns or that others can read
may already be known to them, so it is **refused** before it is read, not corrected. A mode narrower
than `0400` is adopted. A key that is lost (the public file is there and the key is not) is refused
and not made again, because a new key would change what others trust, which is the owner's act. A
refusal is a fixed code and a path (`E-KEY-MODE-WIDE`, `E-KEY-OWNER`, `E-KEY-LOST`, `E-DIR-FOREIGN`,
`E-KEY-LINKED`, `E-KEY-FORM`, `E-PUB-MISMATCH` and others, listed in the module's header).

## How the key reaches the controller, and how it never leaves

The key stays root's, mode `0400`, and the account never opens it. The service unit has one
`LoadCredential=` line naming the key file; systemd, which is root, hands the process a private copy
for that run only, in a directory the account can read and which is gone when the run ends. The
controller's `sshEntry.keyFile` is that runtime path. No sudoers entry, helper program or second
daemon is added.

The private key is made and judged inside the module's process. It is never a return value, a task
variable, a command-line argument, an environment variable or a message. The key task has
`no_log: true` and `diff: false` (ANS-16). The role has no `slurp`, `fetch`, `command`, `shell`,
`pipe`, `lookup` or `copy` that names the key, and no other task names its path: the unit tests read
the tasks and fail on any. The text of a refusal is read by an `assert` after the hidden task, so a
stop shows its code and path although the task is hidden.

`LoadCredential=` reads as a credential assignment to the plan-diff secret scan and cannot be
reworded, so the service unit's diff is hidden (a list in `vars/main.yml`, a task with `diff: false`
and a test that holds the split). The path and timer diffs are shown.

The SSH client file names the key for the two jump addresses only, so the key is never offered to the
tenant hosts. The network reach of the key (what it may log in to) is separate work.

## How to test it

From the repository root, with the pinned tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/provisioning_controller_host
.venv/bin/python ansible/harness/run_harness.py ansible/roles/provisioning_controller_host --scenario bundle
.venv/bin/python ansible/harness/run_harness.py ansible/roles/provisioning_controller_host --scenario refusals
```

The unit tests, from `ansible/roles/provisioning_controller_host`:

```text
PYTHONPATH=files:library python -m unittest discover -b -s tests/unit -p 'test_*.py'
```

- `default`: no inputs. Checks owners and modes (key `0400` alone in a `0700` directory), that the
  account cannot read the key on disk, the public line against the printed log, that a rerun changes
  nothing and keeps the key's inode, that the units are installed and disabled, and the on-instance
  scan: the key's body searched for over `/`, where the only hit must be the key path, with a planted
  decoy as the control that the search can find a key.
- `bundle`: a stand-in executor bundle. A wrong digest fails and leaves no link, no enablement; a
  non-executable program is refused; the good bundle with all six route inputs links, installs
  the config and known hosts, and enables the path and timer. It runs the pass as the account over a
  ledger of three approvals (one complete, one stuck): the complete one is never run, and the stuck
  one is run again on the next pass. It runs the steps program: register exit codes, escrow mode.
- `refusals`: each bad state (key lost, wide mode, other owner, link, hard link, not a key, a foreign
  file, a writable parent) and each bad input, with the exact message, no value in it, and no change
  to any path.

The container cannot give systemd's sandbox its namespaces, so the Molecule pass runs as the account
through `runuser`, and the units are judged as installed and enabled; the unit text is held by the
unit tests.

## How it is delivered

Delivery is the gated workflow only (ANS-17): a plan in check mode, the `ansible-hosts` approval, a
pull of that exact commit on the host, and a second run that must report zero changes. Nobody
generates, reads or carries a private key.

Wiring the role to `ops1` is owner-merged and is its own change (R9, R10, R11): the host-role list
(`ansible/checks/host_roles/ops1.yml`), `ansible/playbooks/ops1.yml`, `ansible/owner_vars/ops1.yml`,
the enrolment check, and `.github/CODEOWNERS` plus `KEY_ROLE_PATHS` in `checks/test_codeowners.py`
(a role that makes a key is owner-owned). The controller bundle's publish workflow in ghost-platform
is a separate piece of work: the owner's digest and URL come from it.

On a fresh host the plan cannot show the public half, which exists only after the apply. The first
apply writes `ssh.pub` and prints the line in a task named "Record the public half of the ssh key"; registering it at the jump hosts is separate work.

## Why a bundle by digest

The controller could instead run as a portal-apps container image. The role installs a bundle held
to a SHA-256 beside the host because the executor must run as the account on the host, read a
credential systemd gives it, and write the ledger's files directly; a container would need the key
and the ledger mounted into it. The release directory is named by the digest, and `current` moves
only after the program is checked, so a rollback is a digest change.

## How to change it safely

- A change to the module, the unit or the tasks changes how a private key is made and handed over, so
  it gets the deep review a key-handling role gets, and the owner's.
- The config keys, the program names and the layout `bin/provisioning-controller` in the bundle are
  the contract with the controller. A unit test holds the config's keys to the ones the controller
  accepts. Change both sides in step.
- Keep the module's names and modes equal to `vars/main.yml`; a unit test holds them together.
- Do not add a return value, task or log line that depends on the private key.

## Named limits

- **The key is root's, and only systemd hands it on.** A person with root on `ops1` can read it.
- **Check mode on a fresh host shows less.** With no account or directory yet, the tasks that need
  them are skipped, and a download is not made.
- **A wrong digest leaves an empty release directory.** The download stops at the checksum before
  anything is unpacked and before `current` moves.
- **Clearing the digest holds the units off; it does not remove the last release.**
- **`create-owner-account` has no program** until the owner-account issue lands, so a full run stops at that step.
- **The key reaches no host yet** and the ledger is written by the approval portal: until both exist the
  service has nothing to run.
- **The test platform is a container.** It does not prove that systemd hands the controller the key
  at a tick, which is the first real tick.

## Clauses this role exercises

ANS-2 and ANS-9 (typed modules, no shell), ANS-7 (defaults mirror the spec), ANS-10 (check mode),
ANS-11 (idempotence), ANS-12 (no role imports another), ANS-14 (this README), ANS-15 (a container
test), ANS-16 (`no_log` and `diff: false` where a key passes) and ANS-17 (the gated pull).

## The database switch

The controller's source is the portal database when `control_plane_db_controller_enabled` is on (the one switch,
defined in `control_plane_db`; this role reads it and defines none). Every connection value then follows it and
none is an owner input: host is the socket directory `control_plane` makes, user `portal_controller_login`, name
`portal`, TLS `"off"` (a Unix socket has no TLS; the controller accepts `"off"` for a socket directory). The password
is the login's file as `control_plane_db` keeps it (root's, 0600); a drop-in
(`provisioning-controller.service.d/database.conf`, delivered only while on, removed when off) gives it to the unit
with `LoadCredential`, and the configuration names the copy under `/run/credentials`. The unit file itself is
unchanged. Needs a controller bundle whose `dbConfig` accepts `tls: "off"` for a socket directory.

The switch also writes the configuration's `customerStack` from the `customer_*` inputs in the table above; the role refuses by name a required one that is empty or has the wrong shape. The controller release on the host must know these keys before the switch goes on, because an older one refuses a key it does not know.
