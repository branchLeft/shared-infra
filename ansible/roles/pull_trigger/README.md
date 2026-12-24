# pull_trigger

Installs on a host the one program that applies an exact, signed commit of this
repository's `main` to that host, and nothing else.

This README is written for a maintainer who is new to the repository. It follows
the order the standard sets for a role README (ANS-14).

**Status: built on the gated pull (ANS-17).** The design assumes the host pulls,
after the deployment gate, an exact commit it verifies itself. If the owner
decides on a gated push instead, this role is not the shape that decision needs
and the work is discarded, not adapted.

## What the role does, and what it does not

The role installs `pull-trigger`, a single typed Python program, at
`/usr/local/sbin/pull-trigger`, with its configuration in
`/etc/pull-trigger/config.json` and two private directories (state and log). It
installs the four programs the trigger runs (`git`, `gpg`, `gpgconf`, `ssh-keygen`),
from the packages `git`, `gpg`, `gpgconf` and `openssh-client`.

The program is meant to be the only thing a CI key can run. A CI job holds an SSH
key whose `authorized_keys` line is restricted to this one command (see "How a
caller uses it"). The caller sends one 40-digit commit id and a mode, `apply` or
`check`. The program then:

1. Reads its configuration and makes its state and log directories, then
   validates the request before it touches the repository: with `--mode apply` or
   `--mode check` the whole text is one commit of exactly 40 lowercase hex digits. A
   ref name, abbreviation, option, uppercase digit, whitespace, newline, second word
   or empty text is refused. With `--mode step` it is that commit, one step id and one
   word (see "Step requests"). No shell is used anywhere; every command is an
   argument list.
2. Checks that the host's configured playbook is on the playbook allowlist and, for a
   step, that the step is on the step allow-list and the word is its word, then
   takes a single-flight lock. A second request while one runs waits for the lock, up to
   `pull_trigger_lock_wait_seconds`, and is then refused as `busy`.
3. Fetches `main`, and only `main`, from the configured read-only remote into a
   root-owned bare cache. The host holds no credential that can write to the
   repository.
4. Refuses the commit unless it is an ancestor of the fetched tip of `main`. A
   commit that only another branch holds is never fetched; a commit that `main`
   has since moved away from is refused by the ancestor test.
5. Refuses a commit older than the last one applied on this host (the rollback
   floor).
6. Verifies the commit's signature with a throwaway keyring built from the
   allowlisted public keys. Unsigned, bad signature, and signed by a key not on
   the allowlist are three different refusals.
7. Checks that the host's playbook, taken from configuration and never from the
   caller, is a regular file in that commit. Checks out exactly that commit into
   a fresh root-owned directory (never in place), and checks again, on the disk,
   that no part of the playbook's path is a link and that its real path lies
   inside `ansible/playbooks/` of the checkout.
8. Runs `ansible-playbook` on that checkout for this host only (`-i localhost,
--connection local`), with `--check --diff` in check mode and, for a step, with
   `--tags TAG -e control_plane_db_step=ID` set by the program from its own
   allow-list. It prints one summary line on standard output and sets a distinct
   exit status.

It does not run the second pass that proves the apply left nothing to change: the
apply workflow asks for a second request of the same commit (ANS-17) and reads
the exit status (0 means nothing more to change). It does not manage users, SSH
keys or sudoers (the `sudoers_and_keys` pattern does), install `ansible-playbook`
(the host must have one at `pull_trigger_ansible_playbook`), decide which
playbook a host runs beyond the one configured value, or hold any private key.

**A step request** is a second kind of request, on a key of its own (see "Step
requests"). It names the same commit and also one routine step of a role that the host
playbook keeps behind the `never` tag, with a typed confirmation word. It goes through
every check above and then runs the same playbook with only that step's tag. A
host with no entry in its step allow-list refuses every step request.

**A return request** is a third kind, on a key of its own, and is off on every host unless the
host's variable turns it on (see "Return requests"). It names one commit, and the program
accepts it only if it is exactly the host's recorded last good release. It is the one case in
which a commit older than the rollback floor is accepted, and nothing else is.

## Interface

The variables, their types, choices and defaults are in `meta/argument_specs.yml`
and the same defaults are in `defaults/main.yml`. Ansible checks them when the
role starts.

| Variable                         | Meaning                                                                                                                                         |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `pull_trigger_remote_url`        | The read-only remote: an `https://` or `file://` URL, no credential in it.                                                                      |
| `pull_trigger_signers`           | Non-empty list of `{format, key}`: `ssh` (one public key line) or `openpgp` (an armoured public key block).                                     |
| `pull_trigger_playbooks`         | The playbook allowlist: plain relative paths under `ansible/playbooks/`.                                                                        |
| `pull_trigger_playbook`          | The one playbook this host runs; must be on the allowlist.                                                                                      |
| `pull_trigger_ansible_playbook`  | Absolute path of `ansible-playbook` (default `/usr/local/bin/ansible-playbook`).                                                                |
| `pull_trigger_timeout_seconds`   | Time after which a playbook run is stopped (default 3600).                                                                                      |
| `pull_trigger_lock_wait_seconds` | How long a request waits for a held host lock before it is answered busy (default 1200, 0 refuses at once).                                     |
| `pull_trigger_keep_runs`         | How many runs' output files to keep (default 50).                                                                                               |
| `pull_trigger_steps`             | The step allow-list: a list of `{id, tag, word}` (default empty, which allows no step). See "Step requests".                                    |
| `pull_trigger_floor_seed`        | A commit id written to the rollback floor only if the host has none (default empty). See "Push receiver".                                       |
| `pull_trigger_return_enabled`    | Whether the host takes return requests and keeps the records they need (default `false`). See "Return requests".                                |
| `pull_trigger_health`            | `off` (default) or `report`: after a good apply, ask the health gate of that checkout and write the answer to the log. See "The health report". |

No variable is a secret. The signers are public keys, and the configuration is
world-readable by design, so the role leaves the diff of the configuration
visible and sets no `no_log`. The step words are in the same public file and are
typing guards, not secrets (see "Step requests"). The program accepts an SSH signer only as one public
key line of a known key type, and an OpenPGP signer only as a block that opens
with the public key header and closes with its footer, so an SSH private key and
an armoured private key block are refused. It does not read the inside of an
OpenPGP block: a secret key whose header was changed to "PUBLIC KEY BLOCK" would
be accepted, and the configuration is world-readable. Keeping a private key out
of the variable is the caller's job, and the Molecule test asserts only that
the installed configuration of the test holds none. If a later
variable ever holds a secret, it must get `no_log: true` and `diff: false` on
every task that handles it (ANS-16).

The state directory is capped at 60 characters, because the GnuPG agent's socket
lives beneath it and a Unix socket path has a short limit.

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`, for the
  role itself; the role's `min_ansible_version` is that version.
- No collections beyond `ansible.builtin`.
- Target system: Debian (the role installs packages with `apt`), Python 3.13 (the
  Debian 13 release), and an `ansible-playbook` on the host for the program to run.

## What it changes on a host

- Installs the packages `git`, `gpg`, `gpgconf` and `openssh-client`
  (`tasks/packages.yml`).
- `/usr/local/sbin/pull-trigger`: the program, owner root, mode 0755.
- `/etc/pull-trigger/` (root, 0755) and `config.json` in it (root, 0644).
- `/var/lib/pull-trigger/` (root, 0700): the cache, work directories, the
  rollback floor (`last-applied`), the lock and the `current` link, all made by
  the program on its first run. On a bundle host also the `spool` and `quarantine`
  directories, empty between requests, and a floor written by the role itself from
  `pull_trigger_floor_seed` if there is none (never replaced if there is one). On a host that
  enables returns also three small records, `last-good`, `present` and `returned-from` (see
  "Return requests"); a host that does not enable them never has these files, and its
  configuration is byte for byte what it was. On a host that asks for the health report
  (`pull_trigger_health: report`) also a private `health` directory for the gate's own state; the
  configuration then holds `health_report: true`, and nothing else changes.
- `/var/log/pull-trigger/` (root, 0700): `pull-trigger.log` (one line per run)
  and `runs/` (the playbook output of each run, newest `keep_runs` kept).

No services, ports or users, and no change to SSH. Wiring the forced command
into `authorized_keys` is the job of the `sudoers_and_keys` pattern.

## How a caller uses it

The `authorized_keys` line for the CI key (placeholder values; the pattern
writes it):

```text
restrict,from="ALLOWED_CIDR",command="/usr/local/sbin/pull-trigger --mode apply" ssh-ed25519 PUBLIC_KEY_PLACEHOLDER ci-apply
```

and a second key with `--mode check` for the plan job. A third key, with `--mode step`,
exists only for a host that has step entries (see "Step requests"). The mode is fixed
on the `command=` side, so the caller cannot change it. What the caller types is the
whole content of `SSH_ORIGINAL_COMMAND`, and under the apply and check keys it must be
the commit alone. For a person on the host, the commit may instead be one positional
word, and not both.

```text
ssh CI_USER@HOST 0123456789abcdef0123456789abcdef01234567
```

### Becoming root

The program must run as root (it refuses a state directory it does not own). Two
routes are supported:

- **The CI key is in root's own `authorized_keys`**, with the `command=` above.
  SSH then starts the program as root and hands it `SSH_ORIGINAL_COMMAND`. This
  route is not tested in the harness, which has no SSH server. It also depends on
  the host's SSH daemon letting root in by key: `PermitRootLogin` must be
  `prohibit-password` or `forced-commands-only`. With `no`, which is common, the key
  is refused before the command runs, and this role does not change the daemon's
  configuration.
- **The CI key belongs to a non-root account and the `command=` runs `sudo`.** On
  Debian 13, sudo drops `SSH_ORIGINAL_COMMAND`, so the program would see no
  request and answer exit 20 `bad-request`. Keep the variable for this one
  program only, and allow exactly the argument lists (the third, for `--mode step`, is
  on a separate account and in the step section below; the apply account never has it):

  ```text
  Defaults!/usr/local/sbin/pull-trigger env_keep += "SSH_ORIGINAL_COMMAND"
  CI_USER ALL=(root) NOPASSWD: /usr/local/sbin/pull-trigger --mode apply, /usr/local/sbin/pull-trigger --mode check
  ```

  The `command=` is then `sudo /usr/local/sbin/pull-trigger --mode apply`. The
  harness proves this route in `verify.yml`: it writes that fragment, checks it with
  `visudo`, asks for a check as a non-root account through `sudo`, and sees that
  another argument list (`--config`) is refused and that without the `env_keep`
  line the answer is exit 20. It does not run an SSH server, so the `command=`
  text and the key restrictions are not tested. Writing the fragment and the
  `authorized_keys` line belongs to the `sudoers_and_keys` pattern.

The summary line on standard output has fixed fields; nothing the caller typed is
copied into it or into the log:

```text
pull-trigger verdict=applied exit=10 reason=ok mode=apply commit=<40 hex> playbook=<path> changed=1
```

The line of an apply and of a check is byte for byte what it was before step requests
existed: the workflow that reads it matches the whole line. A step request adds one
last field, and only it does:

```text
pull-trigger verdict=applied exit=10 reason=ok mode=step commit=<40 hex> playbook=<path> changed=1 step=migrate
```

The playbook's own output is relayed on standard error and kept in `runs/`.

### Step requests

A step request is for a routine, named task that a role keeps behind the `never`
tag: the first three are the control plane's database steps `migrate`, `identity` and
`provision`. It is a second request kind and not a second program: it passes every
check of an apply (the commit is an ancestor of `main`, newer than the floor, signed by
an allowlisted key, with the playbook a regular file in it) and then runs the same
playbook with `--tags TAG -e control_plane_db_step=ID`, so a task that has none of the
selected tags does not run. The tag selects; it does not isolate. Ansible still gathers
facts when the play does, and it runs every task tagged `always` (and every task in a
play or role that gives `always`), whatever `--tags` says. A step is therefore the step's
tasks **plus** the play's fact gathering and its `always` tasks, and a role that keeps
a `never`-tagged step must tag nothing `always` that a step run should not repeat. The
program cannot see inside the playbook, so this is a rule for the role's author and the
reviewer of the role, and the first-run evidence rule below is written to match it. A plain
apply and a check never pass either option, so a `never` step cannot run from them (a
unit test and the harness both show it).

**The interface, exactly.**

| Part               | Value                                                                                                    |
| ------------------ | -------------------------------------------------------------------------------------------------------- |
| Mode               | `--mode step`, a third value of `--mode` beside `apply` and `check`. It is fixed on the `command=` side. |
| Request text       | `<40 lowercase hex commit> <STEP_ID> <WORD>` in `SSH_ORIGINAL_COMMAND`, separated by single spaces only. |
| `STEP_ID`          | `[a-z][a-z0-9_]{0,31}`, and it must also be on the host's step allow-list.                               |
| `WORD`             | `[A-Z0-9-]{4,32}`, compared exactly with the allow-list's word for that step.                            |
| By hand            | Three positional words after `--mode step`: the commit, the id, the word.                                |
| Summary and log    | `mode=step` and a last field `step=ID` (or `step=-` when the id was not found on the allow-list).        |
| Refusals (exit 20) | `bad-request` (the shape), `step-mode-only`, `step-not-allowed`, `confirm-mismatch`.                     |

The step key's two lines (placeholder values; the `ci_step_login` role writes
them), alongside the apply key's and the plan key's:

```text
restrict,from="ALLOWED_CIDR",command="sudo /usr/local/sbin/pull-trigger --mode step" ssh-ed25519 PUBLIC_KEY_PLACEHOLDER control-plane-step
Defaults!/usr/local/sbin/pull-trigger env_keep += "SSH_ORIGINAL_COMMAND"
STEP_USER ALL=(root) NOPASSWD: /usr/local/sbin/pull-trigger --mode step
```

The step id is not in the `command=` text or in the sudoers line: it travels in the
request, so the sudoers argument list is one fixed list and does not copy the
allow-list. The plain apply key's account has no `--mode step` list, and the program
refuses a step request under `--mode apply` or `--mode check` as `step-mode-only`, so
a step needs both the step key and the step account. The harness proves the sudo
half: it writes these lines, checks them with `visudo`, runs a step through the step
account, and sees sudo refuse the same step for the plain account and refuse `--mode
apply`, `--mode check` and `--config` for the step account. It does not run an SSH
server, so the `command=` text and the key restrictions are **reviewed, not tested**.

**The allow-list.** `pull_trigger_steps` is a list of `{id, tag, word}`. The program
holds a **closed list of step ids** in its own code (`migrate`, `identity`,
`provision`). The configuration may name some of them and can add none: an entry whose
id is any other word is `invalid-config` (exit 40) and stops every request, whatever
the word is. This is deliberate. A list of names to refuse could not name a surface
that does not exist yet, and every name not on it would pass. Break-glass access (the
four-hour support-access tool) is therefore not a step and cannot become one by editing
a variable: not by a new id, and not by pointing a listed id at its tasks, because the
tag that decides what runs is bound to the id (below). A new routine step is a change to
this root program, reviewed by the owner.
Each entry is checked when the configuration loads:

- exactly the three fields, all text; an unknown, missing or empty field is refused;
- `id` is on the closed list; two entries with the same id are refused;
- `tag` is exactly `control_plane_db_` followed by the entry's own id, so the id the
  owner approves and the tag that selects the tasks cannot differ. An entry that pairs
  an id with any other tag (another step's tag, a break-glass tag, a mistyped tag) is
  `invalid-config` (exit 40) and stops every request. The field is kept so that the
  inventory states plainly what runs; the program checks it and does not trust it.
  `--tags` takes comma lists and the special tags `all`, `always`, `never`, `tagged`
  and `untagged`, and a tag is playbook-wide, so a free-form tag could run the whole
  playbook or another role's tasks. None of those equals this form;
- `word` is `[A-Z0-9-]{4,32}`.

**The word is a typing guard and not a secret.** It sits in the world-readable
configuration of a public repository (the inventory file for the host). The person who
adds an entry chooses it and the owner reads it in that pull request; at dispatch the
person dispatching reads it from the same inventory file, and types it into the workflow's
`confirm` input. What stops a step is the protected environment whose only reviewer is
the owner, not the word. The word catches a wrong step or a wrong host and nothing more.

**What "the owner's typed confirmation" means here.** Ruling 2B lets a routine step run
on the owner's typed confirmation. GitHub gives that no single home: the word is typed by
whoever **dispatches** the workflow (`confirm` is a `workflow_dispatch` input), and an
environment approval is a button that takes no text. So the sender is built to this
reading, stated here so it is not left to be guessed: the owner dispatches every step
run himself and types the word at dispatch; the sender refuses a step dispatch whose
actor is not the owner's account; and the owner's approval of the environment is a
second, separate act. The word is then a slip guard on the owner's own typing, and the
control is that both acts are the owner's. The owner can relax this to "the approval
alone is the confirmation", in which case the sender drops the actor check and keeps the
word as a slip guard. Nothing in this program changes either way: it compares the word
with the allow-list and cannot know who typed it. That is why the actor check is in the
sender and not here.

**Order of refusal.** After the request is parsed, the program checks the playbook
allowlist, then the step (on the list, then the word), and only then takes the lock,
fetches, reads the floor and checks out. A refused step touches none of those.

**The floor is the apply's floor, unchanged.** A step request needs a commit that is
newer than or equal to the last one applied, as an apply does, and when the playbook
starts the floor is raised to that commit, as it is for an apply and for a failed
apply. Two consequences follow, and both are stated here so that nobody finds them
out later:

- a step that failed can be asked for again on the same commit (the floor accepts
  the commit that set it), and the role's own markers, not the floor, stop a second
  success;
- a step that ran on commit C raises the floor to C, so a plain apply of an older commit
  that had not been applied yet is then refused `rollback`. The way forward is a newer
  commit.

**What the approver sees (ANS-17).** A check-mode run cannot show a step: a step is
never run in check mode, the program refuses it there, and the plan job's check-mode
play does not see a `never`-tagged task. So the plan for a step is not a diff. It is the
three things the delivery workflow prints before the protected environment pauses: the
commit, the step id, and the committed input the step compares (the image digest for
`migrate`, a hash of the rendered tenant configuration for `identity`). The program's
summary line then names the step it ran (`step=ID`), so a bare commit sent by mistake
is not read as a step. The amendment that says this in the standard is open for review
in the standards repository, and the workflow that prints the three lines is its own
change in the workflows repository.

**What the owner does on a host, once.** The `ci_step_login` role writes the step
account, its sudoers file and its key line; no agent does any of it. The owner's steps
are listed here so that they are in one place. The role applies to ops1 only (it is
listed in `ansible/checks/host_roles/ops1.yml`), so a new host needs it added to that
list before its step account exists:

1. Make the step key pair, and put the private half in the `control-plane-step`
   environment's secret. Give the public half to the playbook as `ci_step_login_key` in
   `ansible/owner_vars/ops1.yml`; the `ci_step_login` role writes the key line into the
   step account's `authorized_keys`.
2. Add the host's known-hosts entry to the environment. The step account and its
   sudoers file are not added by hand: the `ci_step_login` role writes them (its
   README, and `ansible/README.md`), so the owner does not write the sudoers lines.
3. Create the GitHub environment `control-plane-step` with a required reviewer, and
   with deployment limited to the `main` branch. These are
   settings of the environment and cannot be tested from the repository.
4. Add the step entries to the host's inventory file, in a reviewed pull request.

Wiring a host is not done by this role or by its pull request. For ops1 the roles
(`control_plane` and `control_plane_db` in `playbooks/ops1.yml`) and the allow-list
(`pull_trigger_steps` in `owner_vars/ops1.yml`) are in place. The one-time host steps
above are not done by the enrolment. A host with no `pull_trigger_steps` has the default
empty list, which allows no step.

When a step is run live, the evidence is the workflow run, the host's summary line with
`mode=step` and `step=ID` that reports `verdict=applied` with a change count above zero on
the first live run of that step, a second run of the same step that reports no change, and
the deployment's review record showing that the run was approved in that
environment (the environment is the only control here that is not public).

The change count above zero is part of the evidence on purpose. The program cannot tell
from a run that reported no change whether the step's tasks were idempotent and already
done, or were never selected (no task carries the tag, or every task was skipped), and
a summary of `verdict=unchanged` is the same line in both cases. A first run that
reports no change is therefore not evidence that the step ran: find out why before
counting it. Only the first run of a step on a host has to change something; the
second is meant to report none. A change count is also reached by an `always`-tagged task
that changed something (see the top of this section), so read the run's output for the
step's own named tasks changing, not the count alone.

### Push receiver (the bundle source)

A host that has no route to the remote cannot pull, so one host, `demo1`, takes its
commit pushed to it instead. It is the same program and the same checks, with a second
way to get the commit: the caller sends a full-history git bundle on standard input and
the program unpacks it into a throwaway repository instead of fetching `main`. The bundle
holds `HEAD` (the commit) and `refs/remotes/origin/main` (the tip of `main` as the pushing
workflow's checkout knows it); the program asks of that tip the question the pull route asks
of the tip it fetched. The way
the commit arrives is a root-owned configuration value, `source` (`remote`, the
default, or `bundle`). The role writes the key only for a host named in
`pull_trigger_bundle_hosts` (a constant of the role, `demo1` only), matched against the
play's `enrolled_host`; every other host's configuration file is byte for byte what it
was, and a unit test and the default scenario both show it has no `source` key. A host
with the bundle source never fetches, and a host with the remote source never reads
standard input.

The request is the whole of `SSH_ORIGINAL_COMMAND`, three words:

```text
apply 0123456789abcdef0123456789abcdef01234567 ansible/playbooks/demo1.yml
```

The first word is `apply` or `check` and must equal the mode fixed on the key's
`command=` side; a different word is refused as `mode-mismatch` before anything is read
from standard input, so a key that may only check cannot be made to apply. The third
word must be the host's configured playbook, which must be on the allowlist
(`playbook-not-allowed` otherwise). The step mode is not offered on this source.

**A delivery in front of the bundle.** CI may hold one value that a role on the host
installs. The pushing workflow puts it on standard input, before the bundle, of an apply:

```text
# branchleft delivery v1 <name> <length>
<length bytes of printable ASCII with no space>
<the git bundle>
```

The name is on a closed list in the program (`demo1-dns-token`), the length is at most
4096, and a check that carries a delivery, or any other shape, is refused as `bad-bundle`.
The value is held in memory, never in the spool, and is written as
`/run/pull-trigger-delivery/<name>` (root, `0600`) under the host lock only for the length
of that request; the directory is removed on every way out, and what a killed run left is
removed before the next request runs. It is never printed or logged. The program writes it
whatever the commit turns out to be, but only the playbook of a commit that passes every
check below runs, and only it reads the file.

The order of the checks on this source, each before the next and none after a change:

1. The request has exactly the three words, and the first equals the key's mode.
2. The playbook equals the configured one and is allowlisted.
3. Standard input is read, with a limit of 200 MiB and a deadline of 300 seconds,
   into a root-owned spool file. The deadline is a monotonic clock read in a `select`
   loop, so a sender that stops sending cannot hold the program: it ends the request as
   `bad-bundle`. The single-flight lock is taken only after the read, so a stalled
   upload never makes another request answer `busy`.
   The spool as a whole is bounded too: at most 4 files and 400 MiB in all, counting the
   upload being read. A request that would pass either bound is refused as `spool-full`
   before anything more is written, its own file is removed and the other uploads are left
   alone. Files older than the deadline plus 60 seconds (a killed run left them) are swept
   before the bound is checked, so they cannot fill the spool for good.
4. The spool is admitted in a quarantine repository: the header must be a git bundle
   header, `git bundle verify` must pass (a bundle that needs history it does not carry
   is refused), the objects are fetched from the file into the quarantine, an explicit
   `git fsck --strict` runs over them (so the object check does not depend on the git
   version), and the bundle's `HEAD` must be exactly the requested commit. Any failure
   is `bad-bundle`, with its own sentence on standard error. Nothing in the quarantine
   is trusted until the next steps pass, and the quarantine and the spool are removed
   whatever the outcome.
5. The commit must be the tip of main the bundle carries or an ancestor of it, by the same
   method as the pull route (`Repository.require_ancestor_of_main`), over the quarantine in
   place of the cache. A bundle that carries no tip of main, or one that is not a commit, is
   refused for that, and so is a commit that is not behind the tip. The answer is
   `not-on-main`, before the signature is read.
6. The signature, the allowlist of signers, the floor and the playbook are checked by
   the same code as the pull route, over the quarantine in place of the cache.
7. Checkout from the quarantine, then the run, as for a pull.

Two checks differ from the pull route, and both are stated here because they are the
point of this source:

- **The floor reads "equal or descends".** The pushed commit must equal the floor or
  descend from it, which is the pull rule. Strictly newer would refuse the apply
  workflow's mandatory second pass of the same commit (it must report 0 `unchanged`)
  and the nightly drift check of the live commit. A host with no floor at all refuses
  every request as `no-floor` (exit 20, and nothing is checked out): the role writes the
  floor once, from `pull_trigger_floor_seed`, only if the file is absent, and never
  moves one that exists. The seed is a reviewed commit id in the host's playbook.
- **The tip of `main` is the sender's word.** The host has no route to `main`, so the tip
  it compares with is the one the bundle carries. That stops a commit that is not behind
  the real tip: a commit made in the web interface on a fork or another branch, signed by the
  same web signing key, sent beside the real tip, and a bundle of `HEAD` alone, which is what
  the workflow sent before it carried the tip. It does not stop a sender that builds its own
  bundle and names the fork commit as the tip of `main`: nothing on the host can tell that tip
  from the real one, and the signature is the same. Whoever holds a key that may push or check
  can do that, so the receiver is no proof against such a holder. The closure is a ref the
  host can verify on its own, the signed release tag of `docs/pull-signer-trust.md` (T8, C6,
  C11); until it exists, a floor that sits off `main` is reset by the floor reset in the
  operator runbook (in `ghost-platform-docs`), which a person runs. A unit test and the push
  scenario show both halves, the refusal and the limit.

The summary line has the same fixed fields as the pull route, with its own prefix and
with `changed` always a digit on this source, so the workflow that reads it can match
the whole line:

```text
push-receiver verdict=applied exit=10 reason=ok mode=apply commit=<40 hex> playbook=<path> changed=1
```

A refusal that happens before a commit could be named prints `commit=-`; a unit test
matches every line that names a commit against the judge expression the pushing
workflow uses. The line is printed even when the sender has already hung up: a write
that fails on a closed standard output or error is dropped, the line is still written to
the log, and the exit status is returned.

To read the result on the host, one command prints the floor and the last verdict and
nothing that changes between runs (no time):

```bash
sudo sh -c 'printf "floor=%s\n" "$(cat /var/lib/pull-trigger/last-applied)"; \
  tail -n 1 /var/log/pull-trigger/pull-trigger.log | grep -oE "(verdict|exit|changed)=[a-z0-9-]+" | paste -sd" " -'
```

After a first apply it prints the commit as `floor=<40 hex>` and then
`verdict=applied exit=10 changed=1`; after the second pass of the same commit,
`verdict=unchanged exit=0 changed=0`. A unit test compares this block with the command
the push scenario runs, so the two cannot differ.

### The look: what the host shows after a check

An issue whose finish line is a host stays "Merged, not live" until someone has seen the change
work there. The look is the one way an agent can: after a check run, the program prints a
fixed, small set of read-only facts about the host, one line each, keyed by the issue that
wants it to be seen. The lines appear in the host's section of the plan job summary (and of
the nightly drift check), so a run can be cited in a `Live:` line.

What it is not: a way to run anything. The caller still sends one commit and nothing else. The
facts are declared in `ansible/tools/look/facts.json` of the commit being checked, which is
signed, on `main`, and merges like code. A fact asks for one of eight kinds, each with exactly
its own fields, and the program (this file, the owner's) holds the list of kinds and the places a
file fact may read. A new kind, or a new directory, is a change to this program.

```json
{
  "facts": [
    {
      "issue": 4082,
      "name": "pull-trigger-program-db1",
      "playbook": "ansible/playbooks/db1.yml",
      "kind": "file_sha256",
      "path": "/usr/local/sbin/pull-trigger"
    }
  ]
}
```

Every entry has `issue` (a workspace issue number), `name` (a lowercase word of letters, digits
and hyphen, unique in the file), `playbook` (the host's playbook; only that host looks) and
`kind`, then the fields of its kind:

| Kind               | Fields                                                                                   | Result printed                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------ | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `file_sha256`      | `path`                                                                                   | the SHA-256 of the file, or `absent`, `not-regular`, `outside-root`, `too-large` or `unreadable`; for app-t1's drain token file only, `not-token-shape` when its content is not exactly 64 lower-case hex characters with no line end                                                                                                                                                                                                              |
| `unit_active`      | `unit`                                                                                   | what `systemctl is-active` says: `active`, `inactive`, `failed`, `activating`, `deactivating`, `reloading`, `maintenance`, else `unknown`                                                                                                                                                                                                                                                                                                          |
| `http_status`      | `port`, `url_path`, optional `host`                                                      | the three-digit status of one `GET` to `127.0.0.1`, or `unreachable` or `timeout`; no body or header is read, no redirect is followed                                                                                                                                                                                                                                                                                                              |
| `ssh_public_key`   | `path`, one of the four public key files named under the table                           | the key type and base64 key of the file's first line (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`), or `absent`, `not-regular`, `unreadable`, `too-large` or `not-ssh-key`; the comment after the key is dropped                                                                                                                                                                                                                       |
| `uptime_90d`       | `path`, which must be exactly `/var/lib/branchleft/status-uptime/report.json`            | each endpoint's key and `uptime_percent` to four decimals as `key=figure` (sorted by key), then the report's `generated_at`; or `absent`, `not-regular`, `unreadable`, `too-large`, or `not-report` (not the collector's shape, or a key outside `[a-z0-9_-]{1,64}`, or a duplicate key); no other field of the report is printed                                                                                                                  |
| `mysql_verifier`   | `path`, which must be exactly `/etc/branchleft/database-logins/tenants-db-dump/verifier` | the database login's check value (`$A$005$`, a 20-character salt and a 43-character digest) when the whole file is that one value and at most one line end; otherwise `not-verifier`, or `absent`, `not-regular`, `unreadable` or `too-large` (the file is read at most 256 bytes); the password file beside it is never readable                                                                                                                  |
| `x509_certificate` | `path`, which must be exactly `/var/lib/docker/volumes/dbt1_mysql-data/_data/ca.pem`     | the base64 body of the file's one certificate, as one unbroken line, when the file is exactly one `CERTIFICATE` block and nothing else (no second block, no key, no text beside it); otherwise `not-certificate`, or `absent`, `not-regular`, `unreadable` or `too-large` (at most 8192 bytes)                                                                                                                                                     |
| `uptime_coverage`  | `path`, which must be exactly `/var/lib/branchleft/status-uptime/report.json`            | each endpoint's key and `counted/expected` as `key=N/129600`: the samples this look counted in the 90-day window from the endpoint's sample file, over the samples a full window holds (one per 60 seconds); the report's `generated_at` follows. The same checks as `uptime_90d` apply, and any disagreement with the report (its counts, successes, expected count or figure) prints `count-mismatch` instead; or the same words as `uptime_90d` |

A file fact reads only below `/etc/systemd/system/`, `/usr/local/bin/`, `/usr/local/lib/`,
`/usr/local/sbin/` and `/opt/branchleft/monitoring/` (the places the roles put programs and unit
files, and no place that holds a secret, because a digest of a short secret can be guessed). The
monitoring directory also holds the files its renderer writes from the secrets file, so there only
three exact files are readable (`LOOK_PUBLIC_FILES`): `alertmanager/alertmanager.yml.tmpl`,
`prometheus/alerts.yml` and `prometheus/prometheus.yml`, which are copies of the repository's own
files. Any other file there is `path-not-allowed`, the rendered `alertmanager.yml` included. A link
out of the allowed places, or to a file there that is not named, is `outside-root`. `host` is the name sent in the `Host` header; the connection is to the loopback
address whatever it says. A `GET` that changes state is a fault of the declaration, caught at
review: pick a path that only reads.

A run prints, after the playbook's own output and only for a check:

```text
look issue=4082 name=pull-trigger-program-db1 kind=file_sha256 result=<64 hex digits>
look-refused entry=2 reason=path-not-allowed
look-summary declared=3 here=1 refused=1 file=ok
```

`here` is the number of facts for this host's playbook. A commit with no look file prints
nothing. The look runs when the playbook ended by itself (a failed playbook too, not a
timeout or a stop), and it never changes the verdict, the exit status or the summary line the
workflow reads. An apply and a step print no look: nothing reads an apply's standard error
except on failure, and a step is narrow.

Refusals, each a fixed word that repeats nothing from the file. Of the whole file: `file-not-json`
(not JSON, or a key repeated), `file-shape` (not exactly `{"facts": [...]}`), `file-too-large`
(over 64 KiB), `file-too-many` (over 64 entries), `file-not-regular` (the path is a link or a
directory in the commit) and `file-unreadable` (git could not give it). Of one entry, the others
standing: `entry-shape`, `unknown-kind` (not one of the eight), `unknown-field` (a field the kind
does not name: `run`, `command`, `args` and the like), `missing-field`, `bad-issue`, `bad-name`
(also a name holding a word the plan job's secret scan reads, which would fail the plan of every
host), `duplicate-name`, `bad-playbook`, `path-not-allowed` (relative, not normalised, outside the
four directories, or not a plain name), `bad-unit` (not a plain unit name), `bad-port`,
`service-not-declared` (an `http_status` fact whose name is not in `LOOK_HTTP_PORTS`, the
program's allow-list of loopback ports per declared service), `port-not-allowed` (a port its
service does not declare; the request path refuses it too, before any connection),
`bad-url-path` (a query, a fragment, `..`, a doubled slash), `bad-host-name`, `line-shape` (a line
that is not of the one shape, which is not printed) and `look-fault` (the look itself failed;
the run is as it would have been without it).

Every value on a line is a number from the file's `issue`, a name that passed its pattern, a
digest, a three-digit status or a word from the lists above, and a final check admits only
that shape, so nothing a host holds can reach the log. One exception, owner-reviewed: the
`ssh_public_key` kind prints the key type and public key of one of four exact files (`LOOK_SSH_PUBLIC_KEY_PATHS`): the provisioning controller's public key, the public half of ops1's broker tunnel key (`/etc/branchleft/broker-tunnel/id_ed25519.pub`), the host's own ed25519 host key, `.pub` only, and the public half of the key the mail spool's path account on app-t1 accepts (`/etc/branchleft/spool-paths/appt1.key.pub`). All are public by
design, and no private key's path is on the list; no other file's content can reach a line, and a file beside one of them, or a link at one of them, is refused.
The one `file_sha256` fact outside the repository's own copies is app-t1's drain token, `/etc/branchleft/mail-collector/drain-tokens/appt1`: the only name readable in that folder. It is a secret, so only its SHA-256 is printed, and only when the file is exactly 64 lower-case hex characters with no line end; any other content gives `not-token-shape`, with no digest, so a short, guessable token is never given away by its digest. The
`uptime_90d` kind prints each endpoint's key and percentage and the report's time from one exact report
the status page writes, which is public by design. A unit's reply that is not a known word
is `unknown`, and the text is dropped. The whole look has 120 seconds, a unit 10 and a `GET` 5,
and a stop request ends it (`skipped-time`).

The same `ssh_public_key` kind also reads `/etc/branchleft/tunnel-keys/tenants-db/id_ed25519.pub`,
the public half of a tunnel key ops1 makes once, for a tunnel to a private host added later. The
private half beside it is never on the list, and a request for it is refused.

How an agent uses it: add a fact for the issue to `ansible/tools/look/facts.json` in the change
that delivers the behaviour (or in a later one), merge it like any change, wait for the gated
delivery of that commit, then read the next plan or nightly drift run's job summary at a commit
that holds the delivery: the host's section ends with the `look` line. Quote that run and the
line in the `Live:` comment. The unit tests fail a declaration that any host would refuse, so a
refusal is not expected on a merged file.

### Return requests

A return puts a host back on its last good release, when the present one turns out to be
bad. The last good release is the most recent earlier release that proved itself (an apply
of it was followed by a clean second pass): usually the release before the present one,
but a release in between that never proved itself is passed over (see limit (n)). It is
the only way a commit older than the rollback floor is
ever accepted, so it is narrow: off on every host unless that host's variable
`pull_trigger_return_enabled` is true (default `false`, and no host's inventory sets it
today), and, on a host that enables it, it takes one commit only, the one the host recorded as
its last good release, and only from a release that was applied as returnable. Nothing else
changes: the commit must still be an ancestor of `main`, still carry an allowed signature (or
release tag on a host that requires one), and the playbook is still the host's one configured
playbook.

**The request.** On the pull route, `--mode return` and the commit alone (40 lowercase hex
digits, nothing else). On the bundle source, `return <commit> <playbook>`, with the key's mode
fixed to `return` like the other two. A return carrying step words is refused as
`step-mode-only`. An ordinary apply may carry one more word to say whether the release it
starts may later be returned from: `<commit> returnable=yes` or `<commit> returnable=no` on the
pull route, `apply <commit> <playbook> returnable=yes|no` on the bundle source. Anything else in
that place is refused as `bad-request`. Leaving the word off means `no`. Only an apply carries
it: a check, a step and a return refuse it.

**What the host keeps.** Three records, all in the state directory, all written whole by a
rename and never over a link, each readable only by root. They exist only on a host that
enables returns.

| Record          | Holds                                                                                  | Written by                                       |
| --------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `last-good`     | One commit: the release the host may be returned to                                    | the start of an ordinary apply of a newer commit |
| `present`       | The release now on the host, whether it may be returned from, whether it proved itself | every ordinary apply, a step, and a return       |
| `returned-from` | One commit: the release a return left                                                  | the start of a return; removed by the next apply |

**What counts as last good.** At the start of an ordinary apply of a new commit, if the
release now on the host proved itself (an apply of it was followed by a second pass that
reported nothing to change) and is not already last good, its commit is written to `last-good`.
A release that never proved itself does not replace the older last good, so a return may go
back past it. A step removes
`last-good` (a step changes data that a return does not undo), and a step that cannot remove
it does not start: it is refused as exit 40 `io-error` before the floor moves. A return never
writes `last-good`; the record of the present last good is always kept. If the write fails,
the apply goes on as if nothing had happened, and `last-good` is removed, so that a later
return is refused `no-last-good` instead of going back to a release older than the one that
should be last good. If that removal fails too, the apply still goes on, and it writes its own
release as not returnable, so that every later return is refused `not-returnable` until a
later apply can remove the record. That is reported only in the journal
line (`last-good=not-recorded`) and on standard error, not in the summary line on standard
output, which the apply workflow reads with an anchored pattern and which is unchanged.

**What a return does.** After the checks above, the program records `returned-from` (the
release it is leaving), promotes the last-good release, runs the playbook, and, if that ended
well, marks the release as not returnable from and proven. It does not touch `last-good` and it
does not lower the rollback floor, so the commits between the last good release and the
floor stay refused as `rollback`. The summary line of a return has the same fields as the
line of an apply, and no more. The program does not look at the host afterwards: it
reports that the playbook of the last good release ran and how it ended, and nothing
about whether the host is now in the state that release alone would have produced (see
"What a return does not undo").

**The states, and what each request does to them.** "Not returnable" and "unproven" are
stored in `present`; "last good" and "returned-from" in their own records.

| The host is...                                           | An ordinary apply of a newer commit                                        | A return of the recorded last good                                                   | A return of any other commit   |
| -------------------------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ | ------------------------------ |
| on a release that has a last good, applied returnable    | records the present release as last good if it proved itself, then applies | applies it; floor and `last-good` stay; the host is then on a not-returnable release | refused `return-not-last-good` |
| on a release applied without `returnable=yes`            | as above                                                                   | refused `not-returnable`                                                             | refused `return-not-last-good` |
| with no last good (new host, failed write, step)         | applies; last good appears only after a later apply                        | refused `no-last-good`                                                               | refused `no-last-good`         |
| just returned (on its last good, not returnable)         | applies, if not the commit that was returned from                          | refused `not-returnable`                                                             | refused `return-not-last-good` |
| just returned, and the commit returned from is asked for | refused `returned-from` until a different, newer commit was applied        | not applicable                                                                       | not applicable                 |
| on a host that does not enable returns                   | applies; no record is ever written                                         | refused `return-not-enabled`                                                         | refused `return-not-enabled`   |

An apply or a check that names the recorded last good is still refused as `rollback`: the
exception to the floor is for a return only and is keyed on the mode, not on the commit. A
return is refused before anything is fetched, so a refused return costs no network and leaves
the host untouched.

**A damaged record.** Each record is opened without following a link and judged by what the open
file is: a regular file, of this user, with no group or other permission, one name, not longer
than 128 bytes, and exactly the text the program writes. A record that is anything else is
`state-unsafe` (exit 40) for a return. An ordinary apply treats a damaged `last-good` or
`present` as absent and rewrites it, because the apply path must never be locked out by them. A
damaged `returned-from` does stop an apply and a step (exit 40 `state-unsafe`; a check still
works), because it is the record that keeps a bad release from being applied again, and this
is the one place a record can lock the delivery path out: remove the file by hand once a person
has looked (see "Taking over by hand").

**What a return does not undo.** A return applies the playbook of the last good release.
It does not take the host back to a recorded copy of itself. So it puts back what that
release declares, and it removes only what a role of that release removes: a role that
keeps a record of the paths it delivered, and removes those the present release no longer
declares (the `owned_paths` pattern), cleans up after the release it is returning from. A
file, unit or setting that a role of the newer release added, and that no role of the
older release knows about, stays. Data changed by a step is not returned (a step removes
`last-good` for that reason). This program makes no check of the host after a return and
reports none.

**A return is judged against the floor.** A return is accepted only if the `present` record
names the same commit as the floor (`last-applied`). The floor is the one record that every
apply and every step writes, whether or not the host enables returns, and it is raised before
the playbook runs, so a `present` record that does not name it was written before some later
release was started and is not the release now on the host. (The `current` checkout is not
used for this: a return that failed has already moved it, and it may be asked for again.) So
a host that has had returns switched off, applied releases, and been switched on again
refuses a return as `not-returnable`; the records it kept are never trusted, and the first
ordinary apply after the switch removes the stale `last-good`. An apply with returns off
writes and removes no record.

**Rolling it out.** Turning it on for a host only makes it keep records from that point.
The first delivery after that writes `present`; the second is the first to capture a last good
(the release before it, which proved itself). A host has nothing to return to until it has had
two deliveries with the variable on. A return needs a key and an account that this role does
not create: both are separate roles, and nothing here enables a return on any host.

**Compatibility.** A program rolled back to a version before returns still reads the
configuration (a host that does not enable them never gets the key) and ignores the records.

### The health report

With `pull_trigger_health: report` (default `off`, set on no host), a successful apply is followed
by a question to the health gate `ansible/tools/health_gate.py` of the checkout it has just applied,
and the answer is written to `pull-trigger.log` as one more line:

```text
health-report=green|red|known-red|none count=N commit=<40 hex> [reason=WORD]
```

- **When.** Only after `--mode apply` whose playbook ended with success (exit 0 or 10). Never in
  check mode, never for a step or a return, never after a failed, timed-out or stopped playbook.
- **How.** The gate of that checkout (never a copy from elsewhere), with the host's own Python in
  isolated mode (`-I`), an argument list and no shell, a clean environment, no standard input and
  standard error discarded, in its own process group. Its manifest is `ansible/tools/health/HOST.json`
  in the same checkout, where `HOST` is the playbook's own name (`ansible/playbooks/db1.yml` gives
  `db1`). Its state is a private directory `health` under the state directory. It is stopped at
  `health_timeout_seconds` (default 170, a little above the gate's own 150 seconds; the limit may
  not be set above 170). The report is not asked when more than 3500 seconds have passed since
  the request began (a monotonic clock, started at the beginning of the request, so the lock wait
  and the git commands count); the answer is then `none` with the reason `late`, and the gate is
  not started. So the gate starts by 3500 seconds and ends by 3500 + 170 + its kill of 30 = 3700
  seconds, inside the delivery's 3900-second cut. The cut is not held by this: a delivery can pass
  it without a report, when what came before the gate took longer.
- **Links.** The gate, the host's list and `explained.json` are each resolved and must be a regular
  file inside the resolved checkout; a link that leads out of it is `no-gate` or `no-list`.
- **Order.** The gate is asked after the run's records and the proven mark are written, and before
  the run's own log line (the gate waits for the lock, so the checkout is not swept meanwhile). A
  SIGKILL during the gate therefore also loses the run's log line and its summary line; the floor,
  the proven mark and the return records are already written. A SIGTERM loses none of them: the
  gate is stopped at once and the run's lines are written.
- **What the answer is.** Only a line of the gate's shape whose word agrees with its exit status
  (0 green, 10 known-red, 30 red) is believed, read to a fixed 64 bytes. A gate that writes more is
  killed at once. `none` is written with a reason: `no-gate` (the commit has no gate), `no-list` (no
  list for the host or no explained file), `timeout` (stopped), `interrupted` (a stop was asked during
  the gate, which then ends at once with the apply's own status), `crash` (the status and the word
  disagree or the program could not run), `unreadable` (no answer of the shape or too much output)
  `late` (more than 3500 seconds had passed since the request began; the gate was not started) or
  `fault` (any exception raised in asking the gate, of any class). A fault in writing the line
  writes no line at all and changes nothing else. The gate's exit ends the read, so a grandchild
  that keeps the pipe open does not hold the answer.
- **What it changes.** Nothing else. The exit status, the one summary line on standard output, the
  rollback floor, the last-good and return records and the playbook's own output are exactly what
  they are without the report. The line is appended after the run's own line. A fault in writing it
  is ignored.
- **Cost.** The gate takes up to its own 150 seconds, and the host lock is held while it runs, so a
  request that arrives meanwhile waits for it, up to `pull_trigger_lock_wait_seconds`. A gate that
  finishes in a few seconds adds that many seconds to each apply.
- **Configuration.** The key `health_report` is written for `report` and for no other value, so a
  host on `off` keeps a configuration byte for byte as it was. `health_timeout_seconds` is optional
  and is never written by this role; the harness uses it to make a hang short.
- **What it cannot do.** It does not act on the answer: a red gate does not return the host, stop
  a release or page anyone. Acting on it is a later change, after the answers have been read on
  real hosts. It also does not check the second pass or the playbook's result beyond what the gate
  reads.
- **Reading it.** The host look's `delivery` check does not count a health line as a run, and shows
  the newest one as three fields: `health_report_last_word`, `health_report_last_count` and
  `health_report_last_commit` (the first twelve hex of the commit). Nothing else of the line is shown.

### Exit codes

| Exit | Verdict        | Meaning                                                                                                                        |
| ---- | -------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| 0    | `unchanged`    | The playbook ran and reported zero changes.                                                                                    |
| 10   | `applied`      | An apply ran and reported changes.                                                                                             |
| 11   | `would-change` | Check mode ran and reports that an apply would change something.                                                               |
| 20   | `refused`      | Refused before any change. See the reasons below.                                                                              |
| 21   | `busy`         | Another trigger held the lock for the whole of the wait (`pull_trigger_lock_wait_seconds`). Nothing was run. Ask again later.  |
| 30   | `failed`       | The playbook started and failed (`playbook-failed`, `no-recap`, `interrupted`).                                                |
| 31   | `timed-out`    | The playbook ran past `pull_trigger_timeout_seconds` and was stopped.                                                          |
| 40   | `error`        | Invalid or unsafe configuration or state, a missing tool, a failed git command, or `io-error` or `internal-error` (see below). |

The `reason` field of exit 20 is one of `bad-request`, `not-on-main`, `rollback`,
`unsigned`, `bad-signature`, `signer-not-allowed`, `playbook-not-allowed`, on a host that
requires a release tag `release-tag-missing` and `too-many-release-tags` (see "The release-tag
route"), and for
step requests `step-mode-only` (a step with `--mode apply` or `--mode check`),
`step-not-allowed` (the id is not on the host's allow-list, which may be empty) and
`confirm-mismatch` (the word is not that step's word). On the bundle source (see "Push
receiver") there are three more: `mode-mismatch` (the request's mode word is not the key's),
`no-floor` (the host has no rollback floor), `spool-full` (the spool already holds
as many uploads, or as many bytes, as it may) and `bad-bundle` (standard input is not a
bundle that stands alone, passes the object check and has the requested commit as its
`HEAD`, or it was too large or too slow); a refusal of the bundle source also prints
`changed=0`. On the bundle source `not-on-main` also means the bundle carries no tip of
`main`.

On a host that enables returns (see "Return requests") there are five more reasons of exit 20:
`return-not-enabled` (a return on a host that does not take them), `no-last-good` (a return
and no record of a last good release), `return-not-last-good` (the commit is anything but that
record, older or newer), `not-returnable` (the release now on the host was not applied as
returnable, a return has already been made from it, or its record is not of the release the
floor names) and `returned-from` (an apply or a step
of the commit a return left, until another commit has been applied). A return's summary line
has the fields of an apply's line and no more. A damaged record of the return route is exit
40 `state-unsafe`.

Exit 40 usually means the playbook was never reached, but `io-error` and
`internal-error` can also follow a playbook that ran to its end (for example a full
disk while the log is written). A caller that gets exit 40 on an apply must read
the log on the host before deciding that nothing was applied.

The apply workflow's second run: after exit 10, ask for the same commit again.
Exit 0 means the apply left nothing to change (a clean second run, which
runs the playbook again and changes nothing); exit 10 on the second run is a
failure of idempotence for the workflow to report. The program never decides that
itself, and a repeated request is never skipped as "already done".

## The playbook allowlist and what the checkout is

- The allowlist is in the configuration, root-owned. Every entry is a relative
  path, already normalised (no `.`, `..`, doubled or trailing slash), under
  `ansible/playbooks/`, of plain name parts, ending in `.yml` or `.yaml`. An
  entry that is anything else makes the whole configuration invalid (exit 40).
- The host's playbook is one configured value. The caller supplies no path.
  If it is not on the allowlist the request is refused (`playbook-not-allowed`).
- Two independent checks keep a link out. In the commit the playbook must be a
  regular file (read from the commit's tree with `ls-tree`, so a symbolic link or
  a missing file is refused). On the disk, after the checkout, no part of the
  playbook's path (`ansible`, `ansible/playbooks`, or the file) may be a link, and
  its real path, resolved from the checkout's own resolved root, must lie inside
  the checkout's `ansible/playbooks/`. Each check alone refuses a link at
  `ansible/playbooks`; the harness deletes each in turn and proves it (see "How to
  test it"). The on-disk check runs before the rollback floor is written.
- The checkout is made from the commit's tree with `read-tree` and
  `checkout-index` into a new directory; it holds the files and no `.git`. A failed
  checkout removes the half-made directory. An apply replaces `current` with a
  link to the new directory only after the rollback floor is written, then removes
  the previous directory.
- The program runs `ansible-playbook` on the verified local checkout, and not
  `ansible-pull`. `ansible-pull` would fetch the repository itself, by branch or by
  a ref, after the verification, so what it ran could differ from what was
  verified. Running on the checkout this program made means the playbook file that
  runs is the file that was signed. That claim stops at the playbook file and its
  path: the program checks no other path, so a link elsewhere in the signed tree
  (in a role, an include or a template) can make the playbook read or run a file of
  the host. The signed tree is trusted for what it contains. The program sets
  `ANSIBLE_CONFIG` to an empty private file and sets no variable that names a plugin or
  module path, so the checkout's `ansible.cfg` is not read. Ansible still loads code from
  the loader directories beside a playbook, in an imported playbook's directory and in a
  role, with no config; those directories are owner-only in `.github/CODEOWNERS` and in
  the delivery register.

## Refusals leave the host untouched

All of the refusals above, and the three step refusals, happen before a work directory
is promoted or the rollback floor changes. The cache may be updated by a fetch (a cache is not what
the host runs). The scenario takes a description of the marker the playbooks
write, the floor, the `current` link, every file in the checkout (owner, mode, size,
modification time, hash) before and after each refusal and asserts the two are
equal. A failed or timed-out apply is different: it does run, so the rollback floor
is raised when the apply starts. A commit older than a failed apply is therefore
refused as `rollback`, and the way forward after a failed apply is a newer commit.
A TERM or INT that has arrived by the time the checkout is done ends the run as
`interrupted` with the floor where it was. One that arrives after the floor was
written raises the floor even if the playbook never got to do anything, and the
way forward is again a newer commit.

## Taking over by hand

Three states stop requests until a person acts. All are fail-closed, and a
unit test makes each of them.

- **A damaged `returned-from` record** (only on a host that enables returns, and only after a
  return). An ordinary apply and a step end as exit 40 `state-unsafe`; a check and a return
  still answer. The file names the commit a return left, so the person looks at
  `/var/lib/pull-trigger/current` and the journal, confirms that the host is where the last
  return left it, and removes `/var/lib/pull-trigger/returned-from`. The next apply then
  removes nothing and is admitted.
- **After a return, `current` no longer holds the floor's commit.** The commit last applied
  (the floor) is the commit the host returned _from_; `current` links to the directory of the
  last good release, which is older. When taking over, read `last-applied` for the floor and
  `present` for the release actually running.

- **A damaged rollback floor.** If `/var/lib/pull-trigger/last-applied` does not hold
  exactly one 40-digit commit id, every request ends as exit 40 `state-unsafe`
  and nothing runs. The commit last applied is the start of the name of the
  directory that `/var/lib/pull-trigger/current` links to, except after a return, when
  `current` is the older release the host was returned to and the floor is the commit it was
  returned from (the `returned-from` record, if it is intact, names it). Check it against the
  history of `main`, then write that id and a newline into `last-applied` (root, mode
  0600). Removing the file instead also clears the error, but the host then accepts
  any signed commit of `main` once, with no floor to refuse an older one.
- **A rewritten `main`.** If history on `main` was rewritten so that the commit
  last applied is no longer an ancestor of the tip, a request for the new tip ends
  as exit 20 `rollback`, because it does not descend from the floor. If the cache
  has also lost the floor commit (for example `repo.git` was removed), the answer is
  exit 40 `git-failed` instead, because git cannot compare the two. In both cases
  the program refuses until the floor is moved by a person who has checked that
  the new history is the intended one: write an id from the new history, one that
  is already applied or that is older than anything to be applied, into
  `last-applied`, or remove the file as above.

## Named limits

- **Signer key handling.** The production signer of a merge is the hosting
  platform's own signing key. Which key goes on the allowlist, how it is
  obtained and how a rotation is made are decisions for the owner. The program
  checks the signature with the keys it is given and requires the verifying
  key's fingerprint to be on the allowlist (git reports a good SSH signature by
  an unlisted key as only "untrusted", so the fingerprint is compared as well). It
  does not fetch or refresh keys, and it does not check expiry of an SSH key
  (SSH keys have none). The code refuses a signature by an OpenPGP key that is
  expired or revoked in the configured block as `bad-signature`, but no test
  makes such a key, so that behaviour is stated here and not proven.
- **Replay.** The commit is the whole request and a commit stays valid while it is
  an ancestor of `main` and newer than the floor. A recorded request can be sent
  again and will run the playbook again; it can never run anything but a
  signed, allowlisted commit of `main`, and never an older one than the last
  applied. A second request of the applied commit changes nothing. It cannot be
  made impossible, because ANS-17 requires that a request can be repeated.
- **Lock semantics.** The lock is `flock` on a file in the state directory. The
  kernel drops it when the holder ends, however it ends, so a dead holder cannot
  wedge the host and there is no stale-lock cleanup. A second request
  asks for the lock again every second for up to `pull_trigger_lock_wait_seconds` (1200 by
  default, 0 refuses at once) and is refused with exit 21 only when the holder outlasts that.
  The wait is on the host, so a check and an apply sent together queue there; they are not
  ordered, and the first to ask after a release takes the lock. A request that is waiting
  ignores a dropped connection, as a running apply does, and still runs when it gets the
  lock; a TERM or INT ends the wait as `busy`. A bundle's spool file is touched on every
  wait, so the run that holds the lock does not sweep it away. Local callers who bypass
  the program are not covered.
- **The first run needs the network** to reach the remote, and a remote that is
  down is exit 40, not a refusal.
- **A root-owned configuration is trusted.** The program refuses a configuration
  or directory that is not owned by the user that runs it or that others can write
  to, but anyone who can write as root can change what it does.
- **The playbook is what is trusted.** The program makes sure that the signed
  playbook is the one that runs. It does not judge what the playbook does.
- **The push receiver believes the tip of `main` the bundle carries.** It refuses a commit that
  is not behind that tip and a bundle with none, and checks the signer, the floor and the
  playbook (see "Push receiver"). A sender that names a fork commit as the tip is believed:
  the host has no `main` of its own. This is the named limit, and the floor reset is a person's
  step in the operator runbook. A host told to require a release tag does not have this
  limit: a commit must then also be named by a tag the owner's release key signed, which the
  holder of the push key cannot make alone (see "The release-tag route"). The program has the
  route; no host's configuration turns it on yet, so on every host this limit still stands.
- **The floor of a bundle host is a seed.** The first floor comes from
  `pull_trigger_floor_seed`, a commit id chosen when the host is enrolled; the receiver
  refuses everything before then. A wrong seed that is newer than the commits to be pushed
  refuses them as `rollback`.
- **The push scenario cuts the container off the network, not off loopback.** It shows the
  receiver needs no network; it does not show what a host's firewall allows. The size limit
  (200 MiB), the deadline (300 s) and the spool bounds (4 files, 400 MiB) are constants of the
  program, not settings.
- **A read of standard input holds the connection.** A sender that dribbles bytes is cut at
  the deadline, but until then the SSH session is open and the spool holds what was sent.
  The spool and the quarantine are swept at the start of the next request.

The eight limits found at review of the first version, each with its state:

- **(a) Output goes to the caller.** The playbook's output, and its `--diff` in
  check mode, are relayed on standard error to the caller, so they reach the CI
  job's log, which is public. Only `no_log: true` and `diff: false` on a task
  that handles a secret (ANS-16) keep a secret out of it.
- **(b) The playbook's tools are not vetted.** `ansible-playbook` and its Python
  environment run as root, and the program does not check their owner or mode.
  Whoever can write to them can run code as root.
- **(c) Closed, and tested.** The program starts with `-I` in its shebang, so a
  `PYTHON*` variable or a file beside it cannot change what it imports. A unit test
  starts a copy with the flags of its own first line, with a module planted beside it
  and another on `PYTHONPATH`, and fails if either is imported; it first starts the
  copy without the flags to show that both would be. The harness runs the installed
  program through its shebang.
- **(d) A killed trigger leaves its playbook running.** If the trigger is killed
  with SIGKILL, its playbook keeps running in its own session while the lock is
  free (the lock's file descriptor is close-on-exec), and the next request's sweep
  of the work directories can remove the checkout that playbook is using.
- **(e) No directory fsync.** The floor and `current` are renamed into place
  without a sync of the directory, so a power loss can roll the floor back by one
  apply.
- **(f) The host playbook must target `all` or `localhost`.** Because of
  `-i localhost,` the playbook gets no inventory variables, and a playbook that
  targets a group ends as exit 30 `no-recap` after the floor was raised.
- **(g) Only the playbook path is checked.** See "The playbook allowlist and what
  the checkout is": the signed-bytes claim is limited to the playbook file.
- **(h) `gpg.x509.program` is not pinned.** Git runs in a fixed environment with
  the global and system configuration switched off, and none of the caller's `GIT_*`
  variables are passed on (a unit test sets hostile ones). The program pins
  `gpg.program` and `gpg.ssh.program` and leaves the x509 one at git's default.
  This is a speculative limit; no known path reaches it, since the program never
  asks git to verify an x509 signature.
- **(i) The drift check reads red after a return.** The floor is the commit the host was returned
  from, and the host runs an older release, so a check of the tip of `main` that expects the
  host to match it will report a difference until a newer commit is applied. That is the truth,
  not a fault. The look of the host (`host_look.py`) reads the floor as "the commit last applied";
  after a return that reading is the commit returned from. Changing that reading is a separate
  change.
- **(j) The floor reader is the lax one.** `last-applied` is read by following links and
  stripping whitespace; the three return-route records are read strictly (see "Return
  requests"). Reading the floor the same strict way is a follow-up, not part of this change.
- **(k) A return makes no check of the host.** It applies the last good release's playbook and
  reports how that ended. Whether the host then matches what that release alone would have
  produced is not read: what a role of the newer release added and no role of the older one
  removes stays (see "What a return does not undo"). Closing that is the work of the roles
  (the `owned_paths` pattern) and of the container tests that run a release and then a
  return, not of this program.
- **(l) A record write can fail, and the apply goes on.** That is by design (a
  fault in the return route's bookkeeping must not stop a delivery). The cost is that the host
  then has no last good until two later deliveries, and the journal line says
  `last-good=not-recorded`. The summary line on standard output does not carry it, because the
  apply workflow's pattern for that line is anchored.
- **(m) The first deliveries after turning it on.** With no `present` record there is no known
  release to capture, so the first delivery logs `last-good=not-recorded` and the second is the
  first that can capture a last good (see "Return requests").
- **(n) A return can go back past a release that never proved itself.** Only a release whose
  apply was followed by a clean second pass becomes last good. If C was applied and no clean
  second pass followed (it failed, or the delivery stopped after the first pass), and D was
  applied after it, a return from D goes to the last release that did prove itself, B, and not
  to C. A repeat of a commit that ends with changes also resets its proof. A caller that wants
  C must ask for it by an ordinary apply of a newer commit; there is no return to C. Between
  an apply returning "applied" and its clean second pass, last good is likewise still the
  earlier release.
- **(o) The return account and key are not made by this role.** A return needs a separate key,
  forced command and sudo entry on the host (modelled on the step key's), made by a separate
  role that is reviewed and not yet written. The sudoers argument list for it will name exactly
  `--mode return` and no other. Nothing in this role enables a return on any host.

## How to test it

From the repository root, with the tools installed as `ansible/README.md`
describes, one command runs lint, yamllint, the interface checks and the
container test (the harness refuses a remote Docker engine):

```text
python3 ansible/harness/run_harness.py ansible/roles/pull_trigger
```

Run it with the Python of the virtual environment that holds the pinned tools.
The scenario builds, inside the container, a throwaway bare remote, throwaway
SSH and OpenPGP keys and a signed history (`molecule/default/files/make_fixtures.py`:
good commits, one by an unlisted SSH key, one by an unlisted OpenPGP key, an
unsigned commit, a commit whose message was changed after signing, a commit with
no playbook, a commit whose playbook is a link, one with a playbook that fails, and a
branch that is not `main`). The only step that reaches outside the container is
the refresh of the package index, once, in `prepare.yml`. Every assertion in
`molecule/default/verify.yml` names the behaviour it proves, so a failing line says
which control broke:

- the wrapper, its directories, the configuration, the state and log directories are
  root-owned, not writable by others, and have the documented modes;
- the return route: three deliveries and one failed apply leave `last-good`, `present` and the
  floor as documented; a return of anything but the recorded last good, an apply or a check of
  the recorded last good, a return on a host that does not enable it and a return with step
  words are refused and leave the host byte for byte as it was; the return of the recorded last
  good leaves the floor and `last-good` where they were and answers with the fields of an
  apply's line; the commit the return left, a second return
  and the commits between are then refused; and a copy of the program with the returned-from
  block cut out applies the commit again (red);
- step requests: no plain apply or check ever runs a step; a step request runs only the
  tagged task with the id the program validated, each of the three steps on its own
  word, and a second request of a step reports no change; each step refusal (not on the
  list, an empty list, a wrong word, another step's word, a step under `--mode apply` or
  `--mode check`, the step mode with a bare commit, a commit older than the floor, an
  unsigned, unlisted-key, tampered or off-`main` commit, and the hostile shapes) leaves
  the host and the step markers byte for byte as they were; a configuration that names
  a step the program cannot run, one whose tag is `all` and one that pairs a step's id with
  another step's tag, stops every request; the
  step account may run a step only through its one sudo argument list and the apply
  account may not;
- check mode reports a change and changes nothing;
- a good commit applies exactly once; the checkout is exactly the commit, with no
  `.git`; a second request is a clean second run;
- an OpenPGP-signed commit applies;
- each refusal, with its reason, leaving the host byte for byte unchanged: a commit not
  on `main`, a commit only another branch holds, unsigned, a non-allowlisted SSH key,
  a non-allowlisted OpenPGP key, a changed message, an older commit, a commit with no
  playbook, a playbook that is a link, a playbook off the allowlist, a playbook that
  climbs out of `ansible/playbooks/`, an allowlist that does, a configuration
  anyone can write to;
- malformed requests (short hex, uppercase, a ref name, an option, two words, a
  commit and a command, a newline, a leading space, nothing) each refused, and no text
  from a caller run;
- a newer commit applies and only its checkout is kept;
- a commit that main has moved away from since it was cached is refused;
- a signed commit in which `ansible/playbooks` is a link, to a directory inside the
  tree and to one outside it, or in which the playbook file is itself a link, is
  refused with the program as installed, and still
  refused when a copy of the program has either of the two link checks deleted (the
  other one refuses, and its own message is asserted);
- a non-root account that may run the program only through `sudo`: with the
  `env_keep` line the request arrives, with another argument list sudo refuses,
  and without the line the answer is exit 20;
- a failing playbook is exit 30 and still raises the rollback floor;
- two overlapping triggers with `lock_wait_seconds` of 0: the second is exit 21 and the playbook ran once
  (the wait itself is proved by the unit tests);
- a run past its limit is stopped, exit 31;
- the unit tests run again on Debian 13 (see below).

The harness runs the role twice, so the second converge must report no change
(the fixtures are made once, in `prepare.yml`).

The push receiver has a scenario of its own, `molecule/push/`, run with
`python3 ansible/harness/run_harness.py ansible/roles/pull_trigger --scenario push`
(CI runs every scenario). It converges the role with `enrolled_host: demo1` and a floor seed,
then, in `prepare.yml` and before the role runs, removes the container from every Docker
network, so everything after the package refresh runs with no network at all. A control
connect from the container must fail. It then sends real bundles to the installed program on
standard input: a check and an apply, the second pass of the same commit (`unchanged`), a later
commit, a signed commit that is not behind the tip of `main` the bundle carries (refused as
`not-on-main`, never run), then the next commit of `main` (applied). It sends the
refusals (a mode word that is not the key's, a playbook that is not the configured one, no
floor, a bundle with no tip of `main`, a commit older than the floor or not descending from it, an unrelated history, a truncated bundle, junk, a bundle that is not stand-alone,
a bundle whose `HEAD` is another commit, an unsigned, tampered or unlisted-key commit) and
checks each leaves the host and the spool as they were. Then the red cases of P1 to P10 and P14
run against copies of the program, and a seed copy with `force: true` shows the floor seed's
guard. The read-the-result command above is run for the first apply and the second pass and
its output is compared with the documented text.

The unit tests (`tests/unit/test_pull_trigger.py`) use the standard library only,
and make real git repositories with real SSH and OpenPGP signatures. They include a
table of hostile requests and seeded property tests of the argument validator. They
need `gpg` and `gpgconf` and fail, not skip, on a machine without them. A commit
signed under an SSH namespace other than `git` is refused, but not because of the
`namespaces="git"` option on the allowed-signers line: git verifies under `-n git`
itself, and removing the option leaves that test green. The option stays as a
second layer and is not counted as a control. The
type check and lint of the program, from `ansible/`, with the virtual environment's tools:

```text
PYTHONPATH=roles/pull_trigger/files:roles/pull_trigger/tests/unit python -m unittest discover -b -s roles/pull_trigger/tests/unit -p "test_*.py"
mypy --config-file roles/pull_trigger/pyproject.toml roles/pull_trigger/files/pull_trigger.py
ruff check roles/pull_trigger
```

CI runs the harness over every role, and the harness's `verify.yml` runs this
role's unit tests again inside the Debian 13 container. CI runs neither mypy nor
ruff over the role's Python, so run those two commands before opening a pull
request. They are the reason this role has its own `pyproject.toml`.

### The test base image (a third-party image, trusted by digest)

The scenario uses the same image as the `sudoers_and_keys` pattern, for the same
reasons, and `ansible/patterns/sudoers_and_keys/README.md` ("The test base image")
describes the image, its source and its limits. In short:
`geerlingguy/docker-debian13-ansible`, referenced as `name:latest@sha256:<digest>`
(CON-3), is Debian 13 with Python and `ansible-playbook` in it. The digest is the
pin and the tag is informational. The scenario needs no systemd, so it sets
`command: sleep infinity`, no cgroup mount, no cgroup namespace mode, no tmpfs, no
`privileged` and no capabilities. The image declares `/sys/fs/cgroup` as a volume, so
the platform sets `keep_volumes: false`, or every run would leave an unlabelled
volume behind. Named limit: the image is trusted by its digest and by review, not
built here.

## How it is delivered

A role is meant to reach a host only through the gated workflow (ANS-17), never by running
`ansible-playbook` by hand. The program is the host's half of that: the workflow
holds a key that can run only this command, the deployment gate (ANS-17) is the approval of a merge
commit: `.github/workflows/release.yml` calls the reusable workflow in `branchLeft/github-workflows`, and the host verifies the commit again by itself. `edge1` is the first host: its
bootstrap and its playbook are `playbooks/edge1.yml`, and the signer it trusts is the one in `trust/edge1.yml`, loaded by that playbook through `vars_files`. The remote and the playbook derivation are in `playbooks/includes/pull_trigger_common.yml`.

### The controls of a step request, and how each is shown to fail

Every control below was broken on purpose in a copy, seen to fail by the named test,
restored, and seen to pass. A new step id, a change to the closed list or to the order of
the refusals is a change to a root program, and the owner reviews it.

| Control                                                                   | Broken by                                                | Fails in                                                                      |
| ------------------------------------------------------------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------- |
| A1 a step must be on the allow-list                                       | removing the not-listed refusal                          | `test_a_step_that_is_not_on_the_allow_list...`, harness refusal cases         |
| A2 the word must be that step's word                                      | skipping the word comparison                             | `test_a_wrong_confirmation_word...`, `test_the_word_of_one_step...`           |
| A3 the request shape is exact                                             | accepting a trailing token                               | `test_every_hostile_step_request...`, the random request test                 |
| A4 a plain request passes no tag                                          | passing a tag when the request has no step               | `test_a_plain_apply_and_a_check_pass_no_tag...`, harness plain-request check  |
| A5 a step is refused before the lock and the fetch                        | moving the step check after the fetch                    | `test_a_step_refusal_comes_before_the_lock_the_fetch_and_the_floor`           |
| A6 the step list is closed in the program                                 | dropping the closed-list test on a configured id         | `test_a_name_that_is_not_one_of_the_programs_steps...`, harness `break-glass` |
| A7 a check request cannot carry a step                                    | letting `--mode check` carry one                         | `test_a_check_request_that_carries_a_step...`, harness refusal case           |
| A8 an apply request cannot carry a step                                   | letting `--mode apply` carry one                         | `test_an_apply_request_that_carries_a_step...`, harness refusal case          |
| A9 the plain account has no step argument list                            | adding `--mode step` to the plain account's sudoers line | harness sudo block                                                            |
| A10 a step on a commit older than the floor is refused                    | skipping the floor test for a step                       | `test_a_step_on_a_commit_older_than_the_floor...`, harness refusal case       |
| A11 a step's tag is its own id's tag and no other                         | accepting any tag with the prefix, not the id's own      | `test_an_id_paired_with_any_tag_but_its_own_is_refused`, harness `tag-all`    |
| A12 two entries cannot share an id                                        | removing the duplicate test                              | `test_every_invalid_step_entry_is_refused`                                    |
| A13 the line of an apply and a check has no step field                    | always adding the step field                             | `test_the_summary_of_a_step_ends_with_the_step...`, harness refusal check     |
| A14 what the caller typed in a step request is never logged               | logging the typed id before it is found on the list      | `test_what_the_caller_typed_in_a_step_request...`                             |
| A15 the step mode with a bare commit is refused, not run as a plain apply | removing the no-step test for `--mode step`              | `test_a_bare_commit_with_the_step_mode...`, harness refusal case              |
| A16 the spec's step ids are the program's step ids                        | adding an id to the spec's `choices` only                | `test_the_spec_lists_exactly_the_step_ids_the_program_holds`                  |

The `command=` text and the key restrictions of the step key are reviewed, not tested
(no SSH server in the harness). A9 proves the sudo lines in this README, not the file
the `ci_step_login` role writes on a host.

### The controls of the push receiver, and how each is shown to fail

Each control below has a unit test that names it and, for P1 to P10, a red case in the push
scenario that CI runs. The scenario works on Debian 13 with the program as installed: it
copies the program, changes one check with a replacement that must match, and runs a request
that the installed program refuses. The copy must answer the red way (the refusal is gone) and
the installed program must still give the refusal, which is the green side.

| Control                                              | Broken by                                          | Fails in                                                                           |
| ---------------------------------------------------- | -------------------------------------------------- | ---------------------------------------------------------------------------------- |
| P1 the request's mode word must equal the key's      | removing the comparison                            | `test_request_mode_word_must_equal_key_mode`, scenario `no-mode-compare`           |
| P2 a host with no floor applies nothing              | removing the no-floor refusal                      | `test_a_host_with_no_floor_applies_nothing...`, scenario `no-floor-test`           |
| P3 a commit older than the floor is refused          | removing the floor comparison                      | `test_a_commit_older_than_the_floor...`, scenario `no-floor-compare`               |
| P4 the signature is checked on a pushed commit       | removing the signature check                       | `test_an_unsigned_commit_is_refused`, scenario `no-signature-check`                |
| P5 the request's playbook must be the configured one | removing the comparison                            | `test_the_playbook_in_the_request...`, scenario `no-playbook-compare`              |
| P6 the bundle's HEAD must be the requested commit    | removing the HEAD test                             | `test_a_bundle_whose_head_is_not...`, scenario `no-head-test`                      |
| P7 the objects are checked with `fsck --strict`      | removing the explicit check                        | `test_an_object_that_fails_git_s_object_check...`, scenario `no-object-check`      |
| P8 standard input is limited in bytes                | removing the limit                                 | `test_a_bundle_over_the_byte_limit...`, scenario `no-byte-limit`                   |
| P9 standard input is read against a deadline         | a blocking read in place of the `select` loop      | `test_a_stalled_stream_ends_at_the_deadline...`, scenario `blocking-read`          |
| P10 the quarantine takes nothing over the network    | allowing `https` in the quarantine's git           | `test_the_quarantine_may_use_the_file_transport...`, scenario `fetches-over-https` |
| P11 the floor seed never moves an existing floor     | `force: true` on the seed copy                     | the push scenario's seed check                                                     |
| P12 the receiver needs no network                    | none: the container has no network when it runs    | the push scenario's control connect, which must fail                               |
| P14 the commit is behind the bundle's tip of main    | removing the ancestry call                         | `test_a_signed_commit_that_is_not_behind...`, scenario `no-main-ancestry`          |
| P13 a floor seed is refused on a host that pulls     | the host check replaced by `true` in the seed copy | the push scenario's pull-host seed check                                           |

The playbook-link, checkout and lock controls are those of the pull route and are shown
by the default scenario and in "How to test it". `check` on this source changes nothing
and does not move the floor (a unit test and the push scenario).

### The controls of the look, and how each is shown to fail

Each was broken on purpose in the program, seen to fail by the named test, restored, and seen
to pass; the record is in the pull request that added the look. The look is read-only and has no
caller input, so what these hold is that a declaration cannot make it do more.

| Control                                                   | Broken by                                          | Fails in                                                                                                                                                                                                                |
| --------------------------------------------------------- | -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| L1 only the five kinds exist                              | letting an unknown kind through                    | `test_a_command_like_entry_is_refused_by_name_whatever_shape_it_takes`                                                                                                                                                  |
| L2 an entry has exactly its kind's fields                 | accepting a field the kind does not name           | `test_a_command_like_entry_is_refused_by_name_whatever_shape_it_takes`, `test_a_command_like_entry_is_refused_and_runs_nothing`                                                                                         |
| L3 a file fact reads only below its allowed directories   | accepting any absolute path                        | `test_a_file_outside_the_four_directories_or_not_plain_is_refused`                                                                                                                                                      |
| L4 a unit is a plain unit name                            | accepting any text as a unit                       | `test_a_unit_that_is_not_a_plain_unit_name_is_refused`                                                                                                                                                                  |
| L5 the GET goes to the loopback address only              | connecting to the name given for the `Host` header | `test_the_host_header_is_the_declared_name_but_the_connection_is_loopback`                                                                                                                                              |
| L6 a unit's reply is one of a closed list of words        | printing the reply as it came                      | `test_a_unit_answer_that_is_not_a_known_word_is_not_repeated`                                                                                                                                                           |
| L7 only a line of the one shape is printed                | dropping the shape check                           | `test_a_line_that_is_not_of_the_one_shape_is_not_printed`                                                                                                                                                               |
| L8 an apply and a step print no look                      | printing the look for every mode                   | `test_an_apply_and_a_failed_playbook_print_no_look`                                                                                                                                                                     |
| L9 a fault in the look cannot change a verdict            | removing the guard around the look                 | `test_a_fault_in_the_look_never_changes_the_verdict`                                                                                                                                                                    |
| L10 a name cannot trip the plan job's secret scan         | removing the word check                            | `test_a_name_with_a_word_the_plan_scan_reads_is_refused`                                                                                                                                                                |
| L11 a refusal runs nothing for the entry                  | running the unit check before the field check      | `test_a_refused_entry_runs_nothing_and_is_named`                                                                                                                                                                        |
| L12 the repository's own file has no refusal              | adding a command-like entry to `facts.json`        | `test_the_declared_file_of_the_repository_has_no_refusal`                                                                                                                                                               |
| L13 the monitoring directory reads only its public copies | naming a rendered file, or dropping the narrowing  | `test_the_monitoring_directory_reads_only_the_three_public_copies`, `test_the_public_copies_are_repository_files_and_never_a_rendered_output`, `test_a_narrowed_root_hashes_the_named_file_and_never_a_sibling_or_link` |

### The controls of the return route, and how each is shown to fail

Each control has a unit test in `tests/unit/test_pull_trigger_return.py` that runs a copy of the
program with exactly one mechanism cut out (the copy is made by a replacement that must match
once, so a program that no longer matches fails the test instead of passing quietly), and
requires the scenario to go red with a message that names the mechanism; the same scenario on the
real program is green (`SabotageTests`). The default scenario also runs a copy with the
returned-from block cut out (`no-returned-from`).

| Control                                                                          | Broken by                                                                                           | Fails in (sabotage row)                                                                                                       |
| -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| G1 a return must equal the recorded last good, on each source                    | the call removed at the pull route, at the bundle route                                             | G1a, G1b; G1c the comparison itself                                                                                           |
| G2 a host that does not enable returns refuses them                              | the not-enabled refusal removed                                                                     | G2                                                                                                                            |
| G3 a return is still signature-verified                                          | the authority check skipped                                                                         | G3a                                                                                                                           |
| G4 a return is still an ancestor of `main`                                       | the ancestor check skipped                                                                          | G4                                                                                                                            |
| G5 a return does not lower the floor                                             | the return mode's row given the floor write                                                         | G5                                                                                                                            |
| G7 a return cannot be chained                                                    | the return leaving its release returnable, and the floor check cut too (G17 holds that check alone) | G7                                                                                                                            |
| G8 the commit a return left is not applied again                                 | the returned-from test removed                                                                      | G8; Molecule `no-returned-from`                                                                                               |
| G9 only a release that proved itself becomes last good                           | the proven test removed                                                                             | G9                                                                                                                            |
| G10 no record is a refusal of its own, never an acceptance                       | the absent-record refusal removed                                                                   | G10                                                                                                                           |
| G11 a release not applied as returnable is not returned from                     | the flag test removed                                                                               | G11                                                                                                                           |
| G12 a repeat of a commit can lower the returnable flag and never raise it        | the flag combined by "or"                                                                           | G12                                                                                                                           |
| G13 the exception to the floor is the mode's, never the commit's, on each source | the exemption keyed on the record at each floor check                                               | G13a, G13b                                                                                                                    |
| G15 a failed write of last good removes last good                                | the removal deleted                                                                                 | G15                                                                                                                           |
| G16 a step puts last good out of reach                                           | the step branch disabled                                                                            | G16                                                                                                                           |
| G17 a return needs the present record to be of the release the floor names       | the comparison with the floor removed                                                               | G17                                                                                                                           |
| G18 a step does not start when last good cannot be removed                       | the failed removal ignored                                                                          | G18                                                                                                                           |
| G19 a last good that cannot be removed holds every return off                    | the not-returnable write for that run removed                                                       | G19                                                                                                                           |
| R1 to R7 each check of the record reader, one at a time                          | the not-a-file, owner, mode, link-count, size, link-following and content checks cut out in turn    | `test_each_check_of_the_record_reader_is_its_own_mechanism`, `test_the_content_check_of_a_commit_record_is_its_own_mechanism` |

### The release-tag route

`docs/pull-signer-trust.md` (T8) names the gap this closes: a host that takes a commit by
push has no `main`, so any holder of the push or check key can name a commit of their own as
`main`, and the commit signer's key (GitHub's) signs commits on every branch. The control is a
trust root the host can check offline: a release tag signed by a key the owner holds.

The program has two more configuration keys, both optional and absent from every host's
configuration today (the role does not write them, and the trust files and
`check_enrolment.py` do not yet carry them), so no host behaves differently:

- `release_signers`: a list of `{format, key}`, as `signers` is. These keys are read for a tag
  and for nothing else. A key of `signers` is never read for a tag.
- `require_release_tag`: `true` or `false`. `true` with no release key is a refused
  configuration (`config-invalid`), not a host that refuses every request.

When it is `true`, the one admission method that both sources and every mode (apply, check
and step) call requires, in place of the commit's own signature, that:

1. a tag under `refs/tags/release/` was fetched (pull route) or carried in the bundle (push
   route). The pull route empties its private namespace first, so a tag withdrawn at the
   remote is gone on the next request;
2. the ref is an annotated tag object whose own text names exactly this commit (a lightweight
   tag, and a tag of a tag, are dropped) and a name of the shape `release/YYYYMMDD.N` in that
   text, whatever the ref is called, so a tag signed for another purpose is not replayed;
3. more than 64 such tags is `too-many-release-tags`, and not a cut: junk cannot crowd a real
   tag out unseen. Fewer are each checked;
4. the tag's own signature, read from the tag object's bytes and never from the commit,
   is good and by a release key. An SSH signature must be made under the namespace `git`; an
   OpenPGP signature is refused if its key is expired or revoked, or if any signature status
   is bad. Anything else is `release-tag-missing`, which leaves the host as it was.

The pull route keeps its ancestor-of-`main` test and its floor first. The push route keeps its
floor. Neither reads the commit's signature in this mode.

What is not built, and so not proved: the sender (`branchLeft/github-workflows`, `git bundle
create`) does not yet put the tags in the bundle; no release key exists; the role, the trust
files and `check_enrolment.py` do not carry the two keys; the `release/*` tag ruleset (standards
tooling) and the tag trigger of the delivery do not exist. SSH user verification (the PIN) is the
design's open spike question and is not enforced here. Until those are done and the owner has
signed a release, nothing may set `require_release_tag`, because the host would refuse every
push.

| Control                                                  | Broken by                                           | Fails in                                                                                                     |
| -------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| R1 a host that requires a tag refuses a commit with none | skipping the tag check                              | `test_a_commit_with_no_tag_is_refused...`, and every refusal case                                            |
| R2 only a release key's signature counts                 | accepting the commit signers, or any good signature | `test_a_tag_signed_by_a_key_that_is_not_a_release_key_is_refused`                                            |
| R3 the signature is read from the tag, not the commit    | reading the commit's signature                      | `test_a_commit_signed_by_a_release_key_with_no_tag_is_refused`                                               |
| R4 the tag names exactly this commit, directly           | dropping the header test                            | `test_a_tag_that_names_another_commit...`, `test_a_tag_names_a_commit_directly_only_if_its_own_lines_say_so` |
| R5 the name in the signed text has the release shape     | dropping the name test                              | `test_a_signed_tag_with_a_name_outside_the_release_shape_is_refused`                                         |
| R6 an SSH signature is bound to the namespace `git`      | `check-novalidate` with another namespace           | `test_a_signature_made_under_another_ssh_namespace_is_refused`                                               |
| R7 a tag changed after signing is refused                | not checking the signature                          | `test_a_tag_whose_message_was_changed_after_signing_is_refused`                                              |
| R8 more than 64 candidates is its own refusal            | cutting the list in place of refusing               | `test_more_tags_than_the_limit_are_refused_as_their_own_reason...`                                           |
| R9 a withdrawn tag is gone on the next fetch             | not emptying the namespace                          | `test_a_tag_withdrawn_at_the_remote_is_gone_on_the_next_request`                                             |
| R10 a host not told to require a tag is unchanged        | reading tags without the flag                       | `test_a_host_that_is_not_told_to_require_a_tag_ignores_tags_and_reads_the_commit`                            |

These are unit cases on real git, real tags and real SSH and OpenPGP signatures, on both
sources. There is no Molecule scenario for this route yet, because no installed host takes the
keys.

## How to change it safely

1. Change the tasks, the defaults and `meta/argument_specs.yml` together: the spec
   and the defaults must agree. A new step id is two edits, `STEP_IDS` in the program
   and the `choices` of the step `id` in the spec; a unit test fails when they differ.
2. Change the program, its configuration check, its `Why` sentences and the
   exit-code table in this README together. Every sentence a refusal can give is
   fixed text in the `Why` enumeration, so that no text from a caller reaches a log;
   keep it that way.
   The look keeps its own fixed words (`LookWhy`) and its own closed lists, and a unit test
   holds this README to them.
3. Keep every task able to run under `--check --diff`, and keep the role idempotent.
4. A control is changed only with its proof: weaken the control in a copy, see the
   named assertion in `verify.yml` or the unit test fail, restore it, see it pass.
   Removing a refusal removes a line of the list in "How to test it".
5. Run the harness and the three commands in "How to test it" before opening a
   pull request.
