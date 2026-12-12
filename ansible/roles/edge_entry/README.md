# edge_entry

Installs the tenant edge's entry account: one account that may run only the edge entry program, one
sudoers file that grants it that one program, and one forced-command key line, so the controller can
publish or withdraw one tenant's hostname without a person on the host.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14). The role is modelled on `tenant_entry` (the app host's) and
`db_t1_tenant_entry` (the database host's): the same shape, a locked account, one sudoers grant and
one forced-command key line, so that the estate has one pattern for "a key that may run one program as
root" and a reviewer reads the same three things in each.

## What the role does, and what it does not

The role makes the three things that bound who can run the program `branchleft-edge-entry`:

- the account `edge-entry`: a system account with a shell (sshd runs a forced command through it) and
  a password field of `*`, so no password can match; its home and `.ssh` directory are root's, so the
  account cannot add a key or take the restrictions off the one it has;
- its sudoers file, two lines: one keeps the request text through sudo for this program alone, one
  grants the account the program with the one argument `--from-ssh`, as root, with no password. sudo
  matches a command with arguments exactly, so no other argument list passes;
- its authorised keys, exactly one line: the controller's key, `restrict`ed (no terminal, no
  forwarding of any kind, no agent, no X11, no user rc) and forced to
  `/usr/bin/sudo -n /usr/local/sbin/branchleft-edge-entry --from-ssh`.

It does not install the program, the two directories it writes or the zone file it reads: the
`edge_stack` role does, for its tenant profile ("The tenant edge's entry files" in that role's README).
This role reads that the program is there, a regular file that is root's and that only root can write,
and refuses by name before it touches the account or the key when it is not. It does not run the
program: a request is made over SSH by the controller, never by Ansible. It does not mint, store or
print a key: the controller's public key is the role's one input. It does not give the key any network
reach (see "How the key reaches the host").

## What the key can ask for

sshd runs the forced command whatever the client sent and puts the client's words in
`SSH_ORIGINAL_COMMAND`. `--from-ssh` makes the program read that variable and accept exactly
`publish SLUG` or `withdraw SLUG`, one space apart, with the slug the program's own rule
(`[a-z0-9-]{1,63}`) and nothing else. `publish` reads the tenant's descriptor from standard input
(64 KiB at most); the program checks it before it writes (see `hetzner/edge-t/render.md`, "What the
program refuses"). Everything else exits 2 and writes nothing: `routes` (root's), a third word, a
different space, a newline, a shell character, no command at all. A request that reaches the program
leaves one syslog line (verb, slug, result, never a body).

| Layer        | What stops what                                                                                                        |
| ------------ | ---------------------------------------------------------------------------------------------------------------------- |
| The key line | `command=` runs one command whatever is asked; `restrict` refuses a terminal, every forward, the agent, X11 and rc.    |
| The account  | No usable password; a home and `.ssh` it cannot write; no group but its own.                                           |
| sudo         | One program with one argument. The same program with `routes`, with no argument or with `--from-ssh` twice is refused. |
| The program  | Two verbs over ssh, a slug and a body it validates; root's file that the account cannot replace.                       |

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares two inputs.

| Variable             | Default | Meaning                                                                                                                                                                     |
| -------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `edge_entry_enabled` | `false` | The owner's switch. `false` removes the account, its sudoers file and its key line if they are there, and changes nothing on a host that never had them. `true` makes them. |
| `edge_entry_key`     | none    | The controller's public key: one ed25519 public key on one line. Read only when the role is on; absent, empty or malformed then stops it by name.                           |

No default for the key (ANS-7). Every path, the account name, the sudoers lines, the key options and
the key pattern are in [`vars/main.yml`](vars/main.yml), where an inventory value cannot change them.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`, with `min_ansible_version` in `meta/main.yml`
  equal to it.
- The program installed by `edge_stack` (tenant profile) at `/usr/local/sbin/branchleft-edge-entry`.
- Target: Debian 13 with `sudo`, `visudo`, `procps` (`pgrep` and `pkill`, which a switched-off run uses) and
  an OpenSSH server.

## What it changes on a host

Only when `edge_entry_enabled` is true:

- The account `edge-entry` (system, shell `/bin/sh`, password `*`, home `/home/edge-entry`, no home
  created by `useradd`); a password or shell that a person changed on it is put back.
- `/home/edge-entry` and `/home/edge-entry/.ssh`: `root:root`, `0755`.
- `/home/edge-entry/.ssh/authorized_keys`: `root:edge-entry`, `0640`, exactly one line:

```text
restrict,command="/usr/bin/sudo -n /usr/local/sbin/branchleft-edge-entry --from-ssh" KEY
```

- `/etc/sudoers.d/edge-entry`: `root:root`, `0440`, checked by `visudo -csf` before it replaces
  anything:

```text
Defaults!/usr/local/sbin/branchleft-edge-entry env_keep += "SSH_ORIGINAL_COMMAND"
edge-entry ALL=(root) NOPASSWD: /usr/local/sbin/branchleft-edge-entry --from-ssh
```

The second line is the one grant. The first only keeps one variable through sudo for that program,
which is how the program reads the request.

## Switching it off

Off means off. When `edge_entry_enabled` is `false` the role removes what it made, in the reverse of
the order it makes it: the key line (so the controller's key can no longer log in), then the sudoers
file, then the account, then its `.ssh` and home directories. A host that never had them changes
nothing, and the switched-off role reads no key, no program and no stack, so it also runs on a host
where `edge_stack` is off. What it does not touch, on purpose: the descriptor directory, the routes
directory, the published descriptors and the entry program, which `edge_stack` owns. Switching the
role off cannot take a published site down; a tenant name already published stays served.

Two things are checked before anything is removed or ended. First, that the account is the one this
role made: a system account (uid 999 or lower) with the comment `Tenant edge entry, forced command`
and the home `/home/edge-entry`, and a home owned by root. An account of that name that is a
person's, or a home with their files, is refused by name with "nothing has been removed", and the
account, its files, the sudoers file and the key line are left whole; the host's owner looks at it
and removes it by hand if it is not a person's. Second, once the key line and the sudoers file are
gone, any process still running as the account (a session or command that began before they went)
is asked to end, then made to end, and the role refuses, leaving the account in place, if one will
not, so that no process keeps running under a uid that is freed. In that case the way in is
already closed, and the role finishes when it is applied again after the process is ended.

## How to test it

Unit tests, from `ansible/roles/edge_entry`:

```text
PYTHONPATH=files:library ../../../.venv/bin/python -m unittest discover -b -s tests/unit
```

The harness runs lint and the container scenario:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/edge_entry
```

The scenario starts a real OpenSSH server in the container, with forwarding, terminals and the agent
all allowed on the server's side, installs the repository's real entry program as `edge_stack` would,
applies the role, and then makes real ssh connections with the controller's throwaway key. It proves:

- the second apply changes nothing, a check-mode run over the configured host changes nothing, and a
  check-mode run over a host with a second key, a widened sudoers grant and a changed password field
  changes none of it, while a real run puts all three back;
- `publish blog` with a descriptor on standard input leaves the descriptor and its route, and
  `withdraw blog` removes both;
- each of these is refused, writes nothing and runs nothing else (a marker file a shell would make is
  absent): another verb (`routes`), extra words, doubled and padded spaces, upper case, a path in the
  slug, a second command after `;`, `&&`, `|`, `$()`, backticks or a newline, a plain command, `sh -c`,
  an interactive shell, and no command at all;
- a terminal (`-tt`) is refused by the key line, a local forward (`-W`) and a remote forward (`-R`)
  are refused, and another key and another account are not let in;
- as the account itself, `sudo` of anything else, of the program with another verb, with no argument
  or with the flag doubled is refused, and so is any write to the descriptor and routes directories,
  its own key file, its own `.ssh` and the program;
- the role refuses a key with options in front, of another type, cut short, doubled, empty or absent,
  and a program that is missing, writable by its group or not root's, each by name, changing nothing;
  and, switched off after being on, the role removes the key line, the sudoers file, the account and its
  home, a command still running as the account is ended first, the controller's key no longer logs in,
  and the directories, the program and the published
  descriptors are untouched; switched off again (a run and a plan) on a host with none of it, it
  changes nothing; and on a bare host with no program a switched-on run is refused before it has made
  an account, a sudoers file or a key line, and the key logs in again when it is switched back on;
  and over an account of that name that is a person's, with a file in its home and a sudoers file of
  its own, the role refuses and the account, the file and the sudoers file are all still there;
- no key body is in the Ansible log, with a canary showing the log was read.

The control is proven by sabotage, recorded on the pull request that added the role: the key line
without `restrict`, the sudoers grant without its argument, the program accepting `routes` over ssh,
the removal without its account check (a person's account was removed) and without its process step
(the role refused to free an account with a command still running),
and the key line forced to a shell each turn a named check red.

## How the key reaches the host

The controller's key is public and already in this repository: it is the second entry of
`ci_jump_keys` in `ansible/owner_vars/edget.yml` (and edge1's), the key the ops1 provisioning
controller generates for itself. Nothing is copied to the host by a person. The role takes it as
`edge_entry_key`, which the host's playbook reads from `owner_vars/edget.yml`, a file the gated
delivery already carries to edge-t. Making that entry is the owner-merged wiring change ("Owner
steps"); this role has no host in its list until then.

## How it is delivered

Delivery to a host is the gated workflow only (ANS-17): a plan in check mode, the approval of the
protected environment, a pull of that exact commit, and a second run that must report zero changes.
Nothing applies the role from a laptop. The controller's requests are not delivery: they are made over
SSH by the controller, with the key this role installs.

Order: `edge_stack` is applied first and seen on edge-t (the program, the two directories and the
two files it reads are there, and a second run changed nothing), and then `edge_entry` is switched
on. In the playbook `edge_entry` follows `edge_stack`, so the two can also go in one apply, but a
run that reaches this role with the program absent stops the host's whole apply here by name, which
holds back every role after it; the refusal comes before this role has changed anything.

In check mode the program check is skipped, because on a first plan the `edge_stack` role has only
reported what it would install in the same run; a real run without the program stops by name. The
sudoers file is not checked by `visudo` in check mode (a limit of `copy`), so a plan shows a change
where an apply may still refuse it.

## Owner steps

The role is in no host's list. The wiring is the owner's because it edits `ansible/checks/` (the host
role list, the owner-variable allow-list), which only the owner merges (`.github/CODEOWNERS`):

1. **Wire it to edge-t.** Add `edge_entry` to `ansible/checks/host_roles/edget.yml` after `edge_stack`,
   add it to `ansible/playbooks/edget.yml`, and add `edge_entry_enabled: false` and `edge_entry_key`
   (the controller's public key, the same line as its `ci_jump_keys` entry) to
   `ansible/owner_vars/edget.yml`, with the two names allowed by the enrolment check.
   _Done when:_ the plan for edge-t lists the role and every one of its tasks as skipped.
2. **Turn it on, after the edge stack is applied and seen.** Set `edge_entry_enabled: true` in
   `owner_vars/edget.yml` once `edge_stack_enabled` has been applied and the program is seen on edge-t.
   The role refuses by name, before it changes anything, while the program is absent. To take the way in away, set it back to `false`: the account, sudoers file and key line are removed on the next apply.
   _Done when:_ the apply reports the account, sudoers and key tasks changed and a second run changes
   nothing.
3. **Look.** From the controller, `ssh edge-entry@EDGE_T publish SLUG` with a descriptor on standard
   input, then the listing of `/var/lib/branchleft/edge-descriptors` on edge-t, then `withdraw SLUG`
   and the listing again; and a request with any other first word refused.

## How to change it safely

- A change to the key options, the sudoers lines, the account or the program's path is a change to what
  a key may do as root on the public edge. It needs the deep review, with the sabotage recorded.
- The flag and the program path are copies, held equal by `tests/unit/test_edge_entry_role.py`: the
  flag to the program's `SERVE_FLAG`, the path to `edge_stack`'s `edge_stack_entry_program`. Change
  them in one change.
- The program is `hetzner/edge-t/entry/branchleft_edge_entry.py`; its own tests hold what it accepts
  from ssh. Widening `SSH_REQUEST` there widens what the key can ask for.

## Named limits

- **No `from=` on the key line.** The tenant edge's firewall admits port 22 only from edge1's public
  address, which this repository deliberately never holds, so a `from=` would need an address written
  into a public repository (the same reason `tenant_scrape_tunnel` gives). The network layer, the
  restricted key and the program are the layers.
- **The container is not edge-t.** The scenario's sshd runs without PAM or systemd. The first live
  request is the evidence for the rest (see "Owner steps", 3).
- **The key's reach is not here.** Which hosts the controller's key may connect to is the jump lists'
  (`ansible/owner_vars/edge1.yml`, `ci_jump`); this role adds no reach.
- **The sudoers file is not validated in a plan** (above).

## Clauses this role exercises

ANS-2 (a typed program, elsewhere), ANS-7 (no default for the key), ANS-10 (check mode: the program
check is skipped with its reason in the task), ANS-11 (idempotence), ANS-12 (no role imports another:
the two shared values are copies held equal by a test), ANS-14 (this README), ANS-15 (a container test),
ANS-16 (`no_log` and `diff: false` where the key passes) and ANS-17 (the gated pull).
