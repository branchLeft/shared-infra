# tenant_depart_entry

This role gives the tenant application host one narrow way in for the platform's controller when a
tenant departs: an SSH key whose only permitted command removes one tenant's slot (the unit, the
containers and networks, the deploy key, the volumes, the secrets and the stack directory) from a
validated name, and says whether it is gone. It is the departure's counterpart of `tenant_entry`,
which sets a slot up. It is off by default.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

There is one switch, `tenant_depart_entry_enabled`, and it is off unless a host's inputs turn it on.

With the switch **on**, in order:

1. Refuses a key that is not one `ssh-ed25519` public key on one line, and an address list that has
   no entry or an entry that is not one IPv4 address or one range of at least 256 addresses. Nothing
   changes on a refusal.
2. Makes the account `tenant-depart`, with a shell (sshd runs a forced command through it), a
   password entry no value can match and a home that belongs to root.
3. Installs the program `/usr/local/sbin/branchleft-tenant-depart-entry` as root.
4. Installs a sudoers rule that lets the account run that one path, as root, with the one argument
   `--from-ssh`.
5. Installs the departure key as the account's only authorized key, as
   `restrict,from="ADDRESSES",command="/usr/bin/sudo -n /usr/local/sbin/branchleft-tenant-depart-entry --from-ssh"`.

With the switch **off**, the key, the rule and the program are removed (the key first, so the way in
closes before anything else), and nothing is made. The account stays and is inert: it has no key and
no rule. A host that was never given the role is unchanged.

The program, `files/branchleft_tenant_depart_entry.py`, is what a client reaches. sshd runs it
whatever the client asked for and leaves the client's request in `SSH_ORIGINAL_COMMAND`. The request
is accepted in exactly two shapes, `VERB SLUG`, and nothing is read from standard input:

| Request       | What it does                                                                                                                                   |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `depart SLUG` | Removes the slot in the order below, then reads each part back. A slot already removed says `result=nothing-to-remove` and nothing is changed. |
| `status SLUG` | Prints what of the slot is still there. Changes nothing.                                                                                       |

`depart` undoes onboarding in the one order that leaves nothing running against what is being removed:

1. stop and disable the slot's unit `branchleft-compose@SLUG.service`;
2. remove the slot's containers (found by the compose project label and its working directory label,
   so a container of any other stack is never matched);
3. remove the slot's networks (a network is removed only if its name starts with `SLUG_`);
4. revoke the slot's deploy key through the deploy slot program, when the slot has one;
5. remove the slot's three volumes (`ghost-SLUG-content`, `-adapters`, `-metrics`);
6. delete the secrets file and the image pin;
7. delete the stack directory.

It prints one line for each, then `uid-claim=kept`, `marker=kept` and `result=removed` or
`result=nothing-to-remove`. **It never frees the uid.** The claim file and the register's marker stay,
so neither the name nor the uid is handed to another tenant by this program; freeing a uid is a
separate decision (see "Named limits").

The program refuses, and changes nothing:

- any request that is not one of those two shapes, an unknown verb, or a name that fails the slot-name
  rule (reasons `request-shape`, `unknown-verb`, `slug-shape`; exit 1, one line `refused: REASON` on
  standard error, never the request text);
- a slug the onboarding entry point did not claim, which includes a tenant set up by hand and every
  stack that is not a tenant's: only a slug with a marker in the register is served (`not-claimed-here`);
- a register that is not as onboarding leaves it (a link, not owned by root, loose in mode:
  `register-unsafe`), and a path in the slot that is a link or lies outside the slot's directories
  (`path-outside-slot`, `path-unexpected`);
- a request made while another is running, including an onboarding (exit 3, `busy`), and a step that
  fails or a part still there on the read back (exit 4).

It does not:

- make, start or change anything. There is no way to claim a slug, write a secret or start a unit
  through this key; the onboarding key is another key on the same host, for another program.
- touch another tenant: every container, network, volume and file is named from the one validated
  slug, and the scenario departs one tenant beside another and reads the other the same before and
  after.
- decide that a tenant may depart. The controller does, from the owner's departure approval and in an
  order in which the final export comes first.
- remove a tenant's edge route, name or database. The database host has its own entry point
  (`db_t1_tenant_depart_entry`); edge and DNS have none yet (see "Named limits").
- add itself to any host's play. See "How it is delivered".

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the three inputs and Ansible checks
them when the role starts.

| Variable                      | Default | Meaning                                                                                           |
| ----------------------------- | ------- | ------------------------------------------------------------------------------------------------- |
| `tenant_depart_entry_enabled` | `false` | Whether the entry point is installed.                                                             |
| `tenant_depart_entry_key`     | none    | The departure key, one `ssh-ed25519 AAAA...` line, no comment. Hidden from logs.                  |
| `tenant_depart_entry_from`    | none    | The source addresses the controller connects from: a list of IPv4 addresses or /24 to /32 ranges. |

The key and the addresses have no default (ANS-7) and are read only when the switch is on; the role
stops, naming the input, when the switch is on and either is absent or has the wrong shape. They are
private to the estate, so they are supplied at run time and never committed (ANS-16), and every task
that handles the key hides its result and its diff. A key with a comment or an option, a second line,
another key type, a wildcard, a name or a list with a bad entry is refused by name before anything
changes: the line is written into an authorized_keys file, and a second line there would be a second,
unrestricted key. Everything else is fixed in [`vars/main.yml`](vars/main.yml) with its reason beside
it, and an inventory value does not move it.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; no collection beyond `ansible.builtin`.
- Target: Debian 13 with `/usr/bin/python3` (3.13), `sudo` and `visudo`, `systemd`, Docker at
  `/usr/bin/docker`, and an SSH server that reads the account's `authorized_keys`.
- The onboarding side present for a slug to be served: `tenant_entry` (its register directory and
  marker), and the deploy slot program from `deploy_slot_keys`, which the program calls to revoke.
  A host without them has no slot with a marker, and every request is refused `not-claimed-here`.

## What it changes on a host

With the switch on:

| Path                                              | Owner : group        | Mode   | What                                      |
| ------------------------------------------------- | -------------------- | ------ | ----------------------------------------- |
| `/usr/local/sbin/branchleft-tenant-depart-entry`  | root : root          | `0755` | The program                               |
| `/etc/sudoers.d/tenant-depart`                    | root : root          | `0440` | The one rule, checked with `visudo -csf`  |
| `/home/tenant-depart`, `/home/tenant-depart/.ssh` | root : root          | `0755` | The account's home, which it cannot write |
| `/home/tenant-depart/.ssh/authorized_keys`        | root : tenant-depart | `0640` | The one restricted line                   |

and the system account `tenant-depart`. At run time the program takes the onboarding register's own
lock, so a claim and a departure never interleave, and writes one line to the system log for each
request (the verb, the slug and a fixed result or reason; never the request text).

With the switch off, the three files that make the way in (the key, the rule and the program) are
absent.

The sudoers file holds two lines: `Defaults!PROGRAM env_keep += "SSH_ORIGINAL_COMMAND"`, which keeps
the one variable the program needs through sudo and only for this program, and the rule
`tenant-depart ALL=(root) NOPASSWD: PROGRAM --from-ssh`. sudo matches a command with arguments
exactly, so no other argument list passes.

Decisions a reviewer should know the reasons for:

- **Its own account, key, rule and program.** Nothing is shared with `tenant_entry`, so the key that
  sets a slot up cannot remove one and the key that removes one cannot set one up. A test holds that
  the two do not accept each other's verbs.
- **Three layers, each holding alone for what it holds.** The key's options (`restrict`, the source
  addresses, one command) decide what sshd will run; the sudoers rule decides what the account can run
  as root if it ever got a shell; the program decides what a request may ask. The scenario tries each.
- **The account cannot loosen its own restrictions.** Its home, `.ssh` directory and key file belong
  to root.
- **Run as root, no `docker` group.** Membership of the `docker` group is root-equivalent. The program
  runs as root through the one sudo rule instead (under `python3 -I`, so no environment or current
  directory changes what it imports), with a fixed environment for every child it starts, an absolute
  path for every program, and no shell line anywhere.
- **Only what onboarding claimed.** The marker is the proof that the onboarding entry point made the
  slot. A slug without one is refused whatever else exists on the host, so the key cannot be used to
  remove a stack that is not a tenant's.
- **Remove, then read back.** Each part is looked for after it is removed, and a part still there is
  `failed` (exit 4). A command that exits 0 is not taken as proof.
- **Idempotent by looking first.** Each step acts only on what exists, so a second request changes
  nothing and says `nothing-to-remove`.
- **The copies are held equal.** No role imports another (ANS-12), so the slug rule, the register
  location, the marker format, the address rule and the volume names are copies, and a test compares
  each with the onboarding entry point. The claim directory is the volume program's, which no role
  here may name, so only the scenario holds it.

## How to test it

From the repository root, with the tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/tenant_depart_entry
```

The unit tests run without Docker, from `ansible/roles/tenant_depart_entry`:

```text
PYTHONPATH=files ../../../.venv/bin/python -m unittest discover -b -s tests/unit -p "test_*.py"
../../../.venv/bin/mypy --strict files tests/unit
```

`test_branchleft_tenant_depart_entry.py` runs the program against a temporary register and stand-ins
for `systemctl`, `docker` and the slot program that keep state and apply a removal: the order of the
steps, a second request changing nothing, a bystander slot left alone, a slot set up by hand refused,
a link or a loose marker refused, hostile requests, `status`, and a busy lock.
`test_tenant_depart_entry_role.py` holds the switch, the key line, the sudoers rule, the inputs, the
separation from `tenant_entry` and the copies.

The Molecule scenario starts a real `sshd` of its own in a container, one stand-in program installed
under the three names, and the real `sudo`, with three slugs on the host (one to depart, one beside it,
one set up by hand). It connects with the departure key and asks for: the departing slot's status, its
departure and its status again (gone); the same departure again (the stand-ins are not called to act,
eight acting calls in all); the slot beside it (read, the same before and after); the by-hand slot and
an unknown one (refused); a shell and other commands, the onboarding verbs, bad names and no command
(each refused, no marker file written); a pty, port forwards and scp (refused); a key that is not
listed and the departure key from another address (turned away). It then turns the switch off (the key,
the rule and the program are gone, and the key is turned away) and on again. It cannot prove the real
Docker, systemd or the real slot program; those are the first live run's.

## How it is delivered

Only through the gated workflow (ANS-17): the plan in check mode, the approval, the pull of that exact
commit on the host, and a second run that must report no change. **Nothing delivers this role yet, and
with the switch off it would deliver nothing:** it is in no host's play, so merging it changes no host.
The steps that make it live are the owner's, because they edit files a role change may not
(`ansible/checks/host_roles/`, the host's playbook, `ansible/owner_vars/`, `roles/host_inputs/`):

1. Add `tenant_depart_entry` to `ansible/checks/host_roles/appt1.yml` and the application host's
   playbook, after `tenant_entry`. With the switch off the apply changes nothing but the role's own
   absent files, and the second run reports no change.
2. Supply `tenant_depart_entry_enabled: true`, `tenant_depart_entry_key` and `tenant_depart_entry_from`
   for that host through the host's inputs.
3. After the gated apply and a second run that reports no change, the live proof is that the controller
   removes a disposable tenant's slot through it twice (the second run changes nothing), reads it back
   from the host, and that a second tenant on the host reads the same before and after.

Check mode shows less than an apply, and the gaps are named. The sudoers syntax check is the module's
`validate`, which does not run in check mode, so a plan shows the file as a change where an apply may
still refuse it. Every other task supports check mode; with the switch off, a plan on a host that never
had the role shows no change.

## How to change it safely

1. The key line, the sudoers rule and the program's accepted shapes are one boundary. A change to any
   of them is read with the other two, and the scenario's hostile cases are extended in the same pull
   request.
2. Never widen the rule: no wildcard, no extra argument, no second command, no `SETENV`, no `docker`
   group. The tests name each.
3. Never let the program read standard input, take a path from a request, run a shell line, or print
   what a child program said. A test holds each.
4. A new verb is a new boundary, not a flag on this one: file it as its own entry point.
5. Never let the switch default to on.
6. A control is proven by sabotage: loosen it, see the named test go red, restore it with
   `git restore`, see green.

## Named limits

- **Nothing calls this program yet.** The controller's adapter for the application host is other work.
  Until it exists, and until the owner's steps above are done, the program is on no host.
- **The uid is never freed here.** The claim stays so the number is not reused while anything of the
  tenant could remain (a file in a backup, a volume on a replica). Freeing it is a separate, deliberate
  step.
- **Edge and DNS have no departure entry point.** Only the application host and the database host have
  an onboarding entry point to mirror; the edge route and the name are removed by other means until
  they have one.
- **A slot set up by hand is refused, not repaired.** Someone with root on the host removes it and asks
  again.
- **A slot removed is gone.** There is no undo here. The controller takes the final export before it
  sends this request.
- **Every non-matching request is refused by the program, not by sshd.** sshd starts the forced command
  for any session request, so a refused request is a process that ran and exited non-zero. The program
  does nothing before it parses the request.
- **The lock is the register's.** A request made during an onboarding gets `busy` and is retried by the
  caller.

## Clauses this role exercises

ANS-2 (typed program), ANS-3 (modules before commands), ANS-7 (no defaults for the inputs), ANS-9,
ANS-10 (check mode), ANS-11 (idempotent), ANS-12 (no role imports another), ANS-14, ANS-15, ANS-16 (no
secret reaches a log) and ANS-17.
