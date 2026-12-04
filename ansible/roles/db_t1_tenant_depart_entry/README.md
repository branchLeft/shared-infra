# db_t1_tenant_depart_entry

This role gives the tenant database host (`db-t1`, the `dbt1` host in this repository) one narrow
way in for the platform's controller when a tenant departs: an SSH key whose only permitted command
removes one tenant's database and account, from a validated name, and says whether they are gone.
It is the departure's counterpart of `db_t1_tenant_entry`, which makes them. It is off by default.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

There is one switch, `db_t1_tenant_depart_entry_enabled`, and it is off unless a host's inputs turn
it on.

With the switch **on**, in order:

1. Refuses a key that is not one `ssh-ed25519` public key on one line, and an address that is not
   one IPv4 address. Nothing changes on a refusal.
2. Makes the account `tenantdbdepart`, with a shell (sshd runs a forced command through it), no
   password and no home it owns.
3. Installs the program `/usr/local/sbin/branchleft-tenant-db-depart-entry` as root.
4. Installs a sudoers rule that lets the account run that one path, as root, with no argument.
5. Installs the departure key as the account's only authorized key, as
   `restrict,from="ADDRESS",command="/usr/bin/sudo -n /usr/local/sbin/branchleft-tenant-db-depart-entry"`.

With the switch **off**, the key, the rule and the program are removed (the key first, so the way in
closes before anything else), and nothing is made. The account stays and is inert: it has no key and
no rule. A host that was never given the role is unchanged.

The program, `files/tenant_db_depart_entry.py`, is what a client reaches. sshd runs it whatever the
client asked for and leaves the client's request in `SSH_ORIGINAL_COMMAND`. The request is accepted
in exactly two shapes, and the name must follow the tenant-name rule:

| Request               | What it does                                                                                                                                                                           |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `drop-tenant-db NAME` | Removes the database `ghost_NAME` (hyphens become underscores) and its one account, then reads both back. A tenant that is already gone prints `result=absent` and nothing is changed. |
| `read-tenant-db NAME` | Prints whether the database and an account of that name are there. Changes nothing.                                                                                                    |

Both print their lines on standard output and nothing else; no line carries a password, because
none exists on this path.

The program refuses, and changes and prints nothing:

- any request that is not one of those two: a shell, a second command in any shape, the creation
  verb, an empty request, a line break, a request longer than 128 characters (reason `bad-command`,
  `no-command`, `request-too-long`; exit 2);
- a name that fails the tenant-name rule (reason `bad-name` or `bad-command`; exit 2);
- a name that has an account at any host other than the application host (reason
  `foreign-account`; exit 3). Onboarding makes the account for that one host only, so an account
  elsewhere was not made by it and is not this program's to drop;
- a database of that name with no account at the application host (reason `orphan-database`;
  exit 3). The drop removes the database before the account, so a departure that stops half way
  leaves the account, and a retry removes it; a database without one did not come from a departure;
- a request made while another is running (`busy`; exit 4), and one made when the database
  container is not found, a statement fails, or the tenant is still there after the drop
  (`no-database`, `sql-failed`, `still-present`; exit 5).

Standard error carries one line of fixed text, never the request and never the server's own message.

It does not:

- read, store, print or pass the database's root value. The program asks the running container to
  run the database client, and the client takes the value from the container's own environment.
- make anything. There is no way to create, grant or change an account through this key; the
  creation key is another key on the same host, for another program.
- touch another tenant's database or account: the statements name one database and one account,
  with no pattern, and a test holds that.
- decide that a tenant may depart. The controller does, from the owner's departure approval, in an
  order in which the final export comes first. This program removes what it is asked to remove,
  once the name validates.
- add itself to any host's play. See "How it is delivered".

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the three inputs and Ansible checks
them when the role starts.

| Variable                            | Default | Meaning                                                                          |
| ----------------------------------- | ------- | -------------------------------------------------------------------------------- |
| `db_t1_tenant_depart_entry_enabled` | `false` | Whether the entry point is installed.                                            |
| `db_t1_tenant_depart_entry_key`     | none    | The departure key, one `ssh-ed25519 AAAA...` line, no comment. Hidden from logs. |
| `db_t1_tenant_depart_entry_address` | none    | The one IPv4 address the controller connects from.                               |

The key and the address have no default (ANS-7) and are read only when the switch is on; the role
stops, naming the input, when the switch is on and either is absent or has the wrong shape. They are
private to the estate, so they are supplied at run time and never committed (ANS-16), and every task
that handles the key hides its result and its diff. A key with a comment or an option, a second
line, another key type, a wildcard, a mask or a list of addresses is refused by name before
anything changes: the line is written into an authorized_keys file, and a second line there would
be a second, unrestricted key. Everything else is fixed in [`vars/main.yml`](vars/main.yml) with its
reason beside it, and an inventory value does not move it.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; no collection beyond `ansible.builtin`.
- Target: Debian 13 with `/usr/bin/python3` (3.13), `sudo` and `visudo`, an SSH server that reads
  the account's `authorized_keys`, and Docker at `/usr/bin/docker`.
- The `db_t1` role's stack running: one container of the compose project `dbt1`, service `mysql`.
  The program finds it by those two labels and refuses if there is not exactly one.

## What it changes on a host

With the switch on:

| Path                                                  | Owner : group         | Mode   | What                                      |
| ----------------------------------------------------- | --------------------- | ------ | ----------------------------------------- |
| `/usr/local/sbin/branchleft-tenant-db-depart-entry`   | root : root           | `0755` | The program                               |
| `/etc/sudoers.d/61-branchleft-tenant-db-depart-entry` | root : root           | `0440` | The one rule, checked with `visudo -csf`  |
| `/home/tenantdbdepart`, `/home/tenantdbdepart/.ssh`   | root : root           | `0755` | The account's home, which it cannot write |
| `/home/tenantdbdepart/.ssh/authorized_keys`           | root : tenantdbdepart | `0640` | The one restricted line                   |

and the system account `tenantdbdepart`. At run time the program takes the creation program's lock
file (`/run/lock/branchleft-tenant-db-entry.lock`), so a creation and a departure of one name never
interleave, and writes one line to the system log for each request (a fixed reason, or the verb and
the database's name; never the request text).

With the switch off, the three files that make the way in (the key, the rule and the program) are
absent.

The sudoers file holds two lines: `Defaults:tenantdbdepart env_keep += "SSH_ORIGINAL_COMMAND"`,
which keeps the one variable the program needs through sudo, and the rule
`tenantdbdepart ALL=(root) NOPASSWD: /usr/local/sbin/branchleft-tenant-db-depart-entry ""`. The empty
string at the end means no argument; a rule with no argument at all would allow any.

Decisions a reviewer should know the reasons for:

- **Its own account, key, rule and program.** Nothing is shared with `db_t1_tenant_entry`, so the key
  that makes a tenant's database cannot remove one and the key that removes one cannot make one.
  A test holds that the two do not accept each other's verb.
- **Three layers, each holding alone for what it holds.** The key's options (`restrict`, one source
  address, one command) decide what sshd will run; the sudoers rule decides what the account can
  run as root if it ever got a shell; the program decides what a request may ask. The scenario tries
  each.
- **The account cannot loosen its own restrictions.** Its home, `.ssh` directory and key file belong
  to root.
- **Run as root, no `docker` group.** Membership of the `docker` group is root-equivalent. The
  program runs as root through the one sudo rule instead, with a fixed environment for every child
  it starts, an absolute path for every program, and no shell line anywhere.
- **Drop, then read back.** The program counts what is there, drops, and counts again, and answers
  `still-present` (exit 5) if a count is not zero. A statement that exits 0 is not taken as proof.
- **The drop is idempotent without `IF EXISTS` doing the judging.** The program looks first and says
  `absent` without sending a statement when nothing is there, so a second request is visibly a
  no-op. The statements keep `IF EXISTS` as a second guard.
- **The copies are held equal.** No role imports another (ANS-12), so the tenant-name rule, the
  database prefix, the account's host, the container labels, the client line and the lock path are
  copies of the creation program's, and a test loads that program and compares each.

## How to test it

From the repository root, with the tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/db_t1_tenant_depart_entry
```

The unit tests run without Docker, from `ansible/roles/db_t1_tenant_depart_entry`:

```text
PYTHONPATH=files ../../../.venv/bin/python -m unittest discover -b -s tests/unit -p "test_*.py"
../../../.venv/bin/mypy --strict files tests/unit
```

`test_tenant_db_depart_entry.py` holds the request parsing and the two actions, against a stand-in
container runtime that keeps the accounts and databases and applies the drop. The stand-in can be
told to keep its rows after a drop, which proves the read back is read.
`test_db_t1_tenant_depart_entry_role.py` holds the switch, the key line, the sudoers rule, the
inputs, the separation from the creation role and the copies.

The Molecule scenario starts a real `sshd` of its own in a container, a stand-in for `docker` and
the database client with three tenants already on it (one to depart, one beside it on the same host,
one whose name has an account at another host), and the real `sudo`. It connects with the departure
key and asks for: the departing tenant to be read, dropped and read again (gone); the same request
again (nothing is dropped, `result=absent`); the tenant beside it (read, the same before and after);
the tenant with the foreign account (refused, nothing dropped); a shell and twenty other commands,
the creation verb, names with a quote, bad names, and no command (each refused, nothing dropped, no
marker file written); a pty, port forwards and scp (refused); a key that is not listed, and the
departure key from another address (turned away). It then turns the switch off (the key, the rule
and the program are gone, and the key is turned away) and on again, and reads the Ansible log for the
key. It cannot prove the real database or Docker; those are the first live run's.

## How it is delivered

Only through the gated workflow (ANS-17): the plan in check mode, the approval, the pull of that
exact commit on the host, and a second run that must report no change. **Nothing delivers this
role yet, and with the switch off it would deliver nothing:** it is in no host's play, so merging it
changes no host. The steps that make it live are the owner's, because they edit files a role change
may not (`ansible/checks/host_roles/`, the host's playbook, `ansible/owner_vars/`, `roles/host_inputs/`):

1. Add `db_t1_tenant_depart_entry` to `ansible/checks/host_roles/dbt1.yml` and the `dbt1` playbook,
   after `db_t1_tenant_entry`. With the switch off the apply changes nothing but the role's own
   absent files, and the second run reports no change.
2. Supply `db_t1_tenant_depart_entry_enabled: true`, `db_t1_tenant_depart_entry_key` and
   `db_t1_tenant_depart_entry_address` for that host through the host's inputs.
3. After the gated apply and a second run that reports no change, the live proof is that the
   controller removes a disposable tenant's database through it twice (the second run changes
   nothing), reads it back from the host, and that a second tenant on the host reads the same
   before and after.

Check mode shows less than an apply, and the gaps are named. The sudoers syntax check is the
module's `validate`, which does not run in check mode, so a plan shows the file as a change where an
apply may still refuse it. Every other task supports check mode; with the switch off, a plan on a
host that never had the role shows no change.

## How to change it safely

1. The key line, the sudoers rule and the program's accepted shapes are one boundary. A change to
   any of them is read with the other two, and the scenario's hostile cases are extended in the
   same pull request.
2. Never widen the rule: no wildcard, no argument, no second command, no `SETENV`, no `docker`
   group. The tests name each.
3. Never let the program read a file other than its lock, take an argument, run a shell line, or
   print what the server said. A test holds each.
4. A new command word is a new boundary, not a flag on this one: file it as its own entry point.
5. Never let the switch default to on.
6. A control is proven by sabotage: loosen it, see the named test go red, restore it with
   `git restore`, see green.

## Named limits

- **Nothing calls this program yet.** The controller's adapter for the database host is other work.
  Until it exists, and until the owner's steps above are done, the program is on no host.
- **The account's host part is the creation program's decision.** The one address the account was
  made for is the application host's private address; a change to it is one pull request across
  both roles and their tests.
- **A name with an account at another host is refused, not repaired.** The program will not guess
  which account was meant. Someone with root on the host removes it by hand and asks again.
- **A database dropped is gone.** There is no undo here. The controller takes the final export
  before it sends this request.
- **Every non-matching request is refused by the program, not by sshd.** sshd starts the forced
  command for any session request, so a refused request is a process that ran and exited 2. The
  program does nothing before it parses the request.
- **The lock is on the host.** Two controllers asking at once get `busy` for one of them, which is
  retried by the caller.

## Clauses this role exercises

ANS-2 (typed program), ANS-3 (modules before commands), ANS-7 (no defaults for the inputs), ANS-9,
ANS-10 (check mode), ANS-11 (idempotent), ANS-12 (no role imports another), ANS-14, ANS-15, ANS-16
(no secret reaches a log) and ANS-17.
