# activitypub_db_t1

This role makes the ActivityPub database on the tenant database host (`db-t1`) and its two
accounts, once. It is the second part of the ActivityPub database story; wiring it into a play is
the next part.

## What it does, in order

1. Makes the program directory, root's and not writable by anyone else.
2. Installs `files/activitypub_db_grants.py` (the ordered SQL) and `files/activitypub_db_executor.py`
   (the program that runs it), both root's, mode `0600`.
3. Runs the executor once. It is skipped in check mode, since it changes the database.

The executor runs the statements that `activitypub_db_grants.py` builds, in their order, through the
database container's own client, and nothing else. It does not rebuild the SQL.

- It first asks the database whether the database `activitypub` and either account exists.
- When none exists it generates the two passwords on the host, runs each statement on its own, and
  stops at the first one the client refuses. Every statement runs with the root value taken from the
  container's environment, never from the host or a command line.
- Each account's password is printed once, on standard output, as `user=NAME@HOST` and
  `password=VALUE`. The role registers that output under `no_log`, so no task output, log or diff
  holds it, and no file does.

## What it refuses, and changes nothing on

- A run when the database or either account already exists (exit 3). A repeat run of this role
  reaches that refusal and the play treats it as done. No password is printed and nothing is
  changed, so a password the application holds is never reset.
- A state where some but not all of the database and accounts exist (exit 6). The play fails. This
  is a half-made state from an earlier stopped run; it is fixed by a person, not by this role.
- A run while another holds the lock (exit 4), a missing or ambiguous database container, a failed
  statement (exit 5), or an argument (exit 2). A failed statement stops the run, and no password
  is printed after it. Standard error carries one line of fixed text and never a value.

## The hand-back

The passwords leave the executor on standard output and nowhere else. Carrying them to the
application host's secrets, or to an owner's channel, is not built here: that is the wiring part.
Until that part exists, the role's run holds the two passwords only in the registered variable of
its own run, and nothing reads them. A run whose output is lost, or whose passwords are not carried
on, leaves the accounts in place with no known password; the role refuses a re-run for that reason
(exit 3), and recovery is a step for the owner.

## What it does not do

- It does not wire into `ansible/playbooks/dbt1.yml` and it is not in any host's play. Both are owner
  paths (`CODEOWNERS`, `ansible/checks/`), so merging this role changes no host.
- It does not run the statements against a real server. That is the container test on a scratch
  database, which is a separate ticket.
- It does not create or change any tenant database, make a backup, open a port, or touch a firewall.

## Inputs

None. The application host's private address is fixed in the executor, a copy of the value
`db_t1_tenant_entry` holds (the two copies are named in comments). The role reads no secret file.

## Tests

From this directory, one test file at a time:

```text
PYTHONPATH=files python3 -m unittest discover -b -s tests/unit -p "test_activitypub_db_executor.py"
PYTHONPATH=files python3 -m unittest discover -b -s tests/unit -p "test_activitypub_db_grants.py"
```

The executor's tests use a stand-in container runtime; the real server is the Molecule scenario's,
which this role does not yet have.
