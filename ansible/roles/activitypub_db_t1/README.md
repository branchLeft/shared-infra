# activitypub_db_t1

This role makes the ActivityPub database on the tenant database host (`db-t1`) and its two
accounts, from passwords the host makes itself. Wiring it into a play is a separate part.

## What it does, in order

1. Makes the program directory, root's and not writable by anyone else.
2. Installs `files/activitypub_db_grants.py` (the ordered SQL) and `files/activitypub_db_executor.py`
   (the program that runs it), both root's, mode `0600`.
3. Makes the directory the password files are kept in, root's only.
4. For each account, one after the other: looks at its password file, makes a password on the host
   only when the file is absent or empty, and writes that password to the file once, root's, mode
   `0600`. A file that holds a value is never replaced.
5. Runs the executor on every apply, with the two file paths. It is skipped in check mode, since it
   changes the database.

The password files are named by the role variables `activitypub_db_t1_migrate_password_file` and
`activitypub_db_t1_service_password_file`, under `activitypub_db_t1_secret_directory`.

## What the executor does

It reads the two files and refuses a file that is missing, empty, unreadable or not a 64-character
lower-case hex value. A refusal names the account and the reason, never the value, and changes
nothing: the database is not contacted.

Given good files, it runs the statements that `activitypub_db_grants.py` builds, in their order,
through the database container's own client. Each run converges: the database, both accounts and
their grants are made to match the files, whether they already exist or an earlier run stopped part
way. A repeat run with the same files changes nothing in effect. A failed statement stops the run,
and the next run runs them all again.

It never makes a password and never prints one. Its standard output is one line naming the
database.

## Secrets

- Each password is made by `openssl` on the host inside a `no_log` task, and written to its file in
  a `no_log` task. No task output, log or diff holds a value.
- The run is `no_log` and registers nothing.
- Passwords reach the database only on the client's standard input, never in an argument list or a
  log line.

## What it does not do

- It does not wire into `ansible/playbooks/dbt1.yml` and it is not in any host's play. Both are owner
  paths (`CODEOWNERS`, `ansible/checks/`), so merging this role changes no host.
- It does not carry a password to the application host. That route is separate.
- It does not run the statements against a real server. That is the container test on a scratch
  database, which is a separate ticket.
- It does not create or change any tenant database, make a backup, open a port, or touch a firewall.

## Inputs

None from the caller. The application host's private address is fixed in the executor, a copy of
the value `db_t1_tenant_entry` holds (the two copies are named in comments). The file paths are role
variables in `vars/main.yml`.

## Tests

From this directory, one test file at a time:

```text
PYTHONPATH=files python3 -m unittest discover -b -s tests/unit -p "test_activitypub_db_executor.py"
PYTHONPATH=files python3 -m unittest discover -b -s tests/unit -p "test_activitypub_db_grants.py"
```

The executor's tests use a stand-in container runtime, and they also read `tasks/main.yml` as text
to check the `no_log` and make-once rules. The real server is the Molecule scenario's, which this
role does not yet have.
