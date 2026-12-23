# activitypub_db_t1

This role makes the ActivityPub database on the tenant database host (`db-t1`) and its two
accounts, from passwords the host makes itself. Wiring it into a play is a separate part.

## What it does, in order

1. Makes the program directory, owned by root and not writable by anyone else (mode `0755`).
2. Installs `files/activitypub_db_grants.py` (the ordered SQL) and `files/activitypub_db_executor.py`
   (the program that runs it), both root's, mode `0600`.
3. Makes the directory the password files are kept in, root's only (mode `0700`).
4. For each account, one after the other:
   - looks at its password file;
   - creates the file empty, root's, mode `0600`, only when it is absent;
   - sets root's owner and mode `0600` on the file when it exists, without touching its content, so
     a file made with the wrong owner or mode is corrected;
   - when the file was absent or empty, has `openssl` write a new password straight into it. No
     Ansible variable holds the value.
     A file that holds a value is never replaced.
5. Runs the executor on every apply, with the two file paths. It is skipped in check mode, since it
   changes the database. It is reported as unchanged: the program converges, and does not say whether
   anything changed.

The password files are named by the role variables `activitypub_db_t1_migrate_password_file` and
`activitypub_db_t1_service_password_file`, under `activitypub_db_t1_secret_directory`.

## What the executor does

It reads the two files and refuses a file that is missing, a symbolic link, not a regular file,
unreadable, empty, or not a 64-character lower-case hex value (a trailing newline is allowed; a CRLF
ending is not). A refusal names the account and the reason, never the value, and changes nothing: the
database is not contacted. The file is opened without following links and its type is checked on the
open descriptor.

Given good files, it runs the statements that `activitypub_db_grants.py` builds, in their order,
through the database container's own client. Every run converges the database and both accounts to
the files' values, and makes each grant in the plan. A grant that is missing is added; nothing is
taken away, so a grant someone adds by hand stays. A repeat run with the same files changes nothing in
effect, and a run that stopped part way is completed by the next one. A failed statement stops the run.

It never makes a password and never prints one. Its standard output is one line naming the database.

## Secrets

- Each password is made by `openssl` on the host, inside a `no_log` task, and written straight into
  its file by that command. No variable and no task output holds a value.
- Every task that touches a password file is `no_log`.
- The run is `no_log` and registers nothing.
- Passwords reach the database only on the client's standard input, never in an argument list or a
  log line.

## What it does not do

- It does not wire into `ansible/playbooks/dbt1.yml` and it is not in any host's play. Both are owner
  paths (`CODEOWNERS`, `ansible/checks/`), so merging this role changes no host.
- It does not carry a password to the application host. That route is separate.
- It does not run the statements against a real server. The Molecule scenario uses a stand-in for
  docker, which accepts the statements and holds no database.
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

The executor's tests use a stand-in container runtime. They also read `tasks/main.yml` as text, to
check the `when:` condition of each password step for each account and the `no_log` rule.

The Molecule scenario in `molecule/default` runs converge once, then `verify.yml` runs the role a
second time and checks that each password file keeps its checksum, mode, owner and 64-character
length, and that the program ran again. Its docker stand-in is `molecule/default/files/fake_docker.py`.
