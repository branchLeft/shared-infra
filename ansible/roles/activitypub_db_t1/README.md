# activitypub_db_t1

This role holds the statements that make the ActivityPub database on the tenant database host
(`db-t1`) and its two accounts. It is the first part of the ActivityPub database story
([ISSUE branchLeft/workspace#4359](https://github.com/branchLeft/workspace/issues/4359)).

## What is here

`files/activitypub_db_grants.py` builds the ordered SQL text and nothing else:

1. `CREATE DATABASE IF NOT EXISTS activitypub` with the contract's character set and collation.
2. The migration account `activitypub_migrate`, from one private address, with the ten privileges
   the migrate image needs on that database only.
3. The service account `activitypub_service`, from the same address, with `SELECT`, `INSERT`,
   `UPDATE`, `DELETE` on that database only.

Each account is created, then re-set with `ALTER USER` (password and connection cap), so a re-run
converges instead of failing. No statement grants on another database, grants `GRANT OPTION`, or
grants a global privilege.

The privilege sets and the connection needs come from the ActivityPub contract
(`scripts/activitypub-contract/CONTRACT.md` in `branchLeft/ghost-platform`). The service cap is 3
(measured peak with the pool capped at 3); the migration cap of 2 is a choice, since the contract
does not measure migrate.

Passwords are run-time values, never committed. They are restricted to letters, digits, `.`, `_`
and `-`, with a length of 24 to 128, so no quoting is needed; anything else is refused and the
refusal names the input, not its value.

## What is not here yet

- The executor that sends these statements to the database container, and its `no_log` tasks.
- Wiring into `ansible/playbooks/dbt1.yml` and enrolment in `ansible/checks/host_roles/dbt1.yml`.
  Both are owner-merged (CODEOWNERS, `ansible/checks/`), so this role is in no host's play and
  merging it changes no host.
- The Molecule scenario against a real database. Seen on the host waits on db-t1 being enrolled.

## Tests

From this directory:

```text
PYTHONPATH=files python3 -m unittest discover -b -s tests/unit -p "test_*.py"
```
