# db_t1_backup_account

This role makes the account on the tenant database server (`db-t1`) that the control host's nightly
backup dumps the customers' databases with.

## What it does

With `db_t1_backup_account_verifier` empty, the default, it changes nothing. Otherwise it refuses a
value that is not a `caching_sha2_password` check value, installs `files/db_t1_backup_account.py`
and runs it, on every apply (not in check mode). The program converges one account through the
database container's own client:

| Part      | Value                                                                    |
| --------- | ------------------------------------------------------------------------ |
| Name      | `backup_ops1`                                                            |
| Source    | `10.20.1.200`, the database host itself, where the backup's tunnel ends  |
| Transport | TLS required                                                             |
| Rights    | `SELECT`, `SHOW VIEW`, `TRIGGER`, `LOCK TABLES`, `BACKUP_ADMIN` on `*.*` |
| Password  | set from its check value; this host never holds the password             |

The source address alone is not the lock: any local process on the database host has it. The
password is. The port rule of `db_t1` and the tunnel decide what else reaches the port.

The plan only adds: a grant someone makes by hand stays.

## Turning it on

The control host makes the password and its check value (the `database_login_values` role, name
`tenants-db-dump`). The host look's `database-login` check prints the check value; it is committed
to `defaults/main.yml`. The password stays on the control host for the backup worker to use.

The database stack must be running by then: the role fails otherwise.

## Tests

`PYTHONPATH=files python3 -m unittest discover -s tests/unit`. The `molecule/default` scenario runs
the role in a container with a stand-in for docker.
