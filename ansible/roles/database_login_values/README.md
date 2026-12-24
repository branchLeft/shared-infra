# database_login_values

This role makes, on ops1, the password of one database login and that login's check value (the
stored form a MySQL server keeps for `caching_sha2_password`). Each name in `vars/main.yml` gets one
root-only directory holding both. They are made once on the host, and the check value is read by
the host look's `database-login` check, so it can be seen without logging in to the host.

The check value lets a server verify a login's password without holding the password itself. It
gives access to nothing by itself: no server is told about it, and no account is created here. The
account that uses it is added in a later change.

## What the role does, and what it does not

The role:

1. Checks its names (Interface): each one short and lower-case, and none repeated. A wrong name
   stops the run before anything is written.
2. Checks that `/etc/branchleft` is root's and that no one else can change it (`host_inputs` makes
   it, first in the play).
3. Runs the module `database_login_values` once per name. The module makes the root directory and
   the name's directory (root's, `0700`), the password (`0600`) and the check value (`0600`).

What it does not do, each on purpose:

- It never prints, returns, copies or logs either value. The task is `no_log`, and the module
  returns action names only.
- It never replaces a well-formed password. A password file that is present and malformed is a
  refusal, not a replacement.
- It replaces a check value only when it is absent or is not the one its password makes.
- It creates no database account, connects to no server and installs nothing.

## Interface

The names and the root are constants in [`vars/main.yml`](vars/main.yml). A caller cannot change
them. There are no inputs.

| Variable                             | Meaning                                                                  |
| ------------------------------------ | ------------------------------------------------------------------------ |
| `database_login_values_names`        | The login names, one directory each. Each matches the name pattern below |
| `database_login_values_root`         | The directory that holds one directory per name                          |
| `database_login_values_name_pattern` | `^[a-z][a-z0-9-]{0,30}\Z`, the rule every name must match                |

## The files, and how the look reads the check value

For each name, under `/etc/branchleft/database-logins/NAME/`:

- `password`: one line of 43 characters from `A-Za-z0-9_-` (`secrets.token_urlsafe(32)`), `0600`
  root. Made once; never printed.
- `verifier`: one line, `$A$005$` followed by a 20-character salt and a 43-character digest, `0600`
  root. The digest is SHA-crypt's SHA-256 with 5000 rounds and the whole 20-character salt.

The host look's check `database-login` prints only `verifier`, and only when the whole file is that
one value ([`ansible/tools/host_look.py`](../../tools/host_look.py), fact `database-login-verifier`).
It never reads `password`.

## How to test it

From the role's directory, with the program's own path for the look tests:

```text
PYTHONPATH=tests/unit python3 -m unittest tests/unit/test_database_login_values.py
PYTHONPATH=tests/unit python3 -m unittest tests/unit/test_database_login_values_role.py
```

The digest is checked against two test vectors of the SHA-crypt specification (Drepper, "Unix crypt
using SHA-256 and SHA-512") and against hashcat's published example for mode 7401, which uses a
20-byte salt. The 20-byte case is also checked to differ from the same salt cut to 16 bytes.

`molecule/default` runs the role on a documentation host. `prepare.yml` runs a check run on a fresh
host and requires that it makes nothing. `converge.yml` makes the files. `verify.yml` reads back the
modes and owners, applies the role again and requires the same password. It does not log in to a
database server: no MySQL image is run by this scenario.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `min_ansible_version` is that version.
- Python 3.13 on the host (the module uses only the standard library).
- Target: Debian 13.
- `/etc/branchleft` made by `host_inputs`, first on ops1.

## What it changes on a host

| Path                                            | Owner | Mode   | What                       |
| ----------------------------------------------- | ----- | ------ | -------------------------- |
| `/etc/branchleft/database-logins`               | root  | `0700` | The directory of the names |
| `/etc/branchleft/database-logins/NAME`          | root  | `0700` | One directory per name     |
| `/etc/branchleft/database-logins/NAME/password` | root  | `0600` | The password, made once    |
| `/etc/branchleft/database-logins/NAME/verifier` | root  | `0600` | The check value, made once |

It installs nothing else and enables nothing.

## Limits

- The values are made on the host and nowhere else.
- Molecule runs in CI, not on the workstation.

## Licence

PolyForm Shield 1.0.0.
