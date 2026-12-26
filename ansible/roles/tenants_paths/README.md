# tenants_paths

Lets ops1 reach one port of a private tenants host through the jump host. ops1 listens on a loopback
address and forwards each enabled row to that port over one SSH session that ends on the far host. The
jump host only relays the session; it never gets access to the forwarded port and cannot read what
passes.

One role, two halves, chosen by the host's name in the play (`enrolled_host`):

| Host                                   | Half              | What it does                                                                                                                                     |
| -------------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ops1`                                 | `tasks/_ops1.yml` | Makes the path account, installs the template unit, and for each enabled row writes its ssh config and pinned host keys and starts its instance. |
| a far host named by a row (`far_host`) | `tasks/_far.yml`  | Writes one restricted key line per row that has a public key, and one sshd drop-in. Checks, reloads and reads sshd back.                         |

Any other host name stops the run with `TENANTS_PATHS_HOST_NOT_ENROLLED`. The jump host has no half here.

This role does **not**: make, read, print or change any key (a row's key comes from the `tunnel_keys` role, or for the tenants-gateway row from the provisioning controller's own role;
the unit reads them by `LoadCredential`), give anyone a login, open any inbound port, or touch the jump
host's account, which the jump host's own role owns.

## Interface

The table `tenants_paths_targets` in `vars/main.yml` holds one row per target. A second target is a second
row and nothing else. The switch is `tenants_paths_enabled` in `defaults/main.yml`: the list of row names
whose unit ops1 runs, `[]` by default. A name that is no row is refused.

| Input                         | Where               | What it is                                                                                                   |
| ----------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------ |
| `tenants_paths_targets`       | `vars/main.yml`     | The rows: `name`, `far_host`, `address`, `port`, `listen`, `host_key_var`, `public_key`, `private_key_file`. |
| `tenants_paths_enabled`       | `defaults/main.yml` | The row names to run. Set in `ansible/owner_vars/ops1.yml`.                                                  |
| `tenants_paths_jump_user`     | `defaults/main.yml` | The jump account's name, from the host input `provisioning_controller_host_edget_jump_user`. Never printed.  |
| `tenants_paths_jump_host_key` | `defaults/main.yml` | The jump host's public host key, from the variable the provisioning controller already loads.                |

`public_key` is public and empty until the far end is ready; empty means that far end holds no key line.
`private_key_file` is required: the key's path on ops1, made by `tunnel_keys` or, for tenants-gateway, by the provisioning controller's role. The role never reads it;
it only checks that an enabled row's file is root's regular file, not a link, and not readable or writable by
group or others.

The table is checked on every host before anything is written. Each row's `address` is a host of 10.20.1.0/24,
its `port` a whole number from 1 to 65535 other than 22, and no two rows forward the same address and port.

## Requirements

- ops1: OpenSSH client, systemd, and each enabled row's key file (named by `private_key_file`).
- Each far host: the OpenSSH server with its `sshd_config.d` directory; the role stops if it is missing.

## Turning a row on

Nothing is turned on by a key existing. The order, with the apply being the gated pull of `main` on each host:

1. The far host's public key and the jump host's key line are in place (the far halves hold each row's
   `public_key`, and the jump account allows the hop).
2. The row's `public_key` is set in `vars/main.yml` and the far half installs its key line and drop-in.
3. Only then is the row's name added to `tenants_paths_enabled` on ops1.

The order matters. A unit that dials before the far end holds its key fails to log in again and again, and
fail2ban on the far host can then ban the address the same session arrives from. So a unit starts only on its
row's name in the switch.

## Turning a row off

The order is the reverse of turning it on, in two deliveries:

1. Take the row's name out of `tenants_paths_enabled` and deliver ops1, so nothing dials any more.
2. Only then empty the row's `public_key` and deliver the far host.

The other way round, ops1 keeps dialling an account that is gone, and the far host can ban the jump host's private
address, which the pipeline and the controller also arrive from. A row that is on with no `public_key` is refused, by a
test before the merge and by ops1's half (`TENANTS_PATHS_FAR_END_CLOSED`), but a refused run does not stop a unit that
already runs.

On ops1, a row the switch does not name is turned off: its instance is stopped and then disabled, and its drop-in
directory, its ssh config and its known_hosts are removed. The installed rows are found by the role's own file
names (`*.ssh_config` in the config directory, `branchleft-tenants-path@*.service.d` in `/etc/systemd/system`), not
from the table, so a row the table no longer holds is turned off too. Other rows are not restarted. No key file is
ever removed, and the unit template stays.

On a far host, clearing a row's `public_key` removes its key line. When no row of that host has a key any more, the
drop-in and the authorized keys go first, sshd is checked, reloaded and read back (a refused configuration is put back
as before), and then the account's connections end, the keys directory and the path account are removed. A host
with one of two rows left keeps its account and loses only that row's line.

A far host is turned off by emptying `public_key` first and removing the row afterwards: once no row names a host,
the run refuses that host (`TENANTS_PATHS_HOST_NOT_ENROLLED`).

## Check mode

Under `--check`, nothing is written, keys are not read, and no unit is started. The stats that decide the
next step run. A fresh host shows the account, the unit and the drop-in as changes.

## What it changes on a host

On ops1: `/etc/branchleft/tenants-paths` (root, group the path account, 0750), and `/etc/systemd/system/branchleft-tenants-path@.service`
(one template, root, 0644; it names no credential). For each enabled row: `/etc/systemd/system/branchleft-tenants-path@NAME.service.d/own-key.conf`
(names the row's key file for `LoadCredential`), `/etc/branchleft/tenants-paths/NAME.ssh_config` (root, group the path
account, 0640; holds the jump account's name, written with its output and diff hidden) and `NAME.known_hosts`
(same ownership and mode), and the instance `branchleft-tenants-path@NAME.service`.

On a far host, once a row has a public key: the path account (no login shell), `/etc/ssh/branchleft-tenants-path/authorized_keys`
(root, 0644, one line per row) and `/etc/ssh/sshd_config.d/50-branchleft-tenants-path.conf`. The previous files are kept in
memory. While a reload of sshd is owed, `/run/branchleft-tenants-path-reload-owed` is there, so a run cut short
before the reload is finished by the next one. If sshd refuses the new configuration or its read-back differs
from what was written, the previous files are put back and the run fails with `TENANTS_PATHS_SSHD_REFUSED`.

## Threat model

- **The far key can do one thing.** Its line is `restrict,port-forwarding`, one `permitopen` for its row's
  port, `from` the jump host's private address, and `command` nologin. sshd's `Match User` block repeats the
  restriction: `AuthenticationMethods publickey`, `AllowTcpForwarding local`, one `PermitOpen`, no listen,
  no agent, no tty, no tunnel, `ForceCommand` nologin.
- **The key never leaves ops1 and is never shown.** The role does not read it; the unit gets it by
  `LoadCredential`, so the path account cannot read the file itself.
- **The jump account's name is not published.** It appears only in the ssh config file on ops1, written
  with no_log and no diff. ssh prints the account's name when a login is refused, so the jump hop runs with
  `LogLevel QUIET`: a refused jump login shows in the unit's journal only as a closed connection. The jump
  host's own sshd log says why. Test data uses a made-up name.
- **Pinned host keys.** Both hops check their host keys against a known_hosts file the role writes, with
  `StrictHostKeyChecking yes`, `UpdateHostKeys no` and `GlobalKnownHostsFile /dev/null`. No key is learned
  on first use.
- **fail2ban.** The default `host_baseline_fail2ban_ignoreip` is `127.0.0.1/8 ::1 10.20.1.10`, and the only
  per-host opt-out in the repository is mx1's (`git grep -n fail2ban_ignoreip -- ansible`). So on each host
  that uses `host_baseline`, loopback and edge1's private address are ignored, and the session from ops1 is
  not. edget and dbt1 both run `host_baseline` (`git grep -n host_baseline ansible/playbooks/edget.yml ansible/playbooks/dbt1.yml`).
  On edge-t the session from ops1 arrives from edge1's public address, and on the far host it arrives from edge-t's private
  address. Neither is on the ignore list, so repeated failed log-ins can ban them. edge1's public address is also the one the
  pipeline and the controller use.
- **Not covered:** the container scenarios carry the port through a stand-in jump account on the same
  container. They cannot prove the real jump host's permitted addresses, nor a host's own firewall, nor fail2ban.
  Those are proven by the first live forward.

## Tests

- `python3 ansible/checks/run_role_unit_tests.py ansible` runs `tests/unit/`. It renders the templates for a
  two-row table (the shipped row and a made-up micros1 row), reads the unit file and holds the tasks to the
  rules the container cannot read: no task makes, reads, prints or changes a key, the instance starts only for
  a row in the switch, and the table refuses two rows that share a listen address or a key file.
- The tests keep the refused cases beside the allowed ones: a key line, a table row, a key file's mode or a
  switch that breaks one rule fails that rule's check.
- `tests/unit/test_tenants_paths_rules.py` runs each assert task of the role on the inputs a run gives it (through
  `tests/unit/tenants_paths_expressions.py`, which renders the role's own expressions with jinja2), and checks the
  order the removals run in.
- `tests/unit/test_tenants_paths_access.py` holds the table to a short list of what each row's key
  opens. A row, address, port or key that is not in it turns the test red with the words
  "new access: the owner's merge".
- `molecule/default` applies both halves in one container, carries the port through both logins, and tries what
  the key must not do. `molecule/teardown` removes the path again and shows the same key turned away.

## Delivery

Delivered only by the gated pull: merge to `main`, then the plan, the owner's approval and the host's own apply.
Nothing in this role is applied by hand.

## Changing it safely

- A new target is a row. A new far host name is a row too; the far half follows the table.
- A row with a key is access. It goes into the short list of `test_tenants_paths_access.py` in the
  same change, and the owner merges that change.
- The unit's sha256 is `shasum -a 256 files/branchleft-tenants-path@.service`; it is pinned in `vars/main.yml`.
- Never loosen the key line, the drop-in or the unit's hardening to make a check pass.
