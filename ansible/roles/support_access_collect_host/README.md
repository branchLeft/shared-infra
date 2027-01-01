# support_access_collect_host

Installs ops1's half of the support-access collector: the program, its service and its timer. The
collector fetches each listed app host's support-access textfile once a minute and hands it to the
portal's collector inside the console container. This role holds no credential and starts nothing
on the portal side.

## What the role does

1. Hashes its three vendored copies under `files/ghost-platform/portal/host` and refuses the run unless
   each matches its pin in `vars/main.yml`. Nothing is written before this.
2. Refuses an app host address that is not a private IPv4 address in 10/8, 172.16/12 or 192.168/16.
3. Refuses an `/etc/branchleft` that is missing, a link, or writable by anyone but root.
4. Installs the program at `/usr/local/sbin/branchleft-support-access-collect` (root, `0700`), and the
   service and the timer under `/etc/systemd/system` (root, `0644`).
5. With the app host list set: writes `/etc/branchleft/support-access-collect.env` (root, `0600`) with
   the one line `SUPPORT_ACCESS_EXPORTERS="http://<address>:9100/metrics ..."`, then enables and starts
   the timer. With the list empty: writes no environment file, and holds the timer disabled and stopped.

## Inputs

`support_access_collect_host_app_hosts` is a list of `{name, address}` entries, one for each host the
collector reads. It defaults to app1, the one host that runs the writer (`breakglass_grant_host`) and
shares ops1's network. A unit test holds the names to the hosts that `ansible/checks/host_roles` gives
the writer to, so a new writer host fails until it is listed. The health collector's list is not used:
it names hosts that have no writer.

## Vendored files

The three files are copies of `portal/host/branchleft-support-access-collect.{py,service,timer}` at the
commit in `defaults/main.yml`. `ansible/checks/check_vendored_ghost_platform.py` fetches that commit and
fails when a vendored file differs from it by a byte. To bump the commit, change the commit, the three
files and the three `sha256` values in `vars/main.yml` together.

## Tests

- `tests/unit/test_support_access_collect_host.py` holds each vendored file to its pin, the service to the
  installed program and environment file, and the timer's conditions to the list. It needs no host and
  no Docker.
- `molecule/` installs the role in a container (the `default` scenario with the list empty, the `enabled`
  scenario with the list set).

## Not in this change

Node exporter must be running on each app host, with its textfile directory the collector's writer uses,
before the timer has anything to read. That is the node_exporter role's job and is a separate gated apply.
