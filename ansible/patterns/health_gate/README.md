# health_gate

This directory is a pattern. It shows, and tests under a real systemd, what a role must give
`ansible/tools/health_gate.py` (the post-release health gate): the units and timers it starts,
and a manifest that names them. It installs no gate program on any host: the gate is called
by the pull program in a later change, not by a role. Copy the shape, not the names.

The gate's command line, the manifest schema, the record and the answers are in
`ansible/tools/README.md`, section "health_gate.py". This page does not repeat them.

## What the role does

- Makes `/etc/health_gate_pattern` (root, 0755) and `/var/lib/health_gate_pattern` (root, 0700).
- Delivers `manifest.json`, validated as JSON: the host's units and timers and nothing else.
- Delivers one service that stays up, one oneshot service and its timer, loads them in the
  same play before it starts anything, and enables and starts the service and the timer.

Check mode: the enable and start run only when the unit file is really on disk, so a plan on a
fresh host shows the unit files and not an enable that systemd could not know yet.

## What the scenario proves

`molecule/default` runs the gate program from the repository against the instance's own systemd,
journal and `systemctl`, through `converge.yml` (puts `tools/health_gate.py` and the role on
the instance) and `verify.yml`. Each case checks the exit status, the one line on standard output
and an empty standard error:

1. A healthy host is `health=green count=0`, and the record names the commit, is mode 0600 and
   owned by root.
2. With the service stopped, the commit already judged green is replayed green, a new commit is
   `health=red count=1`, the record still names the old commit, and after the service starts
   again the red commit is still red while the next commit is green.
3. `--mode check` exits 20 with nothing on standard output.
4. A service that failed before the release: red with no record; the signature the gate saw is read
   from the journal, planted in a record as the host's known red, and the same failure is then
   `health=known-red count=1`; the same name with another signature is red again.
5. A service that fails and is restarted again and again is red.
6. Nothing under the gate's state directory is open to group or others.

A green answer takes about 75 seconds (a 15 second settle, then a quiet minute of reads), so the
manifests set `window_seconds: 80`, and a red that never settles takes the whole window.

## Not run yet

These files were written without a container run (the CI runners were on hold). The cases above
have not been seen to pass under Docker, and two assumptions of the scenario are untested: that the
test image's journal accepts syslog from the gate and `journalctl -t health-gate` returns its
lines, and that `/bin/false` and a restarting shell command give the states the gate reads
(`failed`, then `restarts-rising` or `activating`). The first run decides.

## How to run its test

`.venv/bin/python ansible/harness/run_harness.py ansible/patterns/health_gate`, as for every other role or pattern
(see `ansible/README.md`).
