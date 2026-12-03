# probe_reader

This role installs the probe reader: one small typed program on an app or demo host that tells the
ring controller, for each Ghost site running there, whether the site is healthy, which Ghost
version it reports, and which image the running container was made from. It is read at one address
per host, set once for the estate and never per tenant.

**The role is off by default.** With `probe_reader_enabled` false it installs, changes and removes
nothing, and says so in the log.

**The error count is not built yet.** Every answer carries `errors.available: false` and no count,
and the controller's adapter must treat that as "cannot tell" and hold the release. Nothing in the
program ever answers "no errors". The count is the next change.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

A site is a Ghost container of a tenant stack: a Compose service named `ghost-a` or `ghost-b`
whose user is one uid twice, in the tenant range (30000 to 30999). That uid is the only name a site
has here. The program reads no tenant name, slug or address from any record, and writes none to any
log.

The program is one file with two commands, run by two units, so that no process holds both a way to
ask the container runtime and a way to be asked over the network.

- **`collect`** runs as root, with no network at all, every ten seconds. It asks the Docker socket
  two things, both `GET`: the list of containers that carry the Compose service label, and the
  inspection of each. Any other path is refused in the program before a byte is sent. It replaces
  one snapshot file with each Ghost container's uid, colour, running state, image reference, the
  digest in that reference, and the address and port it publishes. A container that is labelled as
  a Ghost service but is not shaped like a site (a user that is not one uid twice, no single
  published port, a port on a public address) is named by rule in the journal and left out; the
  unit then ends failed so that someone looks. If the socket cannot be read, nothing is written and
  the old snapshot ages out.
- **`serve`** runs as the account `branchleft-probe`, with no access to the container runtime,
  and answers `GET /v1/sites/<uid>` on the host's one address in the estate subnet. It reads the
  snapshot and then looks at the site live, at the address and port the container itself
  publishes: the front page must answer exactly `200` (a redirect is never followed and is not
  `200`), and the admin site endpoint gives the version Ghost reports about itself.

It does not read the controller's records, build the controller's adapter, count errors, open a
firewall, or run on a host by SSH from an agent.

## Interface

The inputs are in `meta/argument_specs.yml`. None is a secret.

- `probe_reader_enabled` (default false) turns the role on.
- `probe_reader_subnet_prefix` names the estate subnet. The reader listens on the host's first
  address in it, and the role refuses to install when the host has none, so the reader never
  listens on a public interface. The program also refuses, before it opens a socket, a wildcard, a
  name, an IPv6 address and any address that is not private or loopback.

The reader's port is fixed in `vars/main.yml` and in the unit, and a test holds the two equal.

### What an answer holds

`GET /v1/sites/<uid>` with an optional `?since=<seconds>` (checked and, for now, unused) answers
JSON:

| Status | Meaning                                                                                                                                                                                                                                                                                                      |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 200    | The site was read. `uid` is the one asked, `healthy` is a boolean, `version` is a string or null, `digest` is `sha256:<hex>` or null (null for an image that is not digest-pinned), `image` is the reference, `observed_at` is the read time, and `errors` is `{"available": false, "reason": "not-built"}`. |
| 404    | No running Ghost of that uid on this host.                                                                                                                                                                                                                                                                   |
| 409    | More than one running Ghost of that uid (two colours up at once, or a uid used twice).                                                                                                                                                                                                                       |
| 503    | The snapshot is missing, unreadable, from another schema, older than 60 seconds or dated in the future.                                                                                                                                                                                                      |

The adapter that reads it must check that `uid` is the one it asked, and must treat any status
other than 200, a body it cannot read, `healthy` not exactly true, a `digest` that is not the
release's and `errors.available` not exactly true as "hold".

`GET /v1/status` answers the number of sites in the snapshot, or 503 on the same rule.

## Requirements

- A host whose tenant Ghost containers are Compose services named `ghost-a` and `ghost-b`,
  with the user, the published Ghost port and a digest-pinned image reference the render emits.
- Docker's socket at `/var/run/docker.sock`, owned by root.
- An address in the estate subnet.
- systemd, and Python 3.12 or later for the program (the host's own).

## What it changes on a host

When on, and only then:

1. Makes the group and the system account `branchleft-probe`, with no home and no login shell.
2. Makes `/var/lib/branchleft/probe-reader`: owner root, group `branchleft-probe`, mode 0750. The
   snapshot is the only file in it.
3. Installs `/usr/local/sbin/branchleft-probe-reader` (root, 0755).
4. Writes `/etc/default/branchleft-probe-reader` (root, 0644), one line: the listen address.
5. Installs `branchleft-probe-collect.service`, `branchleft-probe-collect.timer` and
   `branchleft-probe-reader.service` under `/etc/systemd/system/`, loads systemd, restarts the
   reader on a change, and enables and starts the timer and the reader.

The collector's unit has no network (`PrivateNetwork`, `IPAddressDeny=any`, `AF_UNIX` only), an empty
capability set, and one writable path. The reader's unit runs as its own account, with no
capability and no writable path, the container socket and the host's config directory made
inaccessible, only IPv4, and traffic allowed only to loopback and the private ranges.

Skips in check mode, stated (ANS-10): the group of the state directory (a fresh host has no such
group yet), the restart handler and the two enables (no unit is written in check mode).

## How to test it

- `tests/unit/test_probe_reader.py` runs the program against a fake Docker daemon on a unix socket
  and a fake Ghost on loopback. It holds: only the two allowed paths are asked and all by `GET`;
  each refusal rule; a stale, future, malformed or missing snapshot is a 503; only exactly `200` is
  healthy and a redirect is not followed; a version that is not a version is null; an answer
  carries the uid asked and never a count or a list of errors; the listen address rule; and that
  the two unit files, this role's vars and the program name the same paths and port.
- `molecule/default` applies the role off (and sees nothing installed), then on, on a systemd
  container with the container's own subnet prefix, and reads the files, modes, account, units and
  the listening socket, and starts the program by hand as the reader's account and asks it for a site with no snapshot, which must be 503.
  Run through the harness only. It has no Docker daemon, so it cannot show the collector reading
  real containers.

Not shown by either, and shown by the first live read on a real app host and a real demo host:
that the real containers have the shape the collector refuses to guess, that a demo's digest is the
registry's, and that the controller's address for the host reaches the reader.

## How it is delivered

Through the gated apply (ANS-17) once a host's playbook names the role. This change adds no
playbook entry, no host role list entry and no input, so on its own it changes no host. That
wiring is a separate change: the host role list is the owner's merge.

## How to change it safely

- A path or the port in a unit file moves with `vars/main.yml` and the test that holds them equal.
- Do not give the reader's unit a group that can reach the container runtime, and do not give the
  collector's unit a network. Both are asserted by the unit test, and both together would make one
  process able to ask for containers and be asked from the network.
- Do not add a path to the collector's allowed list without a test of the request it sends.
- The error count must answer a count only when the source was readable and covers the whole
  window asked for. A rotated-out log, an unreadable source and a window earlier than the log
  begins are `available: false`, never `0`.

## Named limits

- The test container cannot run the reader's unit: its capability bounding set lacks `CAP_SYS_ADMIN`, which systemd must keep while it sets up the sandbox once the unit empties the set. The unit is not changed to suit it. The Molecule scenario checks that the units are enabled and runs the same program by hand as the reader's account; that the unit itself starts and sandboxes the process is shown only on a real host.
- A demo host has no address in the estate subnet, so the role cannot be applied there as it
  stands: the way the controller reaches that host is not built, and it is not this role's.
- "Read only" for the container runtime is the program's own rule (two fixed `GET` paths), the
  collector having no network and no capability, and the network-facing process having no runtime
  access at all. The Docker daemon itself has no read-only socket.
- A read is as fresh as the last collection (ten seconds) and the live probe. Straight after a
  colour switch the snapshot can still name the colour that stopped, which reads unhealthy:
  the safe side.
- The port is not opened by this role. If the estate's network policy blocks the controller's
  host from reaching it, that is a policy change, not a change here.

## Clauses this role exercises

ANS-1, ANS-2 (a typed program with tests), ANS-3, ANS-7, ANS-10, ANS-11, ANS-12, ANS-14, ANS-15.
