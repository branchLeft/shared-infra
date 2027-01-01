# storage_gateway

This role installs the storage gateway on the private host `micros1`: the account it runs as,
its directories (the spool on the host's own disk), the tenant port's input rule, two environment files, a
systemd unit that runs the gateway's digest-pinned container image, and a probe with its timer that
reports the gateway's health and whether it can be reached from outside the private network. The
gateway sits between each tenant's Ghost and the object storage service: it checks a tenant's
request signature, then re-signs the request with the one real storage key and forwards it. That
key, the master secret that derives every tenant's own secret, and the TLS key are readable on this
host only. "How the secrets reach the gateway" says where their copies are.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The role:

1. Refuses a malformed input before it changes anything: the image, the storage endpoint and
   region, the upload limit, and the host's private address.
2. Checks that `docker`, `/etc/branchleft`, `/var/lib/branchleft` and the textfile directory below
   it exist and are root's and that no one else can change them. It makes none of them
   (`host_baseline` and `node_exporter` do).
3. Makes the system account `storage-gateway` (no login, no home) and its group.
4. Makes the configuration directory (root's, `0755`), the keys directory (root's, `0750` with the
   account's group) and the state directory (the account's alone, `0700`).
5. Makes the spool and the anchor inside the state directory (`0700`, the account's), on the host's
   own disk. The host has no extra volume (the owner's decision), so there is no mount to make.
6. Makes the TLS pair, from a small certificate authority that it also makes on this host, when
   the pair is absent (see "The TLS pair and its authority"). A pair placed by hand is left alone.
7. Reads the status of the five files in the keys directory, never their content. The master secret
   and the upstream key are there from the values host_age_identity opened (see "How the secrets reach
   the gateway"); the role made the TLS pair in step 6. A missing file keeps the gateway off. A file
   that is there and is a link, or is not the account's,
   or (for the four secrets) is readable by group or others, stops the run, because the gateway
   refuses such a file and a unit that can never start is worse than a run that says so.
8. Installs the tenant port's input rule and its boot unit, before the gateway unit.
9. Writes the two environment files of paths and public values, and installs the gateway's unit, the
   probe program, and the probe's service and timer. When the admin listener is on, it also writes
   the admin callers' keys file and its digest; when off, it removes both (see "The admin listener").
10. Holds the gateway enabled and started when all five files are there, and disabled and stopped
    otherwise. It holds the probe's timer enabled and started always.

The role does not make the server or the firewall (Pulumi, `hetzner/tenants.ts`, behind
its enable flag, and a spend that is the owner's), does not seal or open a value itself (the owner seals
them and host_age_identity opens them), and does not pull the image ahead of the first start (Docker
pulls it by digest when the unit first runs). It serves the gateway's admin interface only when its
callers' keys are given (see "The admin listener").

## Private network only, and TLS

The tenant port is reachable from one private address and nothing else, and this is held at four
levels, so that no one change opens it:

- **The host.** The server is created with no public interface (Pulumi, with a test that fails when
  a public address or an inbound rule is allowed). It leaves for object storage through edge-t's NAT.
- **The listener.** The gateway binds the host's own private address in `10.20.1.`, read from the
  host's facts, never a wildcard. The unit runs on the host network and publishes nothing.
- **The rule.** `branchleft-sgw-listener-rule.service` loads one iptables chain, jumped to from
  INPUT, that accepts the app host (`10.20.1.201`) and the host's own private address arriving over
  the loopback, to the gateway's port, and drops every other source. The second accept names the
  host's own address as its source, not "anything over the loopback", so a packet from any other
  address is dropped whichever interface it arrives on. The gateway's unit requires and follows
  it, so the gateway never starts without the rule. The host's own address is accepted because the
  probe asks the gateway's readiness from this host.
- **The probe.** Every minute it reads the host's listening sockets and addresses, and reports 1 in
  `branchleft_storage_gateway_outside_reachable` when a gateway port listens on anything but the
  private address (or loopback), or answers on a global address of the host.

Hetzner does not encrypt traffic on the private network, so the tenant port serves TLS itself: the
gateway is started with its certificate and key files and refuses to listen off loopback without
them. The container's environment never carries the plaintext-behind-a-proxy switch.

## Interface

Every input has a default and none is a secret or a path. The five files are at fixed names under
`/etc/branchleft/storage-gateway-keys` (`vars/main.yml`): the role copies `master-secret`,
`upstream-key-id` and `upstream-secret` there from the opened values, and makes `tls.key` and `tls.crt`.

| Input                                    | Default                               | Meaning                                                                     |
| ---------------------------------------- | ------------------------------------- | --------------------------------------------------------------------------- |
| `storage_gateway_image`                  | the gateway image, pinned by digest   | Must be `ghcr.io/branchleft/priv/storage-gateway@sha256:` and 64 hex digits |
| `storage_gateway_upstream_endpoint`      | `https://nbg1.your-objectstorage.com` | The object storage origin the gateway forwards to                           |
| `storage_gateway_region`                 | `nbg1`                                | The region the gateway signs for                                            |
| `storage_gateway_max_concurrent_uploads` | `8`                                   | Upload slots, 1 to 32; each may hold 128 MiB of spool                       |

The endpoint and region are the media buckets' (`hetzner/mediaBuckets.ts`). The spool is sized to
the decided per-tenant upload ceiling, 128 MiB
([`21-storage-decision.md`](https://github.com/branchLeft/ghost-platform-docs/blob/main/21-storage-decision.md),
Decision 1, "Body size"), not to the gateway's code maximum: eight slots of 128 MiB are 1 GiB, on
the 40 GB local disk of the single CX23 that is this host. Raising a tenant's ceiling above 128 MiB,
or the slots above 8, is a change that rechecks that figure first (a unit test holds it).

## The admin listener

The gateway's admin interface mints and revokes tenant credentials. The role serves it only when
both the controller's public key and the erasure job's are given, or the controller's alone with
the caller-absent switch. Off by default, the role renders today's files and rules exactly.

| Input                                         | Default | Meaning                                                             |
| --------------------------------------------- | ------- | ------------------------------------------------------------------- |
| `storage_gateway_admin_controller_public_key` | `''`    | The provisioning controller's Ed25519 public key (base64, 44 chars) |
| `storage_gateway_admin_erasure_public_key`    | `''`    | The erasure job's public key; different from the controller's       |
| `storage_gateway_admin_erasure_caller_absent` | `false` | `true` when the erasure job is not a caller (no erasure key)        |

The keys are public values, not secrets. Refused before any change: a key that is not 44 base64
characters for 32 bytes; a switch that is not a boolean; the controller's key given with neither the
erasure key nor the switch; the erasure key given with the switch; the erasure key or the switch
with no controller key; and two equal keys.

When on, the role writes `admin-callers.json` and `admin-callers.json.sha256` into the keys
directory, root's and `0444`. The JSON holds the callers' keys (`provisioning-controller`, and
`erasure-job` unless the switch is true), written as JSON with no added line break, and the digest
is the SHA-256 of those exact bytes. The directory is already mounted read-only, so no mount is
added. A change restarts the gateway. When off, the role removes both files. The gateway's
environment names the keys file, the listen host (the private address), the port `8444`, and
`STORAGE_GATEWAY_ADMIN_ALLOW_NON_LOOPBACK=true`. With the switch true it also names
`STORAGE_GATEWAY_ADMIN_ERASURE_CALLER_ABSENT=true`; otherwise that name is not written.

The admin port is on the same private address as the tenant port, and the rule admits the
operations host (`10.20.1.50`, `HOST_IPS.ops1`) and the host itself to it, and drops every other
source. The gateway serves it over the same TLS as the tenant port.

**Only an image built with `STORAGE_GATEWAY_ADMIN_ERASURE_CALLER_ABSENT` reads it.** An older image
refuses to start when the admin listener is on without both keys, so turning on the switch needs an
image that knows it. **Erasure needs its own key before any customer's media is stored:** with the
switch, no erasure caller is admitted, so an erasure cannot be authorised until its key is given.

## Requirements

Debian 13 with systemd. `docker` at `/usr/bin/docker` and the registry key at
`/etc/branchleft/registry/docker` come from `host_baseline`; `node_exporter` makes the textfile
directory the probe writes to and binds the private address; `iptables` comes from `host_baseline`.
The roles run in the order of `ansible/checks/host_roles/micros1.yml`. The role imports no other role
(ANS-12).

The role refuses a host where `docker` or one of its parent directories is missing or is not root's
alone. The one exception is the first plan. A plan makes nothing, so on a host the role was never
applied to (its unit is not there) the plan names what is missing and goes on, and the delivery
refuses if it is still missing. What is there and is wrong is refused in the first plan too.

## What it changes on a host

Only these paths, all named in `vars/main.yml`: `/etc/branchleft/storage-gateway/` (the two
environment files), `/etc/branchleft/storage-gateway-keys/` and `/var/lib/storage-gateway/` (the
account's) with its `spool/` and `anchor/`, the rule program `/usr/local/sbin/branchleft-sgw-listener-rule` and the
chain `BRANCHLEFT-SGW-IN` with its one jump from INPUT, the three systemd units and the timer, the
probe under `/usr/local/lib/storage-gateway-probe/` and its textfile
`/var/lib/branchleft/backup-worker-exporter/storage_gateway.prom`. The Molecule scenario holds files
of other roles to being untouched.

## What the unit runs

`files/storage-gateway.service` runs the image with `docker run --network host`, as the account's
numeric ids, with a read-only root, no capabilities, `no-new-privileges`, a small `tmpfs` for
`/tmp`, and two mounts: the keys directory read-only and the state directory (which holds the spool
and the anchor). It names the container's own environment file and no value on the command line.
The unit does not start (a condition, not a failure) when its environment files are missing.

## How the secrets reach the gateway

The master secret and the real upstream key (an id and a secret, in two files) reach the keys directory
as sealed values. The TLS key is made by the role (see "The TLS pair and its authority").

- The three values (the master secret, and the upstream key's id and secret) are sealed on the owner's
  machine to the host's own public key, and committed in sealed form. Only this server's private key opens them.
  host_age_identity opens them into `/etc/branchleft/sealed/`, and this role copies them into the keys
  directory, each owned by the `storage-gateway` account with mode `0400`, all three or none: the copy
  happens only when all three were opened and judged ok in the same run. A partial set changes no file,
  and a line names the refused values. A new upstream key id or secret replaces the old one. A master
  secret that differs from the one in place stops the run before any file changes, unless
  `storage_gateway_master_secret_replace` is true, because a replacement changes every site's storage
  key. Before the first file changes the gateway's unit is
  stopped and disabled, and the old files are removed before the first new one is placed. A run that
  breaks off therefore leaves the gateway off, also after a restart of the server, and never on old and
  new values mixed. The role starts it again when all five files are there.

The gateway reads each file itself and refuses one that group or others can read. The role never puts
a value in a variable or a message. It compares the opened values with the ones in place by checksum. Those tasks have `no_log` and
no diff, so neither a value nor its checksum reaches a log or a diff.

What is in git: the sealed files are committed in the repository in sealed form, and they are public for
good. Only this server's private key opens them. If that key ever leaked, the storage key and the master
secret would both have to be replaced at their source, and with the master secret every site's own key;
replacing the master secret also means replacing the store of issued keys, which this role never touches.

The server's Hetzner backups stay off, so no copy of its disk exists. In readable form the storage key
and the master secret are on this host's disk and in the owner's password manager only. On the host they
are there twice, in `/etc/branchleft/sealed/` (root only) and in the keys directory.

## The TLS pair and its authority

The role makes the gateway's TLS pair on this host, with `python3-cryptography`. It first makes a
small certificate authority.

- The authority is in `/etc/branchleft/storage-gateway-ca`, root's and closed to everyone else
  (`0700`). Its key `ca.key` is root's and `0400`. Its certificate `ca.crt` is public, `0444`, valid
  3650 days, and only signs certificates.
- The authority carries a critical name constraint: it vouches for the host's private address and
  `127.0.3.202` only. Clients add it to the public authorities, so without the constraint its key
  could stand in for any host they call. It also permits one DNS name that nothing has,
  `storage-gateway-ca.invalid`: a constraint on addresses alone leaves every DNS name open. And it
  excludes every certificate subject, because a client matches a common name, wildcards included, on a
  certificate that names no host, and a DNS constraint does not reach all of those.
- The server key is `/etc/branchleft/storage-gateway-keys/tls.key`, owned by the account, `0400`.
  The server certificate `tls.crt` is signed by the authority, names the host's private address and `127.0.3.202` (for a caller that arrives
  through a tunnel) in its subject alternative name, has no subject, is not a CA, and is valid 825 days. The directory is root's,
  `0750` with the account's group, so the account reads its files and can replace none of them.
- Clients pin `/etc/branchleft/storage-gateway-ca/ca.crt`, not the server certificate, so a new server certificate needs no client
  change. Each delivery prints `ca.crt` (public, base64) and both end dates.
- A pair is the role's when its certificate says the role's authority issued it, or when there is no
  certificate yet. Any other pair was placed by hand: the role makes no authority and touches
  nothing in it.

Renewal happens only on a delivery run.

- Server certificate: a new one is issued from the same key and authority when under 90 days are
  left, or when it no longer matches the key, the private address or the authority. The gateway
  restarts. A run that fails before the restart leaves it owed, and the next run makes it.
- Authority: when under 365 days are left, `ca.crt` is issued again from the same key. Certificates
  already signed still verify. Give the clients the new `ca.crt` before the old one ends.
- A lost or leaked `ca.key`: remove `ca.key`, `ca.crt`, `tls.key` and `tls.crt` and run the delivery.
  Everything is new, and the clients need the new `ca.crt`. With `ca.crt` there and `ca.key` gone,
  the run stops with `storage_gateway[ca-key-lost]`.
- Replacing the authority restarts no client: a site keeps the `ca.crt` it started with, so its
  uploads fail until that site is restarted.
- A new private address is not in the constraint, and neither is a changed constraint in an authority
  already made. The run stops with `storage_gateway[ca-constraint]` and changes no certificate. Remove
  `ca.crt` and `tls.crt`, run the delivery, give the clients the new `ca.crt` and restart each one.

## The outside-reachability and health probe

`files/storage_gateway_probe.py` is a standard-library Python program, typed and tested, run as root
by `storage-gateway-probe.timer` every minute. It reads no secret. It writes
`/var/lib/branchleft/backup-worker-exporter/storage_gateway.prom`, which the host's `node_exporter`
serves, with these gauges:

| Gauge (prefix `branchleft_storage_gateway_`) | Meaning                                                         |
| -------------------------------------------- | --------------------------------------------------------------- |
| `probe_timestamp_seconds`                    | When the probe last ran                                         |
| `up`                                         | The readiness endpoint answered 200 on the private address      |
| `window_requests`, `window_server_errors`    | Requests, and those with status 500 or more, in the last 5 min  |
| `window_deadline_hits`                       | Upstream calls that ran into the gateway's deadline, last 5 min |
| `public_addresses`                           | Global addresses on the host; a private-only host has none      |
| `outside_reachable`                          | 1 when a gateway port is open beyond the private address        |
| `picture_check`                              | 1 when the picture check is switched on, 0 when it is off       |

The alerts that read them are in `hetzner/monitoring/render.ts`, group `storage-gateway`
(`hetzner/monitoring/render.md#the-storage-gateway-rule-group`): down, error rate, upstream deadline
hits, disk space of the root filesystem (where the spool is) and reachable-from-outside. They select `expected_up="true"` on host `micros1`, so
they are silent until the host is scraped and marked expected up.

**The sabotage that proves the probe.** Open the gateway's port to every address, and
`outside_reachable` reads 1 and `StorageGatewayReachableFromOutside` fires after 2 minutes; put the
port back on the private address, and it reads 0 again. The unit tests run this on `ss` output and
the Molecule scenario runs it for real, in three cases (private address, every address, private
address again), with a listener started by `systemd-run` and the probe's own unit.

**The sabotage that proves the rule.** The Molecule scenario opens real connections to the
gateway's address from the app host's address (accepted), from an address that is neither (dropped),
and from the host itself (accepted), and to a second port from both (never limited). Removing the
drop rule, or the accept for the app host, fails it.

## How to test it

From the repository root, with the pinned tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/storage_gateway
```

The role's unit tests run from `ansible/roles/storage_gateway`:

```text
PYTHONPATH=files python -m unittest discover -b -s tests/unit -p 'test_*.py'
```

They hold the unit to the host network and no publish, and show the check able to find each way it
could be loosened; hold both environment files to the gateway's own setting names and to paths and
public values; hold the inputs' shapes; hold the order of refusal before change; check the rule
program against a fake netfilter; and run the probe's functions: the sockets, the addresses, the log
counts, the textfile, and the red-then-green of an opened port.

The Molecule scenario applies the role with the five files missing (the gateway must be off), places
five made-up files by hand (so the pair is hand-placed, and the role leaves it alone), applies it again, and checks owners, modes, the environment
files, that the gateway, the rule unit and the probe's timer are on, what the unit ran the stand-in
`docker` with, the filter table, the real connections, and the probe's three cases. The container
carries `NET_ADMIN` for the rule and the loopback addresses, and no more.

The `sealed` Molecule scenario (`--scenario sealed`) runs the chain micros1 runs: host_age_identity makes the
identity, the test seals three made-up values to its public half with the real `age` program, and both roles
run. It checks the owners and modes, that the gateway's account can read each value and an ordinary account cannot, that a second run changes
nothing, that a partial set changes nothing and is named in the log, that a different master secret stops the
run without the switch and is replaced with it (the gateway restarted), and that no made-up value reaches the log.

The `first_plan` scenario proves the plan an approver reads before the first delivery. Its container
is the host as its first boot and the owner's bootstrap leave it, with no Docker. It runs the whole
of `playbooks/micros1.yml` there with the command the host's trigger uses. It runs the playbook a
second time with every failure passed over, so the log lists each role that refuses and not only the
first. Then it applies this role for real, and requires the refusal.

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/storage_gateway --scenario first_plan
```

## How it is delivered, and what is not done yet

The server is micros1, declared in Pulumi (`hetzner/tenants.ts`). The role is delivered, like every host role, by the gated workflow only
(ANS-17): a plan in check mode, the `ansible-hosts` approval, a pull of that exact commit on the
host, and a second run that must report zero changes. Nothing here applies the role by hand, and
nobody reads or carries a key.

The role is listed in `ansible/checks/host_roles/micros1.yml`, which is what the host's playbook will
be held to when it is enrolled. Not done yet: the monitoring scrape route, and the owner's sealing of
the three values to this host's key.

## How to change it safely

- A change to the unit, the mounts, the account, the rule or the probe's reading of sockets is a
  change to who can reach the real key: it gets the deep review.
- Never add a `--publish`, another network option, a wildcard address, an environment value on the
  command line, or a mount of the Docker socket or any other directory to the unit. The unit test
  names each.
- Keep the probe's metric names equal to the rules' (a test reads `render.ts`).
- Bump the image only to a digest the gateway's image workflow printed, attested and scanned.
- A new input that holds a value, not a path, is a secret: give it `no_log`, and keep it out of the
  environment files.

## The picture reader

A second container beside the gateway opens pictures for it and can reach nothing. It is off by
default, and the switch is `storage_gateway_picture_reader_enabled`. The gateway's own picture
check, `storage_gateway_picture_check` (the gateway's `STORAGE_GATEWAY_PICTURE_CHECK`), may be on
only while the reader is on: the plan refuses the pair with a plain sentence, because a check with
no reader to ask would refuse every picture.

On, the role makes:

- the account `picture-reader` (no login, no home), with its own group. Its uid is not used by the
  container: the reader's parent runs as root inside it (see below);
- the folder `/run/picture-reader`, a tmpfs of its own, from the mount unit
  `run-picture\x2dreader.mount`: 1 MiB, 16 inodes, `noexec,nosuid,nodev`, owner root, group the
  reader's group, mode 0750. The parent writes it, the gateway (in the group) enters it, and the
  children (in neither) cannot. The reader empties it at each start, so a leftover socket or a
  directory where the socket goes cannot stop it. `RequiresMountsFor` makes both the reader and the
  gateway (with the check on) wait for the mount, not for each other;
- `picture-reader.service`, a unit that runs the gateway's own image digest with `env -i` and
  `node dist/reader/main.js`, under a `sh` wrapper that sets `umask 007`, so the socket is
  group-writable and no one else can use it;
- the two child numbers `storage_gateway_reader_child_uids` (60201 and 60202, below systemd's DynamicUser range from 61184 up, which no unit of this repository uses). The role reads them
  with `getent` and refuses to run when either is taken by an account or a group, or when they are
  not two distinct numbers above zero. No account is made for them.

**Two users inside the reader.** The parent is root inside its container, in the reader's own group
(`--user 0:<reader gid>`), with `--cap-drop ALL` and three capabilities back: SETUID, SETGID and KILL.
It makes the socket under `umask 007`, so the socket takes the reader's group at mode 0770, and the
gateway, which is in that group through `--group-add`, can enter the folder and connect. Each child
that reads a picture runs as one of the two child numbers, with the same group, and holds no
capability and no right to the folder. The reader is given the two numbers in
`PICTURE_READER_CHILD_UIDS`, and it refuses to start when either is 0 or they are equal.

**Restart.** The reader has no start limit (`StartLimitIntervalSec=0`), and `Restart=always` with
`RestartSec=15`: it comes back every 15 seconds for good, and each picture meanwhile is refused.

The container has `--network none`, a read-only root, `--log-driver none`, `no-new-privileges`, no
`--env` or `--env-file`, a single read-write mount (its folder), and `--no-healthcheck`. It has no
secret, and its environment is its own settings alone.

**The reader's log is off** (`--log-driver none`), so an unbounded Docker log cannot fill the disk.
To see that the reader is ill without a log, read the gateway's counters: `reader_no_answer` counts
reader requests that got no answer, and `GET /v1/picture-counters` on the admin listener shows it.
A rise in `reader_no_answer`, or the probe's `branchleft_storage_gateway_picture_reader_up` at 0,
is the signal.

Off, the role stops and disables the unit and the mount, and removes the unit, the mount unit, the
folder, the account and the group. An off host has none of them.

**The gateway never waits for the reader.** Its unit names no reader unit in `Requires`, `After`,
`Wants` or `BindsTo`. With the check on, the gateway gets the folder read-only (`:ro`, enough to
connect), the reader's group (`--group-add`), an out-of-memory score of -500, and
`RequiresMountsFor` on the folder, and its environment gets `STORAGE_GATEWAY_LOCAL_ANSWER_SOCKET`
from `storage_gateway_safety_socket`. The gateway starts and runs without the reader; while the
reader is away it refuses pictures, which is its own rule.

**The check is refused until its safety socket is named.** The gateway requires the safety
service's socket with the check on, and the estate names no such path yet: `storage_gateway_safety_socket`
is empty by default, and the role's second assertion refuses the check while it is empty. Its
folder is not mounted into the gateway by this role; that is a later change.

**Memory, written down.** One child that reads a picture reached 705 MiB when measured. Two run at
once: 2 x 705 = 1410 MiB. The reader's own Node process is about 50 MiB (estimated). The parent holds
the file bodies: two being read and four waiting, 64 MiB each, 384 MiB (the queued files alone are
256 MiB). The sum is about 1844 MiB, and the reader's limit is 1920 MiB (`--memory`, with swap held to
the same figure). The gateway's limit is 768 MiB (`storage_gateway_memory_mib`, 256 MiB of judged
bytes, 32 uploads of 4 MiB, and the program itself), set in its unit whatever the check. The safety
service is 256 MiB. Together 1920 + 768 + 256 = 2944 of the 4096 MiB host. All of these are
calculated, not measured, and the gateway's unit is not yet on any host. When the reader reaches its
limit, the kernel kills a child inside the reader's own limit, and that child's file is refused as
unreadable. The reader's processes carry an out-of-memory score of 1000 and the gateway's -500, so
under host-wide pressure the reader gives way first.

**Health.** The probe asks the reader's `GET /healthz` over its socket each minute, and writes
`branchleft_storage_gateway_picture_reader_up` (1 or 0). The line is written only while the
reader's socket is named in the probe's environment file, so an off host writes none and raises no
alert. `StoragePictureReaderDown` fires as a warning after 5 minutes at 0. The alert is generated
from `hetzner/monitoring/render.ts`; its text in `stack/prometheus/alerts.yml` was synchronised by
hand, since the generator's dependencies are not installed here, so `npm run render` must confirm
it.

**Tests.** `tests/unit/test_picture_reader.py` reads the real template and task files. It checks the
reader's flags and mounts, the memory sum, the gateway unit on and off, the switch's refusal, the
probe's reader line, and the reader's health over a real unix socket. Sabotage was run on the
template (`--network host`, red; restored, green) and on the refusal in `tasks/main.yml` (red;
restored, green). The Molecule converge checks that an off host has no unit, mount unit, folder or
account. The on path is not run in Molecule: it needs a host with a reader image, which only the
live read-back can give.

## Named limits

- **The admin interface is served only when its callers' keys are given.** It is off by default, and
  see "The admin listener" for what turns it on. The provisioning controller's route to it is not
  built by this role, and the operations host is the only source the rule admits to it.
- **The admin listener's keys are tested, not proven against a live caller.** The Molecule scenario
  checks the port's reachability, the two files and their digest, and the gateway's environment; it
  does not run a signed admin request, which the gateway's own tests cover.
- **The probe reads sockets and addresses, not firewall rules.** The rule's behaviour is proven by
  the Molecule connections; the probe is the second line.
- **The probe's up check does not verify the certificate.** It asks the host's own private address
  and sends no credential. A certificate that has expired or does not match is the tenants' concern.
- **A new private address stops the delivery** when the pair is the role's own, until the authority
  is replaced (above). A pair placed by hand is not looked at.
- **The scrape route is not built.** The monitoring host cannot yet reach this host's exporter: the
  rules exist and are silent until it can. See the monitoring document.
- **The spool shares the host's disk with the system and the anchor.** There is no separate volume,
  so a full disk stops uploads and the gateway's own state alike. The worst burst (eight slots of
  128 MiB, 1 GiB) is about 2.5% of the 40 GB disk, and `StorageGatewaySpoolDiskLow` and the generic
  `HostDiskSpaceLow` warn well before it matters. Raising the decided ceiling above 128 MiB rechecks
  this figure.
- **The anchor and the store share one filesystem, and backups are off** (decided in
  `21-storage-decision.md`, Decision 5): losing the disk loses the anchor with it.
- **The rule is a program, not a firewall policy.** It owns one chain and one jump and touches
  nothing else, as `db_t1`'s does; another program that adds an earlier accept for the port is
  refused by the program's `--check`, not prevented.
- **The test platform is a container with stand-ins.** It proves files, owners, modes, the rule, that
  the unit runs a command with the right arguments and that the probe tells an opened port from a
  closed one; it does not prove the gateway answers a tenant, or that TLS is served. That is the
  gateway's own image checks and the first live read-back.
- **The check-mode plan on a fresh host** cannot show the environment files, which need the
  account's ids, so it prints only the account and directories it would make, and names what the
  earlier roles have still to make.

## Clauses this role exercises

ANS-3 (no shell), ANS-7 (defaults mirror the spec), ANS-9 (no shell), ANS-10 (check mode), ANS-11
(idempotence), ANS-12 (no role imports another), ANS-14 (this README), ANS-15 (a container test),
ANS-16 (no value in a message, and a hidden diff where a name reads as a credential) and ANS-17 (the
gated pull).
