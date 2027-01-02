# mail_collector

This role installs the mail collector on `ops1`: the account it runs as, its directories, two
environment files of public values, and a systemd unit that runs the collector's digest-pinned
container image. The collector holds a drain connection to every host a descriptor names, submits
each drained message over authenticated SMTP, and acknowledges it back to the host's spool. It is
the one place that drains every host: a host no descriptor names is a host whose mail is never
collected.

This README is written for a maintainer who is new to the repository. It follows the order the
standard sets for a role README (ANS-14).

## What the role does, and what it does not

The role:

1. Checks that `docker`, `/etc/branchleft` and `/var/lib/branchleft` exist and are root's and that
   no one else can change them. It makes none of them (`host_inputs` and the roles before it do).
2. If the credentials file is already on the host, checks that it is a regular file, root's
   and mode `0600`, and stops the run if it is not. It reads its owner and mode only, never its
   content and never a checksum of it.
   A link, a directory or a pipe at that path is refused, because the look does not follow links
   and the assert wants a regular file.
3. Checks that the descriptor directory and the record directory, if they are there, are real
   directories and not links, and stops the run before anything changes if one is a link: `file`
   with `state: directory` follows a link at its path, so a planted link would send the role's
   descriptors and record into the link's target. Planting one takes root.
4. Makes the system account `mail-collector` (no login, no home) and its group.
5. Makes `/etc/branchleft/mail-collector` (root's, `0755`), the descriptor directory and the record
   directory inside it (both root's, `0755`) and `/var/lib/branchleft/mail-collector` (the account's, `0700`, which holds
   the collector's persistent state) with its `pins` directory (the account's, `0700`).
6. Writes one descriptor into the descriptor directory for each host in `mail_collector_hosts`, and
   removes only a descriptor it wrote itself (see The drain list).
7. Writes `unit.env` (the image and the account's numeric ids) and, when the collector is meant to
   run, `collector.env` (the sending target and the drain surface's scheme and port). Both hold
   public values only.
8. Installs the unit `mail-collector.service` as a static file, then holds it enabled and started
   when the collector is meant to run and disabled and stopped when it is not.

The collector is **meant to run** only when `mail_collector_image` is a real digest (the default is
the pinned digest; an all-zero placeholder, which the role refuses to run) and `mail_collector_smtp_host` is set.
Either missing keeps it off. The first apply makes the drain password of each host on the role's own list
(`mail_collector_drain_token_hosts`, today `appt1` and `demo1`) even while the collector is off, so that its hash can be
given to that host first.

The role does not place the credentials file (`mail_collector_inputs` does), does not pull the image ahead of the first start (Docker pulls it by digest when the
unit first runs), does not choose the sending target, and does not build the path from `ops1` to
any host's drain surface. See Named limits.

## Fail closed

A collector that cannot start is not a pass. The unit starts only when all three of these hold, each
a start condition, so an unmet one leaves the unit inactive and not failed:

- `collector.env` exists and is not empty: the image is real and a sending target is set;
- `credentials.env` exists and is not empty: the sending user and password and the heartbeat URL
  are in it, made by `mail_collector_inputs` from the sealed files;
- the descriptor directory holds a file: at least one host is named.

The last one matters. The collector pings its heartbeat only when every named host has completed a
cycle, and with no host named it withholds every ping by design ("zero hosts pages me"). Starting it
against a real heartbeat URL before a host is named is not what is meant, so the unit does not start
until a descriptor is there. Once running, removing the last descriptor does not stop it: it carries
on with an empty list and withholds its pings.

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the inputs and Ansible checks them when
the role starts. The role refuses a malformed value before it changes anything, and its message
never names the value (ANS-16). None is a secret.

| Variable                     | Default                                                       | Meaning                                                                      |
| ---------------------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `mail_collector_image`       | the pinned `ghcr.io/branchleft/mail-collector@sha256:` digest | The image the unit runs; a tag is refused; an all-zero digest refuses to run |
| `mail_collector_smtp_host`   | empty                                                         | The sending target's host name; empty keeps the collector off                |
| `mail_collector_smtp_port`   | `587`                                                         | The submission port                                                          |
| `mail_collector_smtp_secure` | `false`                                                       | `true` for implicit TLS, `false` for STARTTLS                                |
| `mail_collector_shim_scheme` | `http`                                                        | The scheme every host's drain surface is reached on                          |
| `mail_collector_shim_port`   | `8080`                                                        | The port every host's drain surface is reached on                            |
| `mail_collector_hosts`       | `[]`                                                          | The hosts the collector drains, one entry each (The drain list)              |
| `mail_collector_complaints_url` | unset (ops1 host input, optional) | The receiver's private drain URL for the Sweego complaint path; set with the next row, or neither |
| `mail_collector_complaints_sweego_host` | unset (ops1 host input, optional) | The Sweego relay's host name, beside the URL; a partial set stops the run |

The complaint pair is refused for now: a set pair stops the run before any change, because the collector
also needs `COLLECTOR_SWEEGO_MESSAGES_PER_HOUR`, `COLLECTOR_SWEEGO_SMTP_USER` and `COLLECTOR_SWEEGO_SMTP_PASS_FILE`
beside `COLLECTOR_SWEEGO_SMTP_HOST`, and this role supplies none of them; without them the collector exits at
start. The lines the role would write when the pair is supplied are `COLLECTOR_COMPLAINTS_URL`,
`COLLECTOR_COMPLAINTS_TOKEN_FILE` (`/dt/complaints-token`, the drain-token folder the unit already
mounts read-only), `COLLECTOR_SENT_JOURNAL_PATH` (under the persistent state volume) and
`COLLECTOR_SWEEGO_SMTP_HOST` into `collector.env`. Neither set writes none of them. The owner places
the receiver's token as `/etc/branchleft/mail-collector/drain-tokens/complaints-token`, owned by the
collector account and mode `0400`, by the sealed-value route; the role checks that file and never writes
it. It does not set the Sweego credentials, cap or usage files, so the complaint path is not proven
usable by this role alone.

`mail_collector_demo_mail_domain` is optional and empty by default. It is the platform's shared demo
mail domain, the one domain a demo host's header From may carry, and the role writes it as
`COLLECTOR_DEMO_MAIL_DOMAIN` only when set. Empty is the safe state while no demo host is named: the
collector then holds every demo host's mail, unsent and unacked, and logs `demo_mail_domain_not_set`
at start-up. When set it must be a bare domain, with no scheme, no at sign and no space, or the run
stops before anything changes. Once a demo host is in `mail_collector_hosts` it must be set, or the
run stops (The drain list): a demo host named with its mail silently held would look live and send
nothing.

The image must be one that reads `identity` of kind `sites` before a `tenant` host goes in the drain
list. An older image skips such a host and logs `descriptor_tenant_identity_missing`: the host's mail
waits there unsent, sign-in links included, while the heartbeat stays green if another host is
drained.

The sending target is an input, not something the role decides. The owner sets these in a later
change, to the digest the collector's image workflow printed and attested.

The paths, the account and the unit's flags are constants in `vars/main.yml` and the unit file, not
inputs: an inventory value cannot move them.

An empty or malformed `mail_collector_image` stops the run at its first task, before anything
changes. An all-zero placeholder is the one value that passes that check and is held off by the run
rule instead: a host's play may carry the placeholder, so stopping on it would fail every apply of the
host until the owner sets a digest.

## The drain list

The collector drains the hosts its descriptor directory names and no others, and nothing else names
a host. `mail_collector_hosts` is that list. Each entry holds three public keys, and a tenant entry
also holds `identity`:

| Key           | Meaning                                                                    |
| ------------- | -------------------------------------------------------------------------- |
| `slug`        | The host's name: lowercase letters, digits and hyphens, unique in the list |
| `kind`        | `demo` or `tenant`                                                         |
| `app_host_ip` | The private IPv4 address the collector dials (10/8, 172.16/12, 192.168/16) |
| `identity`    | `sites`: required on `tenant`, refused on `demo`                           |

For each entry the role writes `<slug>.json` (root's, `0644`) holding `slug`, `kind`, `appHostIp` and
`expiresAt`, which is always `null`: a host leaves the drain list by leaving this list, not by a
date. A tenant host's file also holds `mail`: `{"identity": {"kind": "sites", "parent": ...}}`. The
parent is a constant in `vars/main.yml`, `sites.publicpress.co.uk`, the same zone the customer sites
are named from (a unit test holds the two equal). An entry can never state a parent itself. A demo
host's file is unchanged: four keys and no `mail`.

Then it removes a descriptor of a host that has left the list, but only if the role wrote it.
The role knows which it wrote from its record: one empty file for each descriptor, named for it, in
`descriptors.owned` beside the descriptor directory (not in it, because the collector reads every
`.json` name in that one). A file the record does not name is never removed, whatever it is called.

- **Why a role task.** The only route to ops1 is the gated apply (ANS-17), the values are public
  and a descriptor is a few lines of text, so a task that renders them from the repository adds no
  second delivery path, no credential and no new host-side program. A pull from another host would
  need a route and a key from ops1, and a file copied by hand would never track the list.
- **A removed host drops out.** Removing an entry removes its file at the next gated apply. The
  collector re-reads the directory every `COLLECTOR_DESCRIPTOR_REFRESH_MS` (5 seconds unless set)
  and drains only what it finds, so the host is dropped within one refresh period of that apply.
  The collector is not restarted for a descriptor change. Emptying the list empties the directory,
  and a running collector then withholds every heartbeat ping, which is the alarm.
- **No secret.** The argument spec refuses any key but the ones above, and the template names the
  fields it writes and never iterates the entry, so there is nowhere for a token or a password to
  go. A `parent` or `mail` key in an entry is refused: the parent is never typed by hand. The
  address is the private one the estate already publishes in `addressPlan.ts`, or an alias on ops1
  when the path to the host is a tunnel.
- **Refused before anything is written.** A key the table above does not name, a missing key, a
  slug that is not a plain lowercase name (so a file name cannot climb out of the directory), a kind
  that is not `demo` or `tenant`, an address that is not private IPv4, two entries with one slug, a
  tenant host without `identity: sites` (it would be written and skipped by the collector without a
  word), a demo host with `identity`, and a demo host while `mail_collector_demo_mail_domain` is
  empty each stop the run with the directory as it was. The message names the entry's place in the
  list, never a value.
- **Hand placement is left alone.** A descriptor put on ops1 by hand stays, and the collector drains
  it, because the collector reads whatever `.json` file it finds. The role neither lists nor removes
  it: put the host in the list, or remove the file yourself. A hand-placed file under a listed host's
  name is replaced on the next apply and is the role's from then on.
- **Order, so a crash forgets nothing.** The record names a host's file before the file is written,
  and a record is dropped only after its descriptor is removed. A run that dies at any point leaves a
  record that covers everything the role wrote, and the next run finishes the work. A record that
  names a file not there is harmless. A directory or a name that is not a plain descriptor name
  (lowercase letters, digits and hyphens, then `.json`) is never removed on the record's word, and a
  link is unlinked and its target kept.

## Whether the collector may run, and what the look is told

The unit runs only when all three hold: `mail_collector_run` (the settings files and a real image are
set), at least one host is listed, and either `mail_collector_inputs_state` is `ready` or the unit was
already active, activating or reloading before this run. A unit in its restart loop (activating,
auto-restart) does not count: it does not work. The role reads the unit's state before it
changes anything, so that last case is known.

- may run: the unit is enabled and started.
- run, but not allowed: the unit is stopped and disabled, and a debug line says why. With no host
  listed this is the `no-host-listed` reason, and the collector is never left running.
- run, held, and already running: the unit is left running, not stopped, and a debug line says so. It
  runs on the value it already has. This is the case the decision names `left-running`.
- check mode: the unit is not changed, and the state, metrics and stamp files are not written; a debug
  line says so.

A changed setting restarts the unit through the handler `Restart the mail collector`, on the value it
already had. The handler's rule is the same may-run flag, so a collector that is held and was already
running is restarted by a changed setting, and a collector that may not run is never restarted here.
Its settings files change only when the collector is meant to run.

A changed credentials file restarts a running unit, by a stamp and not by the `changed` flag, so that
a run which dies between the write and the restart is restarted by the next run. The stamp is
`/etc/branchleft/mail-collector/credentials.started` (root, 0644). It holds the inode and mtime of the
credentials file the unit was last started or restarted with, and no value. The role restarts the unit
when the inputs are ready, the unit was running before this run, and the stamp is missing or differs.
It writes the stamp only after the start or restart, and only when the inputs are ready. A held
collector is left as it is and its stamp is not touched. A run that restarts the unit for a settings
change and for a new credentials file in the same run restarts it twice; that is accepted.

Every apply, after the unit is handled, writes two files:

- `/etc/branchleft/mail-collector/state` (root, 0644): one line, `<decision> <reason>`. The decision is
  `on`, `off` or `left-running`. The reason is `ready`, `not-configured`, `no-host-listed` or
  `value-not-usable`. The look reads it as the `mail-collector-state` fact and prints only those words.
- `/var/lib/branchleft/backup-worker-exporter/mail_collector_state.prom` (root, 0644), in the directory
  the exporter reads, made the way the control-plane backup role makes it. Two unlabelled gauges:
  `mail_collector_left_running_on_older_value` is 1 when the decision is `left-running`, and
  `mail_collector_held_off` is 1 when the decision is `off` for `value-not-usable`. Both are 0 in every
  other case, including no host listed. The alert rule that reads them is in `hetzner/monitoring`, not
  this role.

## State that survives a restart

The collector keeps two things on disk, and with either unset it keeps that thing in memory only
and a restart forgets it: the record of submitted messages and the per-message target pins.
`collector.env` sets both, each under `/state`, the container's view of the state directory the
unit mounts read-write:

- `COLLECTOR_DEDUPE_STATE_PATH=/state/dedupe.json`, the record of submitted messages;
- `COLLECTOR_PIN_STATE_DIR=/state/pins`, the per-message target pins.

Sweego is configured by this role only for the complaint path: the two complaint inputs, set together,
write `COLLECTOR_SWEEGO_SMTP_HOST` beside the complaint settings, but the pair is refused until the other Sweego settings are supplied (see the interface table). The rest of
Sweego is not configured here. So the Sweego usage file's path, `COLLECTOR_SWEEGO_USAGE_STATE_PATH`, is
not written. It returns when Sweego is connected.

On the host these are under `/var/lib/branchleft/mail-collector`. The state directory and the pin directory are the account's, mode `0700`. A task refuses the run,
before anything changes, if either is empty or is not under `/state`.

The collector writes a marker file beside the Sweego usage file once Sweego is connected
(`sweego-usage.json.initialised`). It records that a file once existed, so that a lost volume is not
read as a fresh allowance. Clearing one is the owner's act, on the host, and this role never does it.

A stop gives the program 45 seconds (`docker stop --time 45`) and the unit 60. An image with the
program's clean stop ends at once when it has nothing in hand. An older image first waits out its long
poll, up to 30 seconds, and then sends all that poll returned, so it can run into the limit with no mail
server being slow: pin an image with the clean stop before a host is listed. The limit covers a send
that Sweego, once connected, leaves unanswered (the program gives up after 20 seconds of silence) and
the acknowledgement to the host. It does not cover the main mail server's own limit: the program waits
up to 10 minutes for that answer, as SMTP asks of a sender, and an apply must not wait that long. A
program killed in that wait loses no mail. It can send the one message in hand a second time.

## The owner's credentials file

`/etc/branchleft/mail-collector/credentials.env`, root's, mode `0600`, one `NAME=value` per line, and
no other name. The role `mail_collector_inputs` makes it from two sealed files, the sending password
and the heartbeat URL, which `host_age_identity` opens on the host. Nobody places it by hand. It holds
no drain token:

| Name                      | What it is                                            |
| ------------------------- | ----------------------------------------------------- |
| `COLLECTOR_SMTP_USER`     | The sending account's user (a constant of that role)  |
| `COLLECTOR_SMTP_PASS`     | The sending account's password (from the sealed file) |
| `COLLECTOR_HEARTBEAT_URL` | The dead-man's switch URL (from the sealed file)      |

No host is listed before the collector can run on this file. That needs a descriptor directory with
one token per host, and a collector image pinned to read that directory. A demo host, which is asked
with the shared token, is not served by it.

## The drain tokens

The role makes them; nobody places one by hand. For each host in `mail_collector_drain_token_hosts`
(`vars/main.yml`, today `appt1` and `demo1`) it makes `/etc/branchleft/mail-collector/drain-tokens/<slug>` once:
32 random bytes written as 64 lower-case hex characters with no line end, owned by the collector's
account, mode `0400`. The folder is root's, `0755`, and is mounted read-only at `/dt` in the
container, with `COLLECTOR_DRAIN_TOKEN_DIR` naming it. The module `library/drain_token.py` never replaces
a file it finds: a good file is kept, and a bad one is refused by its path and reason, with no value
shown. The token is made before the collector may start, whether or not it is on or held. Making one
starts and restarts nothing; the unit file's change, which this delivery carries, restarts a collector
that may run, once.

The unit passes the file to the container with `--env-file`, read by the Docker client as root; it is
never mounted, and its path is the only thing in the unit that names it.

## Requirements

- ansible-core as pinned in `ansible/requirements.txt`; `min_ansible_version` is that version.
- No collection beyond `ansible.builtin`.
- Target: Debian 13 with Docker installed (the role asserts `/usr/bin/docker` and never installs it).
- `/etc/branchleft` made by `host_inputs`, which goes first on `ops1`, and `/var/lib/branchleft`.
- The image reachable from the host: the unit's first start pulls `ghcr.io/branchleft/mail-collector`
  by digest.

## What it changes on a host

| Path                                               | Owner     | Mode   | What                                                                     |
| -------------------------------------------------- | --------- | ------ | ------------------------------------------------------------------------ |
| `/etc/branchleft/mail-collector`                   | root      | `0755` | The directory of the files below                                         |
| `/etc/branchleft/mail-collector/descriptors`       | root      | `0755` | One JSON file per host in `mail_collector_hosts`, and any placed by hand |
| `.../descriptors/<slug>.json`                      | root      | `0644` | A host's descriptor: public fields, and `mail` on a tenant host          |
| `/etc/branchleft/mail-collector/descriptors.owned` | root      | `0755` | The record: one empty file for each descriptor the role wrote            |
| `.../descriptors.owned/<slug>.json`                | root      | `0644` | Marks that descriptor as the role's to remove                            |
| `/etc/branchleft/mail-collector/unit.env`          | root      | `0644` | The image and the account's ids, public values                           |
| `/etc/branchleft/mail-collector/collector.env`     | root      | `0644` | The settings; absent while the collector is off                          |
| `/var/lib/branchleft/mail-collector`               | collector | `0700` | The collector's persistent state, written by the collector               |
| `/var/lib/branchleft/mail-collector/pins`          | collector | `0700` | The per-message target pins                                              |
| `/etc/systemd/system/mail-collector.service`       | root      | `0644` | The unit                                                                 |

It also makes the `mail-collector` account and group. It names the credentials file; mail_collector_inputs makes it, and this role never writes it.

## What the unit runs

`docker run --rm` of the pinned image, as the account's numeric id, with a read-only root
filesystem, every capability dropped, no new privileges, no published port and no network option.
Two bind mounts: the descriptor directory, read-only, and the state directory, read-write. Settings
come from the two `--env-file` flags and nothing else; the Docker socket and the host's other
directories are not mounted.

It restarts whatever the exit (`Restart=always`, ten seconds between tries) and has no start limit: a
collector that stays stopped is a host whose mail is never collected, so a limit that left it failed
after a burst would be the silent failure the unit is built against.

The unit's own `Environment=DOCKER_CONFIG=/etc/branchleft/registry/docker` points the docker
client at the registry read key the owner places there; a host without it pulls anonymously.
`ansible/checks/test_registry_key_callers.py` holds the line to `deploy_verifier`'s constant.

## How to test it

From the repository root, with the pinned tools installed as `ansible/README.md` describes:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/mail_collector
```

The role has unit tests. From `ansible/roles/mail_collector`:

```text
python -m unittest discover -b -s tests/unit -p 'test_*.py'
```

They hold the unit to its flags, mounts, start conditions and restart policy (and show the check
able to find each way the unit could be loosened), render both environment files and hold them to the
names the collector reads, hold the run rule (a real image and a sending host, or off), the order of
refusal before change, that the credentials file is never written, and the shapes of the image and
host. `tests/unit/test_credentials_check.py` runs the role's two credentials tasks with Ansible
against a scratch file and holds that a good file passes and that a link to a good file (the look
must not follow links), a directory and a pipe of mode `0600` (the assert must want a regular file),
a link to nothing and a file others can read are refused. A second suite, `tests/unit/test_descriptors.py`, runs the role's own drain-list tasks with
Ansible on the machine that runs the tests, against a scratch directory (no host), and reads the
directory the way the collector reads it. It holds that a host missing from the list is missing from
the drain list until it is listed, that a host removed from the list leaves the drain list, that a
file the role did not write survives every apply (a hand-placed `.json`, a dot-file, a link), that a
run killed at each step still lets the next one remove what an earlier run wrote, that a second run
changes nothing, that a plan writes and removes nothing, that a refused list leaves the directory as
it was, that a demo host with no demo mail domain stops the run, and that a link (to a directory,
or to nothing) at the descriptor directory or the record directory stops the run, in a plan too,
with nothing written through it. The Molecule `default` scenario
converges twice with the inputs set, against stand-ins for `docker` and a made-up credentials file,
with two hosts listed and a hand-placed descriptor and a note already in the directory, and checks
the files, owners and modes, the two descriptors and the record, that both hand-placed files are
still there, that the unit runs with the two env files, and that the credentials file is left alone. The
`inert` scenario converges at the defaults and checks that nothing runs even with the credentials
file in place, and that the hand-placed descriptors are left alone.

## How it is delivered

Delivery is the gated workflow only (ANS-17): a plan in check mode, the `ansible-hosts` approval, a
pull of that exact commit on the host, and a second run that must report zero changes. Nothing here
applies the role by hand, and nobody reads or carries a credential. Wiring the role to `ops1` is the
owner's merge, because the lists it edits are owner-merged paths (`ansible/checks/host_roles.yml`,
`.github/CODEOWNERS`). The first apply after that merge makes the account and directories, installs the
unit and leaves the collector off.

## How to change it safely

- A change to the unit, the mounts or the account is a change to who can read the sending credentials,
  so it gets the deep review and the owner's merge.
- Keep the collector's names equal: the names in `collector.env.j2` and in the credentials table are
  the ones the collector's own reader takes (a test holds the first).
- Bump the image only to a digest the collector's image workflow printed and attested.
- Never add an `--env` value, a published port, a network option, or a mount of the Docker socket,
  the credentials file or any other directory to the unit. The unit test names each.

## Named limits

- **No path to any host yet.** The role installs the collector; it does not build the tunnel or
  address that lets a container on `ops1` reach a host's drain surface. Until that exists every drain
  call is refused, a failed cycle, and the heartbeat is withheld. How the container reaches the
  address (bridge, or the host's network) is decided with that path, not here.
- **The list is the owner's input.** The role writes whatever `mail_collector_hosts` holds and
  nothing else; with the default empty list it writes none, and the unit does not start while the directory holds no file.
  The addresses are the owner's to set, and the one for a host behind a tunnel is the tunnel's
  alias, which does not exist yet. A removal reaches the directory at the next gated apply, not
  at once.
- **The first start needs the image to be pullable.** The role does not pull ahead of the start. If
  the package is private the unit fails to start and the cause is the pull, not the role.
- **A condition is not an alarm.** A unit whose settings, descriptor or credentials are missing stays
  inactive without failing, so nothing pages on it from here. The heartbeat's silence does.
- **The credentials file's mode is checked at apply time only (accepted limit).** A later `chmod`
  on the host is not noticed until the next gated apply, which then stops before it changes
  anything. A start-time check would need a program in the unit (the unit is a static file with no
  shell, and the role reads no content of the file), and a change to the unit is a deep review and
  the owner's merge. Loosening the mode takes root, who can read the file anyway. Owner's
  acceptance: asked on the pull request that recorded this.
- **The credentials file can override the public settings (accepted limit).** The unit passes
  `collector.env` and then `credentials.env` to `--env-file`, and the later file wins, so a name the
  owner puts in the credentials file beats the same name in the public one. Refusing the names
  would mean reading the file, which this role never does, and reversing the order would only cover
  the names `collector.env` sets and would change the unit. The file is root's, `0600`, placed by the
  owner, and whoever can write it can already edit the unit, so it grants nothing new. It holds the
  four names in the table above and no other. Owner's acceptance: asked on the pull request that
  recorded this.
- **A link is refused at two directories, not at every path.** The descriptor and record directories
  are checked because the role fills them with files it later removes. The configuration, state and
  pin directories are made with `file`, which follows a link, and are not checked; their parents
  are asserted, and planting a link takes root.
- **The test platform is a container with stand-ins.** It proves files, owners, modes and that the
  unit runs a command with the right arguments; it does not prove the collector drains or sends.
- **The state is not backed up by this role.** It lives in the state directory.
- **The dropped-recipient report needs the spool's opt-in.** The collector reports dropped recipients
  to each spool's `POST /drain/outcomes`, which a spool serves only with `SHIM_DRAIN_OUTCOMES=true` in
  its own environment; otherwise it answers 404 and the report does nothing. That setting belongs to
  the spool's environment, which this role does not render.

## Clauses this role exercises

ANS-7 (defaults mirror the spec), ANS-9 (no shell), ANS-10 (check mode), ANS-11 (idempotence),
ANS-12 (no role imports another), ANS-14 (this README), ANS-15 (a container test), ANS-16 (no value
in a message) and ANS-17 (the gated pull).
