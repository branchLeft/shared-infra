# host_baseline

This role is the baseline every container host needs, in five parts that run in
this order: a key-only sshd, unattended upgrades with fail2ban, Docker CE, a daily
prune of old Docker images, and an opt-in bound on how long the journal keeps an entry. The
first three write what three provisioning scripts write, one script for each part, and keep
their files, modes, owners and order. The fourth and fifth have no script behind them.

This README is written for a maintainer who is new to the repository. It
follows the order the standard sets for a role README (ANS-14).

## What the role does, and what it does not

1. **sshd.** It checks that sshd's configuration is valid, writes the drop-in
   `/etc/ssh/sshd_config.d/01-branchleft-hardening.conf` (password and
   keyboard-interactive logins off, root key-only, public keys on), checks the
   whole configuration again, reloads sshd, and reads the resolved settings back
   with `sshd -T`. It refuses to reload sshd when either check fails, and fails
   when another drop-in outranks its own. On a host that qualifies (below) it also
   writes `/etc/ssh/sshd_config.d/02-branchleft-kex.conf`, which pins `KexAlgorithms`
   with a post-quantum hybrid first and the classical exchanges after it, and reads
   `kexalgorithms` back too.
2. **Updates and fail2ban.** It installs `unattended-upgrades`, `apt-listchanges`
   and `fail2ban` when one is missing, turns on the daily index refresh and
   unattended upgrade, adds Docker's origin to the unattended-upgrades origins,
   writes the one jail (`sshd`) from `templates/jail.local.j2`, with its ignore
   list from the one input, reloads fail2ban when the jail file changed, and
   enables and starts both services.
3. **Docker.** It delivers Docker's apt signing key and source, installs
   `docker-ce`, `docker-ce-cli`, `containerd.io` and `docker-compose-plugin`
   when one is missing, and enables and starts Docker. In check mode the install
   is skipped when `docker-ce` is not installed yet, and the enable with it (ANS-10):
   check mode writes no source line and refreshes no index, so apt cannot see
   `docker-ce` and a first plan on a new host failed there. The apply installs it.

4. **Docker image prune.** It delivers `branchleft-docker-image-prune.service` (a
   oneshot running `docker image prune --all --force --filter until=168h`) and
   `branchleft-docker-image-prune.timer` (daily, up to 30 minutes of random delay,
   `Persistent=true`), reloads systemd when either changed, and enables and starts
   the timer. The prune removes only an image that no container, running or stopped,
   refers to and that is more than a week old, so a blue/green slot, a demo slot or a
   mail container that exists keeps its image, and last week's image is still there
   for a rollback. It never removes a container, a volume or a network. The timer
   exists so node_exporter's disk rule (a delivery stops at 70% of the root disk) is
   not tripped by old images: on 18 Nov 2026 app1 stood at 68% with 50 images, 3 in
   use.
   The timer is on every host that runs this role, `mx1` included: its playbook is
   unchanged, and an image a mail container uses is never pruned. `demo1` does not run
   this role, so it has no timer. In check mode the enable is skipped when the timer's
   unit file is not on the host yet (ANS-10): check mode writes no file, so there is
   nothing for systemd to enable.

5. **Journal retention (opt-in).** On a host that sets `host_baseline_journal_retention_days`
   to a number from 1 to 90, it writes `/etc/systemd/journald.conf.d/50-branchleft-retention.conf`
   with `MaxRetentionSec=<n>day` and `SystemMaxUse=<size>` (default `500M`), and restarts
   `systemd-journald` when the file changed. The default is 0, which writes nothing, so a host
   that does not ask is unchanged. 90 is the ceiling the website's privacy notice states for
   server logs. The three tenant hosts (`dbt1`, `appt1`, `edget`) set 30 in their playbooks
   (ws#1810), the same figure the edge keeps its logs for; the live hosts do
   not set it. Container logs are bounded by each stack's own compose file, not here.

It does not set up host egress, install the deploy tooling, configure the
firewall or the NAT gateway, create users, or write any secret. Those belong to
other roles and tickets. It removes nothing but those old images and the sshd drop-ins its own
record lists and the release no longer delivers, and it does not pin a
Docker version (see "Why Docker is unpinned").

### How it relates to the patterns

The role copies, as the standard directs, the shapes of `files_and_units` (explicit
owner, group and mode on every file; a notify, a handler and a `flush_handlers`
before the next step reads the result) and `packages_and_downloads` (an apt
repository delivered as a key file and a source that names it, with the key
pinned by a sha256 the role checks before it writes anything). It does not call
them: a pattern is a recipe a service role copies and renames, and ANS-12 keeps
composition in playbooks. How it differs from the scripts, and why, is under
"Where it differs from the scripts".

## Interface

[`meta/argument_specs.yml`](meta/argument_specs.yml) declares the interface and
[`defaults/main.yml`](defaults/main.yml) holds its defaults. The role has one
input, `host_baseline_fail2ban_ignoreip`: the addresses and ranges the sshd jail
never bans, one line of space-separated IP addresses and CIDR ranges. Its default
is the list the baseline has always written, loopback and edge1's private address
(`127.0.0.1/8 ::1 10.20.1.10`), so a host that already has the jail reports no
change. Setting it changes only the `ignoreip` line of the jail. A value with a
newline, or a token that does not parse as an IPv4 or IPv6 address or CIDR range
(checked with Python's `ipaddress` module by `filter_plugins/ignoreip.py`), is refused
before the jail is written, so a host name such as `cafe` is refused too. Every other value the role writes is the same on every
container host. None of the role's values is a secret and the role handles no
secret.

Two more inputs bound the journal and are off by default: `host_baseline_journal_retention_days`
(0, which writes nothing, or a whole number of days up to 90) and `host_baseline_journal_max_use`
(a size such as `500M`, used only when the retention is on). Both are checked before anything
is written, and neither is a secret.

A second input, `host_baseline_fail2ban_ignoreip_none`, defaults to `false`. A host
that must write no `ignoreip` line sets it `true` in its own playbook, and the jail
then has no such line. It is an explicit per-host choice, not a way to leave the
ignore list empty: `host_baseline_fail2ban_ignoreip` is still checked on every host,
so an empty value refuses whether or not the opt-out is set. The mail host
(`mx1`) is the one host that sets it, because its jail has always had no ignore list.

`vars/main.yml` holds the constants of the baseline: the settings sshd must
resolve to, the package names, the pinned digest and fingerprint of Docker's key,
and the table of apt architecture names. A caller cannot change them with an
inventory variable.

## Requirements

- ansible-core at the version pinned in `ansible/requirements.txt`; the role's
  `min_ansible_version` is that version and the harness checks it.
- No collection beyond `ansible.builtin`.
- Target: Debian 13 on `x86_64` or `aarch64`, with Python 3 and `python3-apt`
  (the `apt` and `package_facts` modules need it), systemd, and `openssh-server`
  installed with `/etc/ssh/sshd_config` including `/etc/ssh/sshd_config.d/*.conf`
  (Debian's stock file does). The role runs as root. Another machine type stops
  the role at a stated task.
- Network access to the Debian mirrors and `download.docker.com`, only on a host
  where a package is missing. A host that has every package makes no apt call.
- The key file comes from this repository: `files/docker.asc` is a link (below),
  so the role must be run from a checkout of the whole repository, which is what
  the gated pull delivers (ANS-17).

## What it changes on a host

| Path                                                        | Kind      | Owner:group | Mode   |
| ----------------------------------------------------------- | --------- | ----------- | ------ |
| `/etc/ssh/sshd_config.d/01-branchleft-hardening.conf`       | file      | root:root   | `0644` |
| `/etc/ssh/sshd_config.d/02-branchleft-kex.conf`             | file      | root:root   | `0644` |
| `/etc/apt/apt.conf.d/20auto-upgrades`                       | file      | root:root   | `0644` |
| `/etc/apt/apt.conf.d/51branchleft-unattended-origins`       | file      | root:root   | `0644` |
| `/etc/fail2ban/jail.local`                                  | file      | root:root   | `0644` |
| `/etc/apt/keyrings`                                         | directory | root:root   | `0755` |
| `/etc/apt/keyrings/docker.asc`                              | file      | root:root   | `0644` |
| `/etc/apt/sources.list.d/docker.list`                       | file      | root:root   | `0644` |
| `/etc/systemd/system/branchleft-docker-image-prune.service` | file      | root:root   | `0644` |
| `/etc/systemd/system/branchleft-docker-image-prune.timer`   | file      | root:root   | `0644` |
| `/etc/systemd/journald.conf.d/50-branchleft-retention.conf` | file      | root:root   | `0644` |
| `/var/lib/branchleft/owned_paths/host_baseline.json`        | file      | root:root   | `0600` |
| `/var/lib/branchleft/owned_paths/host_baseline.adopted`     | file      | root:root   | `0600` |

The last row is written only on a host that sets `host_baseline_journal_retention_days`.

- Packages installed when missing: `unattended-upgrades`, `apt-listchanges`,
  `fail2ban`, `docker-ce`, `docker-ce-cli`, `containerd.io`,
  `docker-compose-plugin`.
- Services enabled and started: `unattended-upgrades`, `fail2ban`, `docker`, and the
  timer `branchleft-docker-image-prune.timer`.
- sshd and fail2ban are reloaded, each only when its file changed; the systemd manager is
  reloaded only when one of the prune unit files changed.
- Docker images that no container uses and that are more than 168 hours old are removed
  once a day. The role also removes an sshd drop-in that its own record lists and the release
  no longer delivers (`/var/lib/branchleft/owned_paths/host_baseline.json`, written by the
  first apply, which removes nothing).
- No port, no user and no firewall rule is created.

The sshd drop-in is named `01-`, not `99-`, on purpose: OpenSSH takes the first
value it finds for a keyword, and the `Include` expands in glob order, so the
lowest-sorting drop-in wins. A `99-` file would lose to `50-cloud-init.conf`,
which cloud-init writes whenever `ssh_pwauth` is set, and would restore password
logins while a check of this one file reported it up to date. Root stays
key-reachable on purpose: it is the provisioning identity, and the other recovery
path is the Hetzner console.

### The post-quantum key exchange

The line is `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256`
(`host_baseline_kex_algorithms` in `vars/main.yml`). The hybrid names come first, then the
classical exchanges, so a client that cannot do the hybrid (an older OpenSSH, a library with a
short list) still connects. The role pins the list, and does not rely on the daemon's default,
so a later OpenSSH that changes its default does not change what these hosts accept.

The pin is wider than Debian 13's default. The default `sshd -T` there (OpenSSH 10.0p1) lists
eight names: the hybrids, the two curve25519 spellings and the three `ecdh-sha2-nistp*` curves.
The pin keeps those and adds four Diffie-Hellman exchanges the default lacks:
`diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`,
`diffie-hellman-group18-sha512` and `diffie-hellman-group14-sha256`. They let a client or
library that offers only Diffie-Hellman connect instead of being locked out. None uses SHA-1.

Where the names come from: the hosts run Debian 13 (`hetzner/estate/Pulumi.production.yaml`
sets `image: debian-13`, and the test image is the same release), and Debian 13 (trixie) ships
`openssh-server` `1:10.0p1-7`. `mlkem768x25519-sha256` is new in OpenSSH 9.9, which is also
where `sntrup761x25519-sha512` gained its plain spelling. The role therefore writes the line
only where the installed `openssh-server` is 9.9 or later, read from the package facts it
already collects (`host_baseline_kex_min_openssh`), so a host on an older release, such as
Debian 12 with 9.2, is not given a name its daemon refuses. A host it skips is named in the
output ("key exchange not pinned on this host: ...") with the reason.

The role skips three kinds of host:

- **The mail host (`mx1`).** Its sshd is the owner's, so the role leaves its exchange alone.
  The role cannot take this from a play variable: mx1's play variables are pinned in
  `checks/check_enrolment.py`, which a role change does not edit. It reads `enrolled_host`,
  which every pulled play already sets, against `host_baseline_kex_excluded_hosts` in
  `vars/main.yml`.
- **A host whose OpenSSH is older than 9.9, or whose version the role cannot read.**
- **A run that names no `enrolled_host`** (the test, a lab). The mail host cannot be ruled out,
  so the role fails closed and writes no pin; the output gives the reason.

The pin is a second drop-in, not a line in the first, for three reasons: the key-only file stays
the bytes the provisioning script wrote (a test pins that), a skipped host simply has no second
file, and the new file's `validate` (`sshd -t -f`) stops a name the daemon does not know before
the file replaces anything or sshd reloads. It sorts after `01-`, and the read-back refuses a
sibling that sorts first and sets another exchange. A host that later falls outside the rule
(a run that no longer names it, an OpenSSH that is older) keeps the file it has, recorded and
in place, as before the record: the sweep removes a pin only when a release no longer delivers
it at all (next section). In check mode `validate` does not
run, so a plan shows the file as a change and the apply is what `sshd -t` proves (ANS-10).

A hybrid exchange protects traffic recorded today from a later break of the classical exchange.
It does not make the login keys post-quantum: OpenSSH has no standard post-quantum
authentication key yet.

### The record of the sshd drop-ins, and taking one back

The role keeps a record of the two sshd drop-ins it delivers with the shared `owned_paths`
module (`ansible/patterns/owned_paths/README.md` holds the rules and the module's refusals). The
record is `/var/lib/branchleft/owned_paths/host_baseline.json`, root-only, with the sha256 each
file had when the role placed it. A release that no longer delivers a drop-in the record lists
removes it, so a host put back to a later release of this role is left as that release leaves a
fresh host, not with the file of the release before it.

- **What it removes.** Only a path that all of these are true of: the record lists it; this
  release does not declare it (`host_baseline_to_record` in `vars/main.yml`: the key-only drop-in, and the pin where the run
  writes it or the record already lists it and the host still has it; a release that no longer
  delivers the pin drops it from the list); it is in
  `/etc/ssh/sshd_config.d` under a name that starts `01-branchleft-` or `02-branchleft-`; it
  still holds the bytes the record has. A file changed by hand since is moved to the module's
  quarantine, not deleted. A drop-in that is not in the record is never removed, whatever its
  name: `50-cloud-init.conf`, the jump account's `40-` and `41-` files and a file an operator
  made all stay.
- **The first apply only adopts.** A host with no record gets the two files it already has
  recorded, and nothing is removed, so what sshd enforces on a host at this release does not
  change. The record is written last in the sshd half, after the read-back of the resolved
  settings.
- **The order, shaped for sshd.** The role checks the whole configuration (the first task, as
  before); reads the record for the pin (read-only), so the sweep and the record step take the
  same list and a finished host, a host that keeps its exchange and has no pin included, reports
  no change; plans the sweep; keeps the files that are to go in memory; leaves a note in `/run`
  that a reload is owed; removes them in the module's one apply; checks the whole configuration
  with `sshd -t`; reloads sshd; and only then takes the note away. A failed check or reload puts
  every file back from memory, checks again, reloads only if that check passed, and stops the
  run naming the step. A run that dies between the removal and the reload leaves the note and
  the next run reloads. In check mode the plan and the removals report; the check and the
  reload are skipped because nothing was removed (ANS-10).
- **Adding a drop-in.** A new drop-in of this role takes a name under one of the two prefixes in
  `host_baseline_roots`, or a new prefix in the same change, and joins `host_baseline_declared`;
  a unit test holds the declared list equal to the paths the write tasks use.
- **Not covered.** The other files the role writes (the apt, fail2ban, Docker, journald and
  prune-timer files) are not recorded: the only one a host has been seen to keep after a return
  was the key exchange pin, and a file in `/etc/systemd/system`, `/etc/apt` or `/etc/fail2ban`
  needs its own stop, reload or index step when it is removed, which is for the change that
  stops delivering it. A quarantined copy that a rollback wrote back stays in the quarantine.
- **The honest limit.** A return to a release older than this change still leaves a drop-in,
  because that older role has no record and does not know to remove anything. Only a release
  that has this record, put back from a later one, takes the later one's extra drop-in away.

### One home for every file

The content of each configuration file is the content of the script heredoc it
came from, byte for byte, so adopting the role on a host the scripts already set
up reports no change for them. The key file reports a change if the key Docker
served to the script differs byte for byte from the pinned one. `files/docker.asc` is a link to
`hetzner/provision/fixtures/docker-apt-key.asc` (relative), the file the key's tests already read, so there is one copy of the
key. When the Docker script and its tests are retired, that file moves into this
role's `files/` and the link is replaced by it.

### Why Docker is unpinned

Docker's version is unpinned deliberately. That is only defensible because the
second part adds Docker's origin to the unattended-upgrades origins: without it
the repository is outside Debian's security origins and the runtime under every
tenant would freeze at whatever version first provisioning installed. An
unattended `docker-ce` upgrade restarts the daemon: containers carry
`restart: unless-stopped` and come back, but a stack mid-request loses it.

## Where it differs from the scripts

| Script behaviour                                                                                                                                | Role behaviour                                                                                                                                                             | Why                                                                                                                                                                                                                                                                                                                                                     |
| ----------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fetches Docker's key from `download.docker.com` on every run and checks that the file holds exactly one key with the pinned primary fingerprint | Ships the key as a file and checks its sha256 before writing anything                                                                                                      | This is the recipe the merged `packages_and_downloads` pattern gives, and its scan refuses a download with no checksum. The cost: a refreshed key (same primary key, new subkey or expiry) is not picked up until the file, the digest and the fingerprint are changed in a pull request. The failure is loud (apt refuses the repository), not silent. |
| The fingerprint is checked on the host with `gpg` on every run                                                                                  | The fingerprint is checked by the test, on the machine that runs it; the host checks the digest                                                                            | The digest pins the exact bytes, which is stronger than the primary fingerprint, and the host needs no `gpg`. The test still requires exactly one key with the pinned fingerprint.                                                                                                                                                                      |
| `sshd -t` after the drop-in is written, then reload                                                                                             | `sshd -t` before the drop-in is written as well, the new file is checked alone before it replaces anything, and the whole configuration is checked again before the reload | A configuration another file had broken would otherwise leave the new drop-in in place: the next run would find it unchanged, queue no reload, and sshd would keep running the old settings.                                                                                                                                                            |
| `systemctl reload ssh` on every run                                                                                                             | Reload only when the drop-in changed                                                                                                                                       | An unconditional reload is reported as a change on every run, and the second run must report none. The ordering above makes sure a change is never left without its reload.                                                                                                                                                                             |
| `apt-get update` and install when a package is missing                                                                                          | The same, decided from the installed-package list read once at the start                                                                                                   | Same behaviour as `dpkg -s`; a host that has every package makes no apt call, so the drift run needs no network.                                                                                                                                                                                                                                        |
| A new apt drop-in is written, then `apt-config dump` parses all of apt's configuration, and the file is removed when apt rejects it             | The new file is parsed with `apt-config -c` before it replaces anything                                                                                                    | Same end state (a rejected file is never in place), reached without ever having the bad file on the host.                                                                                                                                                                                                                                               |
| `systemctl enable --now ... \|\| true` and `systemctl reload fail2ban \|\| systemctl restart fail2ban`                                          | Enable and start fail, and the reload fails, instead of being ignored or replaced by a restart                                                                             | A baseline that cannot start its services should say so. If a reload ever fails on a real host, change the handler on purpose.                                                                                                                                                                                                                          |
| Prints `docker --version` at the end                                                                                                            | Not carried                                                                                                                                                                | It changed nothing and recorded nothing.                                                                                                                                                                                                                                                                                                                |
| The architecture comes from `dpkg --print-architecture`, the codename from `/etc/os-release`                                                    | Both come from the host's facts (`architecture`, `distribution_release`)                                                                                                   | A fact is a module result, not a command (ANS-9). A machine type the table does not name stops the role.                                                                                                                                                                                                                                                |

## How to test it

From the repository root, with the tools installed as `ansible/README.md`
describes (Docker running locally, Python 3.12 or later; `gpg` on the machine,
which the key check uses):

```text
python3 -m venv .venv
# Install the lock with the one recipe: ansible/README.md, "Install, and install with no network".
.venv/bin/python ansible/harness/run_harness.py ansible/roles/host_baseline
```

The harness lints the role and runs the scenario in `molecule/default/` on one
systemd container (the same Debian 13 image and settings as the `files_and_units`
pattern; the reason for each platform key is in `molecule.yml`). It removes its
container when it finishes and never touches a host.

The test image has no sshd, none of the packages and no network use, so
`prepare.yml` puts stand-ins in place, all marked PLACEHOLDER:

- a package of each name the role installs, built in the container with
  `dpkg-deb` and installed from the local file, so the role finds every package
  installed and makes no apt call (the `openssh-server` one reports `1:10.0p1-7`, because the
  role reads its version);
- a unit for `ssh`, `unattended-upgrades`, `fail2ban` and `docker`; `ssh` and
  `fail2ban` count their reloads in a file;
- `sshd`, a script (`files/sshd_standin.sh`) that models only what the role
  depends on: `-t` fails on a keyword outside a closed set, `-T` prints the
  resolved settings, the first value for a keyword wins, `Include` expands in
  glob order, a `kexalgorithms` name outside the set OpenSSH 10.0 knows fails `-t`, and
  `permitrootlogin prohibit-password` prints as `without-password`, as Debian 13's sshd
  prints it;
- a `50-cloud-init.conf` that allows passwords, as cloud-init writes it.

What each part of the scenario does:

- `check-fresh`, `check-configured` and `molecule-check`: the role runs under
  `--check --diff` before the first apply and against the configured instance and
  shows no drift.
- `converge`, then `idempotence`: a second converge reports zero changed tasks.
- `verify.yml` asserts, from the instance and with the expected contents written
  out in the test (not read from the role):
  every file is a regular file owned by root with mode `0644` and holds exactly
  the required content; the key is the pinned file in a `0755` directory; the
  resolved sshd settings are the hardened ones although the `50-cloud-init.conf`
  sibling allows passwords; the three services are enabled and running; sshd and
  fail2ban were each reloaded exactly once, by the first converge and not the
  second; the two prune unit files hold exactly the required text; the prune timer is
  enabled and active and its service is not enabled; and, with `gpg` on the machine that runs the test, the key file holds
  exactly one key with the pinned primary fingerprint.
- It then runs four refusal cases, and the key exchange cases after them. Each sets up one fault, applies the role,
  requires the role to stop at one named task, and undoes the fault:
  1. another drop-in has broken the sshd configuration while the role's own file
     is out of date: the role stops at the first check, leaves its file as it
     was, and does not reload sshd;
  2. a sibling that sorts first sets `PasswordAuthentication yes`: the role stops
     at the read-back and says which setting differs;
  3. the host holds a stale key and the role is given a wrong digest: the role
     refuses the digest and the stale key is still there;
  4. the table of apt architecture names is empty: the role stops at the
     architecture check.
- The key exchange cases take the pin off the host and require it to stay off for
  `enrolled_host: mx1` and for OpenSSH `1:9.2p1`, `1:9.8p1`, an unreadable version and no
  version; require it on for `1:9.9p1`; require the read-back to refuse a sibling that sorts
  first and sets `KexAlgorithms`; and require a pin naming an algorithm the daemon does not
  know to be stopped at the pin's own task, with the file not written and sshd not reloaded.
- The record cases come last. The record is read (the two drop-ins, a 64-digit hash each, the
  marker that it was begun). An earlier release is stood in for by one more entry in the record
  and its file: applying the role removes that file and only that file (a drop-in the record
  does not list, under a name of the role's and under another, stays), reloads sshd once and
  drops the entry. A second case makes the stand-in's `sshd -t` fail while that file is missing
  (`/var/lib/host_baseline_test/needed-dropin`): the role stops with the step named, the file is
  back as it was, no note is left, and the only reload is the rollback's, made after `sshd -t`
  passed with the file back; once the stand-in no longer needs the file a second apply removes it.
- `tests/unit/test_dropin_record.py` replays the role's own `owned_paths` tasks on a temporary
  directory (removal, adoption, quarantine, an unlisted file staying, idempotence, the declared
  list equal to the paths the write tasks use) and holds the order of the removal, the check, the
  reload, the rollback and the record by reading the task files.
- A host that falls outside the pin's condition after it was pinned (the mail host's name, an
  older OpenSSH) keeps the pin: the unit test and a Molecule case require the file to stay, to
  stay in the record, and sshd not to be reloaded; and a pin the record does not list is never
  adopted on such a host. Only a release that no longer delivers the pin at all removes it.
- `tests/unit/test_dropin_record_sabotage.py` breaks each control on a copy of the role (a
  removal by hand, a failed `sshd -t` that is ignored, a rollback that does not stop the run, the
  root's prefixes, the declared list, the record, the sweep taking a host's own list, the pin
  dropped from or adopted into the record) and requires the named test to go red, and the
  unbroken copy to be green. It runs in CI with the rest of the role's unit tests.

### The fresh-host scenario

`molecule/check-fresh/` is a second shard, the plan a first run on a new host
meets: a host with no Docker, no fail2ban and no unattended-upgrades. Its `prepare.yml`
imports the default one, which leaves those out when the scenario is `check-fresh`
(`MOLECULE_SCENARIO_NAME`). The two missing packages are indexed as a local, offline apt
source, so the role's check-mode apt call simulates them as it does on a real host. The
`reload fail2ban` handler, queued by the jail and flushed at the end of the role, would
fail here without its check-mode guard: that is the case this shard holds (a red run is
"Could not find the requested service fail2ban" at the `Reload fail2ban` handler). Its `converge.yml` plans the role only in check mode:
this instance has no network and no apt index that holds `docker-ce`, so a real
apply could not install Docker here. The harness's `check-fresh` step runs that
play under `--check` and must complete; the scenario leaves out `idempotence`,
`verify`, `check-configured` and `molecule-check`, which belong to the default
scenario, the only one that applies the role for real.

Run it with `--scenario check-fresh`:

```text
.venv/bin/python ansible/harness/run_harness.py ansible/roles/host_baseline --scenario check-fresh
```

### What breaks which step

Each row is one edit to the role, one harness run, and a restore with a clean
tree afterwards. The harness run is the retrieval: make the row's edit and run it
to see the message.

| Edit to the role                                                            | Harness step that goes red | The message                                                                                                                                      |
| --------------------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Remove the first `sshd -t` (before the drop-in)                             | `verify`                   | Expected the role to stop at the first check; it stopped at the check before the reload.                                                         |
| Remove both `sshd -t` checks                                                | `verify`                   | Expected the role to stop at the first check; it stopped at "Read the sshd settings the configuration resolves to". Does not isolate the second. |
| Name the drop-in `99-` instead of `01-`                                     | `converge`                 | effective passwordauthentication is 'yes', expected 'no': another drop-in outranks the role's file.                                              |
| Remove the Docker key digest assertion                                      | `verify`                   | Expected the role to stop at the digest check; it stopped at "NOTHING: the role accepted it".                                                    |
| Drop the `without-password` to `prohibit-password` mapping in the read-back | `converge`                 | effective permitrootlogin is 'without-password', expected 'prohibit-password'.                                                                   |
| Remove `notify: Reload sshd` from the drop-in task                          | `verify`                   | ssh was not reloaded exactly once (0 times).                                                                                                     |
| Break the quote in the unattended-upgrades origins file                     | `converge`                 | failed to validate: Syntax error: Malformed tag.                                                                                                 |
| Remove the resolved-settings assertion                                      | `verify`                   | Expected the role to stop at the read-back; it stopped at "NOTHING: the role accepted it".                                                       |
| Remove the architecture-name assertion                                      | `verify`                   | the role stopped at "Work out the architecture name apt uses" instead of the architecture check.                                                 |
| Change `MaxRetentionSec` in the journald drop-in template to another figure | `verify`                   | /etc/systemd/journald.conf.d/50-branchleft-retention.conf does not hold the content the baseline requires.                                       |
| Change `until=168h` in the prune service to another age                     | `verify`                   | /etc/systemd/system/branchleft-docker-image-prune.service does not hold the content the baseline requires.                                       |
| Remove the task that enables the prune timer                                | `verify`                   | The Docker image prune timer is not enabled and active, or its service is enabled on its own.                                                    |
| Change one character of the pinned primary fingerprint in `vars/main.yml`   | `verify`                   | The key file does not hold exactly one key with the primary fingerprint ...EBFCD89.                                                              |

The key exchange gate also has unit tests that need no container
(`tests/unit/test_kex_gate.py`, run from that directory with `python3 -m unittest test_kex_gate`;
they evaluate `vars/main.yml` with Ansible's templar). Each of these edits was made, the named test went red,
and a restore made it green:

| Edit to the role                                     | Test that goes red                                                 |
| ---------------------------------------------------- | ------------------------------------------------------------------ |
| Rename `mx1` in `host_baseline_kex_excluded_hosts`   | `test_the_mail_host_is_left_alone_whatever_its_openssh`            |
| Lower `host_baseline_kex_min_openssh` to `9.0`       | `test_an_older_openssh_is_left_alone` and three more               |
| Remove `validate` from the key exchange drop-in task | `test_the_pin_is_checked_by_sshd_before_it_lands_and_reloads_sshd` |
| Remove the `when` from the key exchange drop-in task | `test_the_pin_is_written_only_where_nothing_is_skipped`            |

The container scenario applies the same cases for real (`verify.yml`, "The key exchange cases"
above); its steps run in CI, and no row for them is claimed here until a harness run has shown it.

Reviewed or asserted, but not proven by a sabotage run (a control with no row
above is not shown to fail):

- the second `sshd -t` (before the reload): the first check, the validate of the
  new file and the role's own file cannot all pass and then fail here, so no
  test reaches it. It is kept because the script has it and it costs nothing;
- the mode `0755` of `/etc/apt/keyrings`, and `owner` and `group` of every file
  (the instance runs as root, so omitting them gives the same result);
- the `validate` of the sshd drop-in on its own (the role's file is a constant
  that is valid, so only an edit to it can fail the check);
- the always-changed variant of the idempotence step: the step is the harness's.

### Named limits

- **The path that installs a missing package is not run.** Every package is
  installed before the role runs, so no `apt` task runs and the index refresh,
  Docker's repository and the install itself are exercised only on a host. The
  first live apply is the proof (ANS-17).
- **The stand-ins are only as faithful as their list.** The test shows the role
  against a script that models first-value-wins and `Include` order, not against
  OpenSSH, and against units that run `/bin/true`, not against the real
  `fail2ban`, `unattended-upgrades` or `docker`. The effective-settings read-back
  and the drop-in name are proven against the model; that the model matches
  OpenSSH is from OpenSSH's documentation and the script's own comments.
- **A reload that sshd rejects is not run.** The stand-in's reload cannot fail.
- **A silent skip passes.** The enable and start of each service, and the
  read-back of the resolved sshd settings, are skipped in check mode when their
  package or drop-in is not on the host yet (ANS-10); the harness does not catch
  a silent skip, and review is what checks the stated reason. On a host that has
  them, they run in check mode.
- **The prune itself is not run.** The test shows the units are delivered, the timer is
  enabled and the command line is the required one; the platform has no real Docker, so
  that the command removes only unused old images rests on Docker's documentation of
  `image prune --all --filter until`. The first live apply and the image count a week
  later are the proof (ANS-17).
- **A rotated Docker key is not picked up.** See "Where it differs".
- **A file removed from the repository stays on the host,** except an sshd
  drop-in that the role's record lists (see "The record of the sshd drop-ins"). The
  other files are not recorded, and a return to a release older than the record still
  leaves a drop-in.
- **The pattern's own unit tests are not linked here.** `test_kex_gate.py` imports Ansible's
  controller code, which changes what the module's tests see in the same process; the
  pattern runs them itself.
- **CI runs this scenario.** The Ansible workflow runs the harness over every
  directory under `ansible/roles/`. The harness does not install `gpg`: the
  runner has it. The image is the third-party Debian 13 systemd base the
  `files_and_units` pattern records, trusted by digest; nothing here bumps it.

## How it is delivered

Delivery to a host is ANS-17: only the gated workflow, run against `main` after
the approval of its protected environment. A plan job shows the host's diff in
check mode first; after the approval the host pulls that exact commit of `main`
and applies it, and a second run must report zero changes. Nothing is applied
from a laptop.

## How to change it safely

1. To change a setting, change the file under `files/` (or, for the jail, the
   template under `templates/`) and the same lines in
   `molecule/default/verify.yml`, which holds the expected content separately.
   A change to one without the other fails `verify`. The ignore list is changed
   by its input, `host_baseline_fail2ban_ignoreip`, not by the template.
2. To change Docker's key, change `files/docker.asc` (and the fixture it links
   to), `host_baseline_docker_key_sha256` and
   `host_baseline_docker_key_fingerprint` in `vars/main.yml` together. Read the
   fingerprint from the vendor's published value, not from the file. The test
   fails if the digest and the file disagree, or the file holds more than one key.
3. Keep every task able to run under `--check --diff`, and keep the modes
   explicit.
4. Do not move the sshd checks after the write, or the reload before them: the
   order is the control. The reload is a handler flushed after the checks.
5. If a task reports changed on a second run, fix the task with a module,
   `changed_when`, `creates` or `removes`. Never weaken the idempotence step.
6. Run the test command above before opening a pull request, then break the
   control you touched (the table above) and see the same step fail.
